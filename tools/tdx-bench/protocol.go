package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	algEC  = "ECDH-ES+A256KW"
	algRSA = "RSA-OAEP-256"
)

var url64 = base64.RawURLEncoding

type tdxEvidence struct {
	Quote string  `json:"quote"`
	CCEL  *string `json:"cc_eventlog"`
}

type preparedSession struct {
	key    *teeKey
	cookie *http.Cookie
	token  string
}

type preparedAttestation struct {
	key    *teeKey
	cookie *http.Cookie
	nonce  string
	body   []byte
}

type pendingResource struct {
	body []byte
	key  *teeKey
}

type teeKey struct {
	RSA *rsa.PrivateKey
	EC  *ecdh.PrivateKey
	JWK map[string]string
}

func newKey(alg string) (*teeKey, error) {
	if alg == algRSA {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		return &teeKey{RSA: key, JWK: map[string]string{
			"alg": algRSA, "kty": "RSA", "n": url64.EncodeToString(key.N.Bytes()),
			"e": url64.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}, nil
	}
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	point := key.PublicKey().Bytes()
	return &teeKey{EC: key, JWK: map[string]string{
		"alg": algEC, "kty": "EC", "crv": "P-256",
		"x": url64.EncodeToString(point[1:33]), "y": url64.EncodeToString(point[33:65]),
	}}, nil
}

type benchmark struct {
	settings
	client   *http.Client
	ccel     *string
	expected []byte
	pool     [][]byte
}

type protocolError struct{ category, safeDetail string }

func (e protocolError) Error() string { return e.category + ": " + e.safeDetail }

func category(err error) string {
	if err == nil {
		return ""
	}
	var p protocolError
	if errors.As(err, &p) {
		return p.category
	}
	return "client_error"
}

func (b *benchmark) request(ctx context.Context, stage, method, path string, body []byte, cookie *http.Cookie, bearer string) ([]byte, []*http.Cookie, error) {
	fail := func(suffix, detail string) ([]byte, []*http.Cookie, error) {
		return nil, nil, protocolError{stage + ":" + suffix, detail}
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(b.baseURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return fail("request", "cannot construct HTTP request")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
			return fail("timeout", "HTTP deadline exceeded")
		}
		return fail("transport", "HTTP transport failed")
	}
	defer resp.Body.Close()
	const maxBody = 2 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(data) > maxBody {
		return fail("response_read", "HTTP response was unreadable or exceeded 2 MiB")
	}
	if resp.StatusCode != http.StatusOK {
		var msg struct{ Code string }
		_ = json.Unmarshal(data, &msg)
		// REST AS uses a stable, documented code. Never emit response bodies,
		// request URLs, cookies, resource data or attestation tokens.
		status := "HTTP_" + strconv.Itoa(resp.StatusCode)
		if strings.HasPrefix(msg.Code, "AS.") && len(msg.Code) <= 64 &&
			strings.IndexFunc(msg.Code, func(r rune) bool { return (r < 'A' || r > 'Z') && r != '.' && r != '_' }) < 0 {
			status += ":" + msg.Code
		}
		return fail(status, "server returned an error status")
	}
	return data, resp.Cookies(), nil
}

func bodyJSON(value any) []byte {
	// All call sites use strings, maps, slices and protocol structs with no
	// custom marshalers, so encoding cannot fail.
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return data
}

func (b *benchmark) quote(reportData []byte) (tdxEvidence, error) {
	quote, err := collectQuote(b.quoteMode, reportData)
	if err != nil {
		if b.quoteDiagnostics {
			return tdxEvidence{}, protocolError{quoteErrorLabel(err), err.Error()}
		}
		return tdxEvidence{}, protocolError{"quote:collect", err.Error()}
	}
	if err := checkQuoteBinding(quote, reportData); err != nil {
		return tdxEvidence{}, protocolError{"quote:binding", err.Error()}
	}
	return tdxEvidence{base64.StdEncoding.EncodeToString(quote), b.ccel}, nil
}

func randomReportData() ([]byte, error) {
	data := make([]byte, 48)
	if _, err := rand.Read(data); err != nil {
		return nil, protocolError{"quote:random", "random source failed"}
	}
	return data, nil
}

func (b *benchmark) asChallenge(ctx context.Context) (string, error) {
	// An empty JSON object requests the signed JWT challenge. A tee field
	// would select the supplemental challenge path instead.
	data, _, err := b.request(ctx, "challenge", http.MethodPost, "/challenge", []byte("{}"), nil, "")
	if err != nil {
		return "", err
	}
	var response struct {
		Extra struct{ JWT string } `json:"extra-params"`
	}
	if err := json.Unmarshal(data, &response); err != nil || !looksJWT(response.Extra.JWT) {
		return "", protocolError{"challenge:format", "missing signed JWT challenge"}
	}
	return response.Extra.JWT, nil
}

func looksJWT(s string) bool {
	parts := strings.Split(s, ".")
	return len(parts) == 3 && parts[0] != "" && parts[1] != "" && parts[2] != ""
}

func challengeNonce(token string) (string, error) {
	failure := protocolError{"challenge:format", "signed AS challenge has no valid nonce claim"}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", failure
	}
	claims, err := url64.DecodeString(parts[1])
	if err != nil {
		return "", failure
	}
	var payload struct{ Nonce string }
	if err := json.Unmarshal(claims, &payload); err != nil {
		return "", failure
	}
	nonce, err := base64.StdEncoding.Strict().DecodeString(payload.Nonce)
	if err != nil || len(nonce) != 32 {
		return "", failure
	}
	return string(nonce), nil
}

func (b *benchmark) asEvidence(token string, p *phases) ([]byte, error) {
	runtimeData := map[string]string{"challenge_token": token}
	digest := sha512.Sum384(bodyJSON(runtimeData))
	start := time.Now()
	evidence, err := b.quote(digest[:])
	p[phaseQuote] = time.Since(start)
	if err != nil {
		return nil, err
	}
	return b.asBody(map[string]any{"structured": runtimeData}, evidence), nil
}

func (b *benchmark) asBody(runtimeData map[string]any, evidence tdxEvidence) []byte {
	return bodyJSON(map[string]any{
		"verification_requests": []any{map[string]any{
			"tee": "tdx", "evidence": url64.EncodeToString(bodyJSON(evidence)),
			"runtime_data": runtimeData, "runtime_data_hash_algorithm": "sha384",
		}},
		"policy_ids": []string{b.policyID},
	})
}

func (b *benchmark) asAttest(ctx context.Context, body []byte) error {
	data, _, err := b.request(ctx, "verify", http.MethodPost, "/attestation", body, nil, "")
	if err != nil {
		return err
	}
	if !looksJWT(string(data)) {
		return protocolError{"verify:format", "AS response is not a JWT"}
	}
	return nil
}

func sessionCookie(cookies []*http.Cookie) *http.Cookie {
	for _, cookie := range cookies {
		if cookie.Name == "kbs-session-id" && cookie.Value != "" {
			return cookie
		}
	}
	return nil
}

func (b *benchmark) kbsAttest(ctx context.Context, key *teeKey, p *phases) (*preparedSession, error) {
	prepared, err := b.kbsPrepare(ctx, key, p)
	if err != nil {
		return nil, err
	}
	return b.kbsSubmit(ctx, prepared, p)
}

func (b *benchmark) kbsChallenge(ctx context.Context, p *phases) (*http.Cookie, string, error) {
	start := time.Now()
	auth, cookies, err := b.request(ctx, "challenge", http.MethodPost, "/kbs/v0/auth", []byte(
		`{"version":"0.4.0","tee":"tdx","extra-params":{"supported-hash-algorithms":["sha384"]}}`), nil, "")
	p[phaseChallenge] = time.Since(start)
	if err != nil {
		return nil, "", err
	}
	cookie := sessionCookie(cookies)
	var response struct{ Nonce string }
	if err := json.Unmarshal(auth, &response); err != nil || response.Nonce == "" || cookie == nil {
		return nil, "", protocolError{"challenge:format", "missing KBS nonce or cookie"}
	}
	return cookie, response.Nonce, nil
}

func (b *benchmark) kbsPrepare(ctx context.Context, key *teeKey, p *phases) (*preparedAttestation, error) {
	cookie, nonce, err := b.kbsChallenge(ctx, p)
	if err != nil {
		return nil, err
	}
	if key == nil {
		start := time.Now()
		key, err = newKey(b.keyAlgorithm)
		p[phaseKeygen] = time.Since(start)
		if err != nil {
			return nil, protocolError{"keygen:failed", "could not generate client key"}
		}
	}
	runtimeData := map[string]any{"nonce": nonce, "tee-pubkey": key.JWK}
	// Go's JSON map keys are sorted. Values here are ASCII base64 or static
	// algorithm identifiers, so encoding matches Trustee's canonical JSON.
	primaryRuntimeData := map[string]any{
		"nonce": nonce, "tee-pubkey": key.JWK, "additional-evidence": "",
	}
	digest := sha512.Sum384(bodyJSON(primaryRuntimeData))
	start := time.Now()
	evidence, err := b.quote(digest[:])
	p[phaseQuote] = time.Since(start)
	if err != nil {
		return nil, err
	}
	body := bodyJSON(map[string]any{
		"runtime-data": runtimeData,
		"tee-evidence": map[string]any{"primary_evidence": evidence, "additional_evidence": ""},
	})
	return &preparedAttestation{key, cookie, nonce, body}, nil
}

func (b *benchmark) kbsSubmit(ctx context.Context, prepared *preparedAttestation, p *phases) (*preparedSession, error) {
	start := time.Now()
	attested, cookies, err := b.request(ctx, "verify", http.MethodPost, "/kbs/v0/attest", prepared.body, prepared.cookie, "")
	p[phaseVerify] = time.Since(start)
	if err != nil {
		return nil, err
	}
	cookie := prepared.cookie
	if replacement := sessionCookie(cookies); replacement != nil {
		cookie = replacement
	}
	var result struct{ Token string }
	if err := json.Unmarshal(attested, &result); err != nil || !looksJWT(result.Token) {
		return nil, protocolError{"verify:format", "KBS response is missing an attestation token"}
	}
	return &preparedSession{prepared.key, cookie, result.Token}, nil
}

func (b *benchmark) kbsGet(ctx context.Context, s *preparedSession, useBearer bool, p *phases, pending **pendingResource) error {
	cookie, token := s.cookie, ""
	if useBearer {
		cookie, token = nil, s.token
	}
	start := time.Now()
	response, _, err := b.request(ctx, "resource", http.MethodGet, b.resource, nil, cookie, token)
	p[phaseResource] = time.Since(start)
	if err != nil {
		return err
	}
	if b.deferDecrypt {
		*pending = &pendingResource{response, s.key}
		return nil
	}
	start = time.Now()
	err = b.verifyResource(response, s.key)
	p[phaseDecrypt] = time.Since(start)
	return err
}

func (b *benchmark) verifyResource(response []byte, key *teeKey) error {
	plaintext, err := decryptJWE(response, key)
	if err != nil {
		return protocolError{"decrypt:jwe", err.Error()}
	}
	if !bytes.Equal(plaintext, b.expected) {
		return protocolError{"decrypt:content", "payload differs from the fixture"}
	}
	return nil
}

func decryptJWE(response []byte, key *teeKey) ([]byte, error) {
	var jwe struct {
		Protected  string `json:"protected"`
		Wrapped    string `json:"encrypted_key"`
		Nonce      string `json:"iv"`
		Ciphertext string `json:"ciphertext"`
		Tag        string `json:"tag"`
		AAD        string `json:"aad"`
	}
	if err := json.Unmarshal(response, &jwe); err != nil {
		return nil, errors.New("malformed JWE JSON")
	}
	headerJSON, err := url64.DecodeString(jwe.Protected)
	if err != nil {
		return nil, errors.New("invalid protected JWE header encoding")
	}
	var header struct {
		Alg string
		Enc string
		EPK struct{ Kty, Crv, X, Y string }
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil ||
		header.Alg != key.JWK["alg"] || header.Enc != "A256GCM" {
		return nil, errors.New("unexpected JWE encryption algorithms")
	}
	wrapped, err := url64.DecodeString(jwe.Wrapped)
	if err != nil {
		return nil, errors.New("invalid wrapped-key encoding")
	}
	var cek []byte
	if key.RSA != nil {
		cek, err = rsa.DecryptOAEP(sha256.New(), nil, key.RSA, wrapped, nil)
	} else {
		x, xErr := url64.DecodeString(header.EPK.X)
		y, yErr := url64.DecodeString(header.EPK.Y)
		if xErr != nil || yErr != nil || len(x) != 32 || len(y) != 32 ||
			header.EPK.Kty != "EC" || header.EPK.Crv != "P-256" {
			return nil, errors.New("invalid JWE sender P-256 key")
		}
		cek, err = unwrapEC(key.EC, append(append([]byte{4}, x...), y...), wrapped)
	}
	if err != nil || len(cek) != 32 {
		return nil, errors.New("could not unwrap the JWE content encryption key")
	}
	nonce, nonceErr := url64.DecodeString(jwe.Nonce)
	ciphertext, ciphertextErr := url64.DecodeString(jwe.Ciphertext)
	tag, tagErr := url64.DecodeString(jwe.Tag)
	if nonceErr != nil || ciphertextErr != nil || tagErr != nil || len(nonce) != 12 || len(tag) != 16 {
		return nil, errors.New("invalid JWE IV, ciphertext or tag")
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := jwe.Protected
	if jwe.AAD != "" {
		aad += "." + jwe.AAD
	}
	return gcm.Open(nil, nonce, append(ciphertext, tag...), []byte(aad))
}

func unwrapEC(key *ecdh.PrivateKey, encodedPoint, wrapped []byte) ([]byte, error) {
	point, err := ecdh.P256().NewPublicKey(encodedPoint)
	if err != nil {
		return nil, err
	}
	z, err := key.ECDH(point)
	if err != nil {
		return nil, err
	}
	// RFC 7518 §4.6.2 Concat KDF, with empty PartyUInfo / PartyVInfo.
	var material []byte
	material = binary.BigEndian.AppendUint32(material, 1)
	material = append(material, z...)
	material = binary.BigEndian.AppendUint32(material, uint32(len(algEC)))
	material = append(material, algEC...)
	material = binary.BigEndian.AppendUint32(material, 0)
	material = binary.BigEndian.AppendUint32(material, 0)
	material = binary.BigEndian.AppendUint32(material, 256)
	kek := sha256.Sum256(material)
	return unwrapAES(kek[:], wrapped)
}

func unwrapAES(kek, wrapped []byte) ([]byte, error) {
	// RFC 3394 §2.2.2, for a 256-bit CEK.
	if len(wrapped) != 40 {
		return nil, fmt.Errorf("unexpected AES-KW length %d", len(wrapped))
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	var a [8]byte
	copy(a[:], wrapped[:8])
	key := append([]byte(nil), wrapped[8:]...)
	var buf [16]byte
	for j := 5; j >= 0; j-- {
		for i := 4; i >= 1; i-- {
			counter := uint64(4*j + i)
			binary.BigEndian.PutUint64(buf[:8], binary.BigEndian.Uint64(a[:])^counter)
			copy(buf[8:], key[(i-1)*8:i*8])
			block.Decrypt(buf[:], buf[:])
			copy(a[:], buf[:8])
			copy(key[(i-1)*8:i*8], buf[8:])
		}
	}
	if binary.BigEndian.Uint64(a[:]) != 0xa6a6a6a6a6a6a6a6 {
		return nil, errors.New("AES-KW integrity check failed")
	}
	return key, nil
}
