// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNearestRankMilliseconds(t *testing.T) {
	values := make([]time.Duration, 100)
	for i := range values {
		values[i] = time.Duration(100-i) * time.Millisecond
	}
	want := phaseSummary{Count: 100, Mean: 50.5, P50: 50, P95: 95, P99: 99, Max: 100}
	if got := stats(values); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

type fixtureTransport func(*http.Request) (int, string)

func (f fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	status, body := f(req)
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestOnlySuccessfulOperationsCount(t *testing.T) {
	b := benchmark{
		settings: settings{scenario: "as-verify", baseURL: "http://as.invalid", concurrency: 1, count: 3,
			outPath: filepath.Join(t.TempDir(), "run.json")},
		pool: [][]byte{[]byte("{}")},
	}
	calls := 0
	b.client = &http.Client{Transport: fixtureTransport(func(*http.Request) (int, string) {
		calls++
		switch calls {
		case 1:
			return 503, ""
		case 2:
			return 200, "malformed"
		default:
			return 200, "test.payload.signature"
		}
	})}
	if err := b.run(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(b.outPath)
	if err != nil {
		t.Fatal(err)
	}
	var m summary
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if m.Operations != 3 || m.OK != 1 || m.Failed != 2 || m.Phases["total"].Count != 1 ||
		m.Elapsed <= 0 || m.Throughput != 1/m.Elapsed {
		t.Fatal("failed requests must count as attempts only, not throughput or latency samples")
	}
}

func TestPreparedSessionConsumedEvenOnFailure(t *testing.T) {
	b := benchmark{settings: settings{scenario: "kbs-verify", baseURL: "http://kbs.invalid"}}
	w := worker{b: &b}
	for _, id := range []string{"first", "second"} {
		w.prepared = append(w.prepared, &preparedAttestation{
			cookie: &http.Cookie{Name: "kbs-session-id", Value: id},
			body:   bodyJSON(map[string]string{"nonce": id}),
		})
	}
	for i, want := range w.prepared {
		b.client = &http.Client{Transport: fixtureTransport(func(r *http.Request) (int, string) {
			cookie, err := r.Cookie("kbs-session-id")
			body, readErr := io.ReadAll(r.Body)
			if r.URL.Path != "/kbs/v0/attest" || err != nil || cookie.Value != want.cookie.Value ||
				readErr != nil || string(body) != string(want.body) {
				t.Fatal("prepared proof and session must advance together")
			}
			if i == 0 {
				return 503, ""
			}
			return 200, `{"token":"test.payload.signature"}`
		})}
		if _, err := w.operation(t.Context()); (err != nil) != (i == 0) {
			t.Fatalf("unexpected result at step %d", i)
		}
	}
}

func TestQuoteBindsChallenge(t *testing.T) {
	digest := func(challenge string) [48]byte {
		return sha512.Sum384(bodyJSON(map[string]string{"challenge_token": challenge}))
	}
	first, second := digest("first"), digest("second")
	for version, offset := range map[uint16]int{4: 568, 5: 574} {
		quote := make([]byte, offset+64)
		binary.LittleEndian.PutUint16(quote, version)
		binary.LittleEndian.PutUint32(quote[4:], 0x81)
		copy(quote[offset:], first[:])
		if err := checkQuoteBinding(quote, first[:]); err != nil {
			t.Fatal(err)
		}
		if checkQuoteBinding(quote, second[:]) == nil || checkQuoteBinding(quote[:len(quote)-1], first[:]) == nil {
			t.Fatalf("v%d accepted a different challenge or truncated REPORTDATA", version)
		}
	}
}

// This synthetic ECDH-ES+A256KW fixture was produced independently with
// Python cryptography (P-256, ConcatKDFHash, aes_key_wrap, AESGCM).
func TestResourceRequiresAuthenticatedMatchingPlaintext(t *testing.T) {
	seed := sha256.Sum256([]byte("Trustee benchmark test recipient"))
	ec, err := ecdh.P256().NewPrivateKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	key := &teeKey{EC: ec, JWK: map[string]string{"alg": algEC}}
	jwe := map[string]string{
		"protected":     "eyJhbGciOiJFQ0RILUVTK0EyNTZLVyIsImVuYyI6IkEyNTZHQ00iLCJlcGsiOnsia3R5IjoiRUMiLCJjcnYiOiJQLTI1NiIsIngiOiJMRzdYZDFNNFlwcFhjRnVYUnVRSTVZTHlWMC1xQ1dHMGdYN3NtSFVRWFFnIiwieSI6IkR4OG1zVkxGVENHVkg0Sm1DR3pXbFp5eTZkWGhYbnlmUGJnNEsxdHFCY1kifX0",
		"encrypted_key": "kHhP_cbPs_1aYnv1J_Gp6wsz1m8hZI8-V522nMTU0hhQJeMjiD8ffw",
		"iv":            "9y5d8m3988ev60lf",
		"ciphertext":    "uPZOomZAHY0IH6neQc2ucnnsvQ1D-wA8",
		"tag":           "FifKZwrzzGw930Ol8NMztw",
	}
	b := benchmark{
		settings: settings{scenario: "kbs-session", baseURL: "http://kbs.invalid", deferDecrypt: true},
		expected: []byte("synthetic benchmark data"),
		client: &http.Client{Transport: fixtureTransport(func(*http.Request) (int, string) {
			return 200, string(bodyJSON(jwe))
		})},
	}
	w := worker{b: &b, session: &preparedSession{key: key}}
	p, err := w.operation(t.Context())
	if err != nil || w.pending == nil || p[phaseDecrypt] != 0 {
		t.Fatal("GET must retain the JWE for verification outside the measured operation")
	}
	if err := b.verifyResource(w.pending.body, w.pending.key); err != nil {
		t.Fatal(err)
	}
	b.expected[0] ^= 1
	if category(b.verifyResource(bodyJSON(jwe), key)) != "decrypt:content" {
		t.Fatal("accepted unexpected plaintext")
	}
	b.expected[0] ^= 1
	jwe["tag"] = url64.EncodeToString(make([]byte, 16))
	if category(b.verifyResource(bodyJSON(jwe), key)) != "decrypt:jwe" {
		t.Fatal("accepted a changed authentication tag")
	}
}
