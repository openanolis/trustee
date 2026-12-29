package middleware

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func TestAdminAuth(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, wrongKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "public.pub")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600))

	sign := func(key ed25519.PrivateKey, expiry *jwt.NumericDate) string {
		token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.RegisteredClaims{ExpiresAt: expiry})
		raw, err := token.SignedString(key)
		require.NoError(t, err)
		return "Bearer " + raw
	}
	exp := jwt.NewNumericDate(time.Now().Add(time.Hour))
	admin := sign(priv, exp)
	r := gin.New()
	r.Use(AdminAuth(path))
	check := func(method, url string, want int, auth ...string) {
		t.Helper()
		req := httptest.NewRequest(method, url, nil)
		for _, header := range auth {
			req.Header.Add("Authorization", header)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		require.Equal(t, want, w.Code, "%s %s", method, url)
	}
	ok := func(c *gin.Context) { c.Status(http.StatusNoContent) }
	for _, path := range []string{
		"/api/audit/attestation", "/api/audit/resources", "/api/kbs/v0/resources",
		"/api/kbs/v0/attestation-policy/default", "/api/kbs/v0/attestation-policies",
		"/api/as/policies", "/api/attestation-service/policy/default",
		"/api/aa-instance/list", "/api/credential", "/api/new-route",
	} {
		r.GET(path, ok)
		check("GET", path, 401)
		check("GET", path, 401, "Bearer invalid")
		check("GET", path, 204, admin)
	}
	const audit = "/api/audit/attestation"
	check("GET", audit, 401, sign(wrongKey, exp))
	check("GET", audit, 401, sign(priv, nil))
	check("GET", audit, 401, sign(priv, jwt.NewNumericDate(time.Now().Add(-time.Minute))))
	check("GET", audit, 401, admin, admin)
	require.NoError(t, os.Remove(path))
	check("GET", audit, 401, admin)

	for _, path := range []string{"/api/kbs/v0/auth", "/api/kbs/v0/attest", "/api/as/attestation",
		"/api/attestation-service/challenge", "/api/aa-instance/heartbeat"} {
		r.POST(path, ok)
		check("POST", path, 204)
	}
	const resource = "/api/kbs/v0/resource/:repository/:type/:tag"
	r.GET(resource, ok)
	r.POST(resource, ok)
	check("GET", "/api/kbs/v0/resource/a/b/c", 204)
	check("POST", "/api/kbs/v0/resource/a/b/c", 401)
}
