package middleware

import (
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// Match the registered route and method, never a client-controlled path prefix.
// New routes require administrator credentials unless explicitly listed here.
func publicRoute(method, route string) bool {
	switch method {
	case http.MethodPost:
		switch route {
		case "/api/kbs/v0/auth", "/api/kbs/v0/attest", "/api/aa-instance/heartbeat",
			"/api/as/challenge", "/api/as/attestation",
			"/api/attestation-service/challenge", "/api/attestation-service/attestation":
			return true
		}
	case http.MethodGet:
		switch route {
		case "/api/health", "/api/services-health", "/api/kbs/v0/resource/:repository/:type/:tag",
			"/api/as/jwks", "/api/attestation-service/jwks",
			"/api/as/.well-known/openid-configuration", "/api/attestation-service/.well-known/openid-configuration",
			"/api/as/certificate", "/api/attestation-service/certificate":
			return true
		}
	}
	return false
}

// AdminAuth uses the same Ed25519 public key as KBS. Read it on management
// requests so a Secret rotation or removal takes effect without a restart.
func AdminAuth(publicKeyPath string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.FullPath() == "" || publicRoute(c.Request.Method, c.FullPath()) {
			c.Next()
			return
		}

		headers := c.Request.Header.Values("Authorization")
		if len(headers) != 1 || !validAdminToken(publicKeyPath, headers[0]) {
			c.Header("WWW-Authenticate", "Bearer")
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "administrator authentication required"})
			return
		}

		c.Header("Cache-Control", "no-store")
		c.Next()
	}
}

func validAdminToken(path, header string) bool {
	scheme, raw, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || raw == "" || path == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	key, err := jwt.ParseEdPublicKeyFromPEM(data)
	if err != nil {
		return false
	}
	token, err := jwt.ParseWithClaims(raw, &jwt.RegisteredClaims{}, func(*jwt.Token) (any, error) {
		return key, nil
	}, jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	return err == nil && token.Valid
}
