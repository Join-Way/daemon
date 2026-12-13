// Package auth handles agent and admin tokens: generation, hashing and
// constant-time comparison. Review every change here line by line.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
)

// AgentTokenPrefix is public and fixed so that leaked tokens are easy to find
// with secret scanners. It is not a secret.
const AgentTokenPrefix = "dmn_agt_" //nolint:gosec // public prefix, not a credential

// NewAgentToken returns a fresh agent token: the prefix plus 32 random bytes,
// base64url without padding (the same format the Python server issued).
func NewAgentToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return AgentTokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// HashToken is the sha256 hex digest stored instead of the token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Equal compares two secrets in constant time (for equal lengths).
func Equal(given, expected string) bool {
	return subtle.ConstantTimeCompare([]byte(given), []byte(expected)) == 1
}

// BearerToken extracts the token from an "Authorization: Bearer <token>"
// header. The scheme is case-insensitive. It returns "" when absent or malformed.
func BearerToken(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// LooksLikeAgentToken reports whether s has the agent token prefix. Tokens
// without it are rejected before any database lookup.
func LooksLikeAgentToken(s string) bool {
	return strings.HasPrefix(s, AgentTokenPrefix) && len(s) > len(AgentTokenPrefix)
}
