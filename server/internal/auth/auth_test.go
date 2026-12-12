package auth

import (
	"net/http"
	"strings"
	"testing"
)

func TestAgentTokensAreUniquePrefixedAndHashed(t *testing.T) {
	a, err := NewAgentToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewAgentToken()
	if a == b || !strings.HasPrefix(a, AgentTokenPrefix) || len(a) != len(AgentTokenPrefix)+43 {
		t.Fatalf("%q %q", a, b)
	}
	h := HashToken(a)
	if len(h) != 64 || h == HashToken(b) || strings.Contains(h, a) {
		t.Fatalf("hash %q", h)
	}
}

func TestHashIsSHA256Hex(t *testing.T) {
	// sha256("abc"), a published test vector.
	if got := HashToken("abc"); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("got %s", got)
	}
}

func TestEqual(t *testing.T) {
	if !Equal("secret-value", "secret-value") || Equal("secret-value", "secret-valuX") || Equal("", "x") || Equal("short", "longer-value") {
		t.Fatal("Equal is wrong")
	}
}

func TestBearerToken(t *testing.T) {
	cases := map[string]string{
		"Bearer abc":   "abc",
		"bearer abc":   "abc",
		"BEARER  abc ": "abc",
		"Basic abc":    "",
		"Bearer":       "",
		"":             "",
	}
	for header, want := range cases {
		r, _ := http.NewRequest("GET", "/", nil)
		if header != "" {
			r.Header.Set("Authorization", header)
		}
		if got := BearerToken(r); got != want {
			t.Errorf("%q: got %q, want %q", header, got, want)
		}
	}
}

func TestLooksLikeAgentToken(t *testing.T) {
	if LooksLikeAgentToken("dmn_agt_") || LooksLikeAgentToken("admin-token") || !LooksLikeAgentToken("dmn_agt_x") {
		t.Fatal("prefix check is wrong")
	}
}
