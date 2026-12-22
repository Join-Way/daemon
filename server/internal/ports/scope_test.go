package ports

import "testing"

func TestScope(t *testing.T) {
	for address, want := range map[string]string{
		"0.0.0.0": ScopeAny, "::": ScopeAny,
		"127.0.0.1": ScopeLoopback, "127.0.0.53": ScopeLoopback, "::1": ScopeLoopback, "::ffff:127.0.0.1": ScopeLoopback,
		"10.1.2.3": ScopePrivate, "172.16.0.1": ScopePrivate, "172.31.255.255": ScopePrivate, "192.168.1.1": ScopePrivate,
		"fd7a:115c:a1e0::1": ScopePrivate, "fe80::1": ScopePrivate, "169.254.1.1": ScopePrivate,
		"100.64.0.1": ScopePrivate, "100.127.255.255": ScopePrivate, "224.0.0.251": ScopePrivate, "ff02::fb": ScopePrivate,
		"100.128.0.1": ScopePublic, "172.32.0.1": ScopePublic, "203.0.113.5": ScopePublic, "2001:db8::1": ScopePublic,
		"not an address": ScopePublic,
	} {
		if got := Scope(address); got != want {
			t.Errorf("Scope(%q) = %s, want %s", address, got, want)
		}
	}
}
