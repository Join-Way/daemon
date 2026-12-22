// Package ports keeps each host's listening ports (ADR-0007): what is open,
// what was open before and which of them are expected.
package ports

import "net/netip"

// How far a listening address reaches, judged by the address alone: the
// server cannot see the host's firewall.
const (
	ScopeLoopback = "loopback"
	ScopePrivate  = "private"
	ScopeAny      = "any" // 0.0.0.0 or ::, every address of the host
	ScopePublic   = "public"
)

// carrierNAT is the shared address space of RFC 6598, also used by overlay
// networks such as Tailscale.
var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

// Scope classifies a listening address. An address that does not parse is
// public: better shown than hidden.
func Scope(address string) string {
	a, err := netip.ParseAddr(address)
	if err != nil {
		return ScopePublic
	}
	a = a.Unmap()
	switch {
	case a.IsUnspecified():
		return ScopeAny
	case a.IsLoopback():
		return ScopeLoopback
	// Multicast and broadcast sockets take traffic from the local network.
	case a.IsPrivate(), a.IsLinkLocalUnicast(), a.IsMulticast(), carrierNAT.Contains(a),
		a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return ScopePrivate
	}
	return ScopePublic
}

// Exposed tells whether a scope can be reached from the internet, as far as
// the address says. Only such ports alert.
func Exposed(scope string) bool { return scope == ScopeAny || scope == ScopePublic }
