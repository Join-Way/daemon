package api

// Listening ports (ADR-0007). The ports package stores them.

import (
	"fmt"

	"github.com/join-way/daemon/protocol"
	"github.com/join-way/daemon/server/internal/ports"
)

// portsReport converts a report, or says why it is invalid. The contract has
// no way to require an IP address, so that is checked here.
func portsReport(r protocol.ListeningPortsReport) (*ports.Report, string) {
	out := &ports.Report{
		Ports:     make([]ports.Key, len(r.Ports)),
		Truncated: r.Truncated != nil && *r.Truncated,
		Error:     deref(r.Error),
	}
	for i, p := range r.Ports {
		address, err := ports.CanonicalAddress(p.Address)
		if err != nil {
			return nil, fmt.Sprintf("body /listening_ports/ports/%d/address: %v", i, err)
		}
		out.Ports[i] = ports.Key{Protocol: string(p.Protocol), Address: address, Port: int32(p.Port)} //nolint:gosec // the spec bounds it to 1..65535
	}
	return out, ""
}
