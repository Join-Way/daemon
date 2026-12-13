package client

import (
	"math"

	"github.com/join-way/daemon/agent/internal/collect"
	"github.com/join-way/daemon/protocol"
)

// HostInfo converts collected host facts to the wire type.
func HostInfo(h collect.Host) protocol.HostInfo {
	return protocol.HostInfo{Hostname: h.Hostname, Os: h.OS, Kernel: h.Kernel, Arch: h.Arch, AgentVersion: h.AgentVersion}
}

// Metrics converts a collected sample to the wire type. Values beyond the
// wire range (never seen on real hosts) are clamped, not wrapped.
func Metrics(m collect.Metrics) protocol.Metrics {
	return protocol.Metrics{
		UptimeSeconds:     clamp64(m.UptimeSeconds),
		Load1:             m.Load1,
		CpuCount:          int32(min(max(m.CPUCount, 0), math.MaxInt32)), //nolint:gosec // clamped above
		MemTotalBytes:     clamp64(m.MemTotalBytes),
		MemAvailableBytes: clamp64(m.MemAvailableBytes),
		DiskTotalBytes:    clamp64(m.DiskTotalBytes),
		DiskFreeBytes:     clamp64(m.DiskFreeBytes),
	}
}

// Packages converts an inventory to the wire type. A nil inventory becomes an
// empty list: "no packages found" is different from "inventory not sent".
func Packages(pkgs []collect.Package) []protocol.Package {
	out := make([]protocol.Package, len(pkgs))
	for i, p := range pkgs {
		arch := p.Arch
		out[i] = protocol.Package{Name: p.Name, Version: p.Version, Arch: &arch}
	}
	return out
}

func clamp64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}
