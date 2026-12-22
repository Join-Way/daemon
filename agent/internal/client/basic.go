package client

import "github.com/join-way/daemon/protocol"

// A server refuses a request with any field it does not know, so an agent newer
// than its server sends the basic form: only what the request of a v0.3.0
// server has. The functions below are an allowlist. They copy field by field,
// so a field added to the protocol is left out. Do not add one here unless the
// oldest server the agent must work with accepts it.

// basicCapabilities are the capabilities the v0.3.0 agent reported.
var basicCapabilities = []string{"auth_logs", "packages", "port_owners", "helper"}

// BasicHost is the basic form of the host facts.
func BasicHost(h protocol.HostInfo) protocol.HostInfo {
	return protocol.HostInfo{
		Hostname: h.Hostname, Os: h.Os, Kernel: h.Kernel, Arch: h.Arch, AgentVersion: h.AgentVersion,
	}
}

// BasicHeartbeat is the basic form of a heartbeat.
func BasicHeartbeat(req protocol.HeartbeatRequest) protocol.HeartbeatRequest {
	m := req.Metrics
	out := protocol.HeartbeatRequest{
		Host: BasicHost(req.Host),
		Metrics: protocol.Metrics{
			UptimeSeconds: m.UptimeSeconds, Load1: m.Load1, CpuCount: m.CpuCount,
			MemTotalBytes: m.MemTotalBytes, MemAvailableBytes: m.MemAvailableBytes,
			DiskTotalBytes: m.DiskTotalBytes, DiskFreeBytes: m.DiskFreeBytes,
		},
	}
	if req.Capabilities != nil {
		caps := protocol.Capabilities{}
		for _, key := range basicCapabilities {
			if v, ok := (*req.Capabilities)[key]; ok {
				caps[key] = v
			}
		}
		out.Capabilities = &caps
	}
	if req.Packages != nil {
		pkgs := make([]protocol.Package, len(*req.Packages))
		for i, p := range *req.Packages {
			pkgs[i] = protocol.Package{Name: p.Name, Version: p.Version, Arch: p.Arch}
		}
		out.Packages = &pkgs
	}
	if u := req.Updates; u != nil {
		updates := make([]protocol.PackageUpdate, len(u.Updates))
		for i, p := range u.Updates {
			updates[i] = protocol.PackageUpdate{
				Name: p.Name, Arch: p.Arch, CurrentVersion: p.CurrentVersion,
				CandidateVersion: p.CandidateVersion, Origin: p.Origin, Security: p.Security,
			}
		}
		out.Updates = &protocol.UpdatesReport{
			Manager: u.Manager, Error: u.Error, MetadataRefreshedAt: u.MetadataRefreshedAt, Updates: updates,
			RebootRequired: u.RebootRequired, RebootReasons: u.RebootReasons,
		}
	}
	return out
}
