package client

import (
	"math"
	"unicode/utf8"

	"github.com/join-way/daemon/agent/internal/collect"
	"github.com/join-way/daemon/protocol"
)

// HostInfo converts collected host facts to the wire type.
func HostInfo(h collect.Host) protocol.HostInfo {
	return protocol.HostInfo{
		Hostname: h.Hostname, Os: h.OS, Kernel: h.Kernel, Arch: h.Arch, AgentVersion: h.AgentVersion,
		OsId: optional(h.OSID, maxOSField), OsVersionId: optional(h.OSVersionID, maxOSField),
	}
}

// Limits of the optional fields in api/openapi.yaml.
const (
	maxOSField       = 64
	maxSourceName    = 512
	maxSourceVersion = 256
)

// optional leaves out an empty value, and one that does not fit: a cut-off
// identifier or version would be wrong.
func optional(s string, n int) *string {
	if s == "" || len(s) > n {
		return nil
	}
	return &s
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
		out[i] = protocol.Package{
			Name: p.Name, Version: p.Version, Arch: &arch,
			SourceName:    optional(p.SourceName, maxSourceName),
			SourceVersion: optional(p.SourceVersion, maxSourceVersion),
		}
	}
	return out
}

func clamp64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// Limits of an updates report in api/openapi.yaml. The server rejects a
// heartbeat that breaks one, so the report is trimmed to fit instead.
const (
	maxUpdates        = 50000
	maxUpdateName     = 512
	maxUpdateVersion  = 256
	maxUpdateArch     = 32
	maxUpdateOrigin   = 256
	maxUpdateError    = 500
	maxManager        = 32
	maxRebootReasons  = 100
	maxRebootReasonSz = 200
)

// Updates converts an updates report to the wire type. An entry whose name,
// version or arch does not fit is dropped (a cut-off version would be
// wrong); free text such as the origin, the error and reboot reasons is
// shortened.
func Updates(r *collect.UpdatesReport) *protocol.UpdatesReport {
	if r == nil {
		return nil
	}
	out := &protocol.UpdatesReport{
		Manager:             clip(r.Manager, maxManager),
		MetadataRefreshedAt: r.MetadataAt,
		Updates:             []protocol.PackageUpdate{},
		RebootRequired:      r.Reboot.Required,
	}
	if r.Error != "" {
		e := clip(r.Error, maxUpdateError)
		out.Error = &e
	}
	for _, u := range r.Updates {
		if len(out.Updates) == maxUpdates {
			break
		}
		if u.Name == "" || len(u.Name) > maxUpdateName || u.CandidateVersion == "" ||
			len(u.CandidateVersion) > maxUpdateVersion || len(u.CurrentVersion) > maxUpdateVersion ||
			len(u.Arch) > maxUpdateArch {
			continue
		}
		arch, origin := u.Arch, clip(u.Origin, maxUpdateOrigin)
		p := protocol.PackageUpdate{
			Name: u.Name, Arch: &arch, CandidateVersion: u.CandidateVersion, Origin: &origin, Security: u.Security,
		}
		if u.CurrentVersion != "" {
			v := u.CurrentVersion
			p.CurrentVersion = &v
		}
		out.Updates = append(out.Updates, p)
	}
	if len(r.Reboot.Reasons) > 0 {
		reasons := make([]string, 0, min(len(r.Reboot.Reasons), maxRebootReasons))
		for _, s := range r.Reboot.Reasons[:min(len(r.Reboot.Reasons), maxRebootReasons)] {
			reasons = append(reasons, clip(s, maxRebootReasonSz))
		}
		out.RebootReasons = &reasons
	}
	return out
}

// maxPortsError is the limit of the error in api/openapi.yaml. The number of
// ports is limited by the collector.
const maxPortsError = 500

// ListeningPorts converts a ports report to the wire type.
func ListeningPorts(r collect.PortsReport) *protocol.ListeningPortsReport {
	out := &protocol.ListeningPortsReport{Ports: make([]protocol.ListeningPort, len(r.Ports))}
	for i, p := range r.Ports {
		out.Ports[i] = protocol.ListeningPort{
			Protocol: protocol.PortProtocol(p.Protocol), Address: p.Address.String(), Port: int(p.Port),
		}
	}
	if r.Truncated {
		out.Truncated = &r.Truncated
	}
	if r.Error != "" {
		e := clip(r.Error, maxPortsError)
		out.Error = &e
	}
	return out
}

// clip shortens s to at most n bytes without splitting a UTF-8 character.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
