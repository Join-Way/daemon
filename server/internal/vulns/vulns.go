// Package vulns matches the installed operating-system packages of a host
// against the public OSV API and the CISA Known Exploited Vulnerabilities
// catalog (ADR-0006). OSV does the matching: nothing here compares versions.
//
// Package names come from monitored hosts and records come from the network,
// so both are untrusted: sizes and string lengths are bounded.
package vulns

// Host is what matching needs to know about a server.
type Host struct {
	OSID        string // ID from os-release, such as "debian"
	OSVersionID string // VERSION_ID from os-release, such as "12"
	Kernel      string // running kernel release, as in `uname -r`
}

// Package is one installed binary package. An empty SourceName means the
// source package has the same name; an empty SourceVersion means it has the
// same version. On RPM distributions a non-empty SourceVersion is
// "version-release" without an epoch.
type Package struct {
	Name          string
	Version       string
	Arch          string
	SourceName    string
	SourceVersion string
}

// RulesVersion is the version of the way records are interpreted. Bump it when
// Interpret changes: cached interpretations with another version are fetched
// and read again.
const RulesVersion = 2
