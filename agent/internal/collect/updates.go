package collect

import (
	"io"
	"regexp"
	"sort"
	"strings"
)

// Update is one pending package update (ADR-0005).
type Update struct {
	Name             string
	Arch             string
	CurrentVersion   string // "" when the upgrade pulls in a new package
	CandidateVersion string
	Origin           string
	Security         *bool // nil when the package manager cannot tell
}

// aptInst matches the "Inst" lines of `apt-get -s dist-upgrade`:
//
//	Inst libc6 [2.36-9] (2.36-9+deb12u15 Debian-Security:12/oldstable-security [amd64])
//	Inst libdb5.3t64 (5.3.28+dfsg2-7 Ubuntu:24.04/noble [amd64])
//
// The installed version in brackets is missing for newly installed packages.
var aptInst = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) (.*) \[([^\]]+)\]\)`)

// ParseAptSimulation parses `apt-get -s dist-upgrade`. An update is a
// security update when one of its origins is a "-security" suite
// (Debian-Security:12/stable-security, Ubuntu:24.04/noble-security).
func ParseAptSimulation(r io.Reader) ([]Update, error) {
	var out []Update
	sc := newLineScanner(r)
	for sc.Scan() {
		m := aptInst.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		name, _, _ := strings.Cut(m[1], ":") // multiarch: "libc6:i386"
		security := strings.Contains(strings.ToLower(m[4]), "-security")
		out = append(out, Update{
			Name: name, Arch: m[5], CurrentVersion: m[2], CandidateVersion: m[3],
			Origin: m[4], Security: &security,
		})
	}
	return sortUpdates(out), sc.Err()
}

// ParseDnfCheckUpdate parses `dnf -q check-update`: "name.arch version repo"
// per line. A name too long for its column is printed on a line of its own,
// with the rest on the next line. The "Obsoleting Packages" section at the
// end lists replacements, not updates, and is skipped.
func ParseDnfCheckUpdate(r io.Reader) ([]Update, error) {
	var out []Update
	var carry string
	sc := newLineScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Obsoleting Packages") {
			break
		}
		f := strings.Fields(line)
		if carry != "" {
			f = append([]string{carry}, f...)
			carry = ""
		}
		switch {
		case len(f) == 1 && strings.Contains(f[0], "."):
			carry = f[0]
			continue
		case len(f) != 3 || strings.HasSuffix(f[0], ":"):
			continue // blank lines, "Security: …" notes
		}
		dot := strings.LastIndexByte(f[0], '.')
		if dot <= 0 {
			continue
		}
		out = append(out, Update{Name: f[0][:dot], Arch: f[0][dot+1:], CandidateVersion: f[1], Origin: f[2]})
	}
	return sortUpdates(out), sc.Err()
}

// ParseDnfSecurity parses `dnf -q updateinfo list --updates --security`,
// "ADVISORY SEVERITY/Sec. NEVRA" per line, into the set of "name.arch" that
// have a security advisory.
func ParseDnfSecurity(r io.Reader) (map[string]bool, error) {
	out := map[string]bool{}
	sc := newLineScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 || !strings.HasSuffix(f[1], "Sec.") {
			continue
		}
		nevra := f[2]
		dot := strings.LastIndexByte(nevra, '.')
		if dot <= 0 {
			continue
		}
		parts := strings.Split(nevra[:dot], "-")
		if len(parts) < 3 {
			continue
		}
		out[strings.Join(parts[:len(parts)-2], "-")+"."+nevra[dot+1:]] = true
	}
	return out, sc.Err()
}

// ParseAPKUpgradable parses `apk list --upgradable`:
//
//	libssl3-3.3.7-r0 x86_64 {openssl} (Apache-2.0) [upgradable from: libssl3-3.3.0-r2]
//
// apk has no security metadata, so Security stays nil.
func ParseAPKUpgradable(r io.Reader) ([]Update, error) {
	const marker = "[upgradable from: "
	var out []Update
	sc := newLineScanner(r)
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, marker)
		f := strings.Fields(line)
		if i < 0 || len(f) < 2 {
			continue
		}
		name, candidate, ok := splitAPKVersion(f[0])
		if !ok {
			continue
		}
		installed := strings.TrimSuffix(strings.TrimSpace(line[i+len(marker):]), "]")
		_, current, ok := splitAPKVersion(installed)
		if !ok {
			continue
		}
		out = append(out, Update{Name: name, Arch: f[1], CurrentVersion: current, CandidateVersion: candidate})
	}
	return sortUpdates(out), sc.Err()
}

// splitAPKVersion splits "name-with-dashes-1.2.5-r0": the version is the
// last two dash-separated parts.
func splitAPKVersion(s string) (name, version string, ok bool) {
	parts := strings.Split(s, "-")
	if len(parts) < 3 {
		return "", "", false
	}
	return strings.Join(parts[:len(parts)-2], "-"), strings.Join(parts[len(parts)-2:], "-"), true
}

func sortUpdates(u []Update) []Update {
	sort.Slice(u, func(i, j int) bool {
		if u[i].Name != u[j].Name {
			return u[i].Name < u[j].Name
		}
		return u[i].Arch < u[j].Arch
	})
	return u
}
