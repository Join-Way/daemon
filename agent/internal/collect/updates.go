package collect

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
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

// UpdatesReport is what the agent knows about pending updates and the
// reboot state. Error says why Updates could not be read; the list is then
// empty and means "unknown".
type UpdatesReport struct {
	Manager    string
	Updates    []Update
	Error      string
	MetadataAt *time.Time // when the package lists were last refreshed, roughly
	Reboot     Reboot
}

// Updates reads pending updates with the host's package manager, from its
// local metadata only: it never refreshes it. installed is the inventory
// from the same tick, used where the tool does not print installed
// versions (dnf). It returns nil when the host has no supported tool.
func (c *Collector) Updates(ctx context.Context, installed []Package) *UpdatesReport {
	var r *UpdatesReport
	switch c.PackageManager() {
	case ManagerDpkg:
		if !c.LookPath("apt-get") {
			return nil
		}
		r = c.aptUpdates(ctx)
	case ManagerRPM:
		switch {
		case c.LookPath("dnf"):
			r = c.dnfUpdates(ctx, "dnf", installed)
		case c.LookPath("yum"):
			r = c.dnfUpdates(ctx, "yum", installed)
		default:
			return nil
		}
	case ManagerAPK:
		r = c.apkUpdates(ctx)
	default:
		return nil
	}
	r.Reboot = c.Reboot(ctx)
	return r
}

func (c *Collector) aptUpdates(ctx context.Context) *UpdatesReport {
	r := &UpdatesReport{Manager: "apt", MetadataAt: c.newestMTime(
		"/var/lib/apt/lists", "/var/lib/apt/lists/partial",
		"/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/periodic/update-stamp",
	)}
	out, err := c.Run(ctx, "apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade")
	if err != nil {
		r.Error = err.Error()
		return r
	}
	if r.Updates, err = ParseAptSimulation(bytes.NewReader(out)); err != nil {
		r.Error, r.Updates = err.Error(), nil
	}
	return r
}

// dnfUpdates uses -C: read the system cache as an ordinary user, never
// download metadata.
func (c *Collector) dnfUpdates(ctx context.Context, tool string, installed []Package) *UpdatesReport {
	r := &UpdatesReport{Manager: tool, MetadataAt: c.newestMTime(c.glob("/var/cache/dnf/*.solv")...)}
	out, err := c.Run(ctx, tool, "-C", "-q", "check-update")
	if code := exitCode(err); code != 0 && code != 100 { // 100: updates available
		r.Error = err.Error()
		return r
	}
	list, err := ParseDnfCheckUpdate(bytes.NewReader(out))
	if err != nil {
		r.Error = err.Error()
		return r
	}
	versions := make(map[string]string, len(installed))
	for _, p := range installed {
		versions[p.Name+"."+p.Arch] = p.Version
	}
	// Without updateinfo (no advisories in the repos, or an old yum) the
	// security flag stays unknown rather than false.
	var security map[string]bool
	if secOut, err := c.Run(ctx, tool, "-C", "-q", "updateinfo", "list", "--updates", "--security"); err == nil {
		security, _ = ParseDnfSecurity(bytes.NewReader(secOut))
	}
	for i := range list {
		key := list[i].Name + "." + list[i].Arch
		list[i].CurrentVersion = versions[key]
		if security != nil {
			s := security[key]
			list[i].Security = &s
		}
	}
	r.Updates = list
	return r
}

func (c *Collector) apkUpdates(ctx context.Context) *UpdatesReport {
	indexes := c.glob("/var/cache/apk/APKINDEX.*.tar.gz")
	r := &UpdatesReport{Manager: "apk", MetadataAt: c.newestMTime(indexes...)}
	if len(indexes) == 0 {
		// apk then prints warnings and an empty list, which would read as
		// "up to date".
		r.Error = "no local package index in /var/cache/apk; run apk update"
		return r
	}
	out, err := c.Run(ctx, "apk", "list", "--upgradable")
	if err != nil {
		r.Error = err.Error()
		return r
	}
	if r.Updates, err = ParseAPKUpgradable(bytes.NewReader(out)); err != nil {
		r.Error, r.Updates = err.Error(), nil
	}
	return r
}

// glob returns host paths (as given, without Root) that match pattern.
func (c *Collector) glob(pattern string) []string {
	matches, err := filepath.Glob(c.path(pattern))
	if err != nil {
		return nil
	}
	out := make([]string, len(matches))
	for i, m := range matches {
		rel, err := filepath.Rel(c.path("/"), m)
		if err != nil {
			continue
		}
		out[i] = "/" + filepath.ToSlash(rel)
	}
	return out
}

// newestMTime is the latest modification time among the paths that exist.
func (c *Collector) newestMTime(paths ...string) *time.Time {
	var newest *time.Time
	for _, p := range paths {
		if p == "" {
			continue
		}
		fi, err := os.Stat(c.path(p))
		if err != nil {
			continue
		}
		if t := fi.ModTime().UTC(); newest == nil || t.After(*newest) {
			newest = &t
		}
	}
	return newest
}

// packageStateFiles change when packages are installed or removed, or when
// the package lists are refreshed.
var packageStateFiles = []string{
	"/var/lib/dpkg/status", "/var/lib/apt/lists", "/var/lib/apt/lists/partial",
	"/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages",
	"/lib/apk/db/installed",
	"/run/reboot-required",
}

// PackageStateStamp is the newest modification time of the package
// database and lists, or the zero time when none exist. The agent sends the
// inventory early when it changes, so an upgrade shows up within a
// heartbeat rather than an hour. It only stats files.
func (c *Collector) PackageStateStamp() time.Time {
	if t := c.newestMTime(append(packageStateFiles, c.glob("/var/cache/dnf/*.solv")...)...); t != nil {
		return *t
	}
	return time.Time{}
}
