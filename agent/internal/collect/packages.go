package collect

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// Package is one installed package.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
	// SourceName is the source package (apk: origin) and SourceVersion its
	// version. Both are empty when equal to Name and Version (ADR-0006).
	SourceName    string `json:"source_name,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

// Package manager identifiers, also reported as the "packages" capability.
const (
	ManagerDpkg = "dpkg"
	ManagerRPM  = "rpm"
	ManagerAPK  = "apk"
	ManagerNone = "none"
)

// DpkgQueryFormat is the dpkg-query -f format ParseDpkg expects.
const DpkgQueryFormat = `${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${source:Package}\t${source:Version}\n`

// RPMQueryFormat is the rpm --qf format ParseRPM expects.
const RPMQueryFormat = `%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n`

// ParseDpkg parses dpkg-query output in DpkgQueryFormat. Only fully installed
// packages ("ii") are kept: "rc" means removed with config files left behind.
func ParseDpkg(r io.Reader) ([]Package, error) {
	var out []Package
	sc := newLineScanner(r)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 4 || f[0] == "" || f[1] == "" {
			continue
		}
		if !strings.HasPrefix(f[3], "ii") {
			continue
		}
		p := Package{Name: f[0], Version: f[1], Arch: f[2]}
		if len(f) >= 6 {
			p.setSource(f[4], f[5])
		}
		out = append(out, p)
	}
	return sortPackages(out), sc.Err()
}

// ParseRPM parses rpm -qa output in RPMQueryFormat. rpm prints "(none)" for
// missing fields: a missing epoch is simply omitted; lines with any other
// missing field (such as gpg-pubkey pseudo-packages without an arch) are skipped.
func ParseRPM(r io.Reader) ([]Package, error) {
	const none = "(none)"
	var out []Package
	sc := newLineScanner(r)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 5 {
			continue
		}
		name, epoch, version, release, arch := f[0], f[1], f[2], f[3], f[4]
		if name == "" || name == none || version == none || release == none || arch == none {
			continue
		}
		v := version + "-" + release
		if epoch != none && epoch != "" && epoch != "0" {
			v = epoch + ":" + v
		}
		p := Package{Name: name, Version: v, Arch: arch}
		if len(f) >= 6 {
			if src, srcVersion, ok := parseSourceRPM(f[5]); ok {
				// The source epoch is unknown, so a source version that
				// matches the package's is left empty: the package version,
				// with its epoch, then stands for both.
				if srcVersion == version+"-"+release {
					srcVersion = ""
				}
				p.setSource(src, srcVersion)
			}
		}
		out = append(out, p)
	}
	return sortPackages(out), sc.Err()
}

// parseSourceRPM splits "name-version-release.src.rpm" (or ".nosrc.rpm") into
// the name and "version-release". The name may contain dashes.
func parseSourceRPM(s string) (name, version string, ok bool) {
	base, ok := strings.CutSuffix(s, ".src.rpm")
	if !ok {
		base, ok = strings.CutSuffix(s, ".nosrc.rpm")
	}
	if !ok {
		return "", "", false
	}
	parts := strings.Split(base, "-")
	if len(parts) < 3 {
		return "", "", false
	}
	n := len(parts) - 2
	return strings.Join(parts[:n], "-"), strings.Join(parts[n:], "-"), true
}

// setSource records the source package, leaving out what repeats the package.
func (p *Package) setSource(name, version string) {
	if name != p.Name {
		p.SourceName = name
	}
	if version != p.Version {
		p.SourceVersion = version
	}
}

// ParseAPK parses `apk list --installed`. Lines look like
// "name-with-dashes-1.2.5-r0 x86_64 {origin} (license) [installed]": the
// version is the last two dash-separated parts of the first field.
func ParseAPK(r io.Reader) ([]Package, error) {
	var out []Package
	sc := newLineScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasSuffix(strings.TrimSpace(line), "[installed]") {
			continue // warnings and other noise
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		parts := strings.Split(f[0], "-")
		if len(parts) < 3 {
			continue
		}
		name := strings.Join(parts[:len(parts)-2], "-")
		version := strings.Join(parts[len(parts)-2:], "-")
		p := Package{Name: name, Version: version, Arch: f[1]}
		// The origin is built at the same version as its subpackages.
		if len(f) >= 3 {
			if origin, ok := strings.CutPrefix(f[2], "{"); ok {
				p.setSource(strings.TrimSuffix(origin, "}"), version)
			}
		}
		out = append(out, p)
	}
	return sortPackages(out), sc.Err()
}

func newLineScanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	return sc
}

func sortPackages(p []Package) []Package {
	sort.Slice(p, func(i, j int) bool {
		if p[i].Name != p[j].Name {
			return p[i].Name < p[j].Name
		}
		return p[i].Arch < p[j].Arch
	})
	return p
}

// Runner runs a command and returns its stdout. Tests replace it.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ExitError is a command that ran and exited non-zero. Some tools use exit
// codes for answers (dnf check-update exits 100 when updates exist), so
// callers can tell this apart from a command that could not run at all.
type ExitError struct {
	Name   string
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("%s: exit status %d: %s", e.Name, e.Code, e.Stderr)
}

// exitCode is 0 for nil, the code of an *ExitError, and -1 for any other
// error (the command could not run).
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var e *ExitError
	if errors.As(err, &e) {
		return e.Code
	}
	return -1
}

// maxStderr bounds the stderr kept in an error message.
const maxStderr = 300

// ExecRunner runs real commands with a timeout, without a shell and in the
// C locale, so their output parses the same on every host. On a non-zero
// exit it returns the stdout it got and an *ExitError.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var stdout, stderr bytes.Buffer
	// Only called with fixed package-manager commands from this package; no shell.
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // see above
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && ctx.Err() == nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > maxStderr {
			msg = msg[:maxStderr]
		}
		return stdout.Bytes(), &ExitError{Name: name, Code: exit.ExitCode(), Stderr: msg}
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return stdout.Bytes(), nil
}

// LookPath reports whether a command exists. Tests replace it.
type LookPath func(name string) bool

// ExecLookPath uses exec.LookPath.
func ExecLookPath(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// ErrNoPackageManager means none of dpkg, rpm or apk was found.
var ErrNoPackageManager = errors.New("no supported package manager found")

// DetectManager returns the host's package manager, preferring dpkg, then rpm, then apk.
func DetectManager(look LookPath) string {
	switch {
	case look("dpkg-query"):
		return ManagerDpkg
	case look("rpm"):
		return ManagerRPM
	case look("apk"):
		return ManagerAPK
	default:
		return ManagerNone
	}
}

// ListPackages queries the given package manager. It only reads.
func ListPackages(ctx context.Context, run Runner, manager string) ([]Package, error) {
	var (
		out   []byte
		err   error
		parse func(io.Reader) ([]Package, error)
	)
	switch manager {
	case ManagerDpkg:
		out, err = run(ctx, "dpkg-query", "-W", "-f", DpkgQueryFormat)
		parse = ParseDpkg
	case ManagerRPM:
		out, err = run(ctx, "rpm", "-qa", "--qf", RPMQueryFormat)
		parse = ParseRPM
	case ManagerAPK:
		out, err = run(ctx, "apk", "list", "--installed")
		parse = ParseAPK
	default:
		return nil, ErrNoPackageManager
	}
	if err != nil {
		return nil, err
	}
	return parse(bytes.NewReader(out))
}
