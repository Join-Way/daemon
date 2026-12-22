package collect

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func openTestdata(t *testing.T, name string) *os.File {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseOSRelease(t *testing.T) {
	tests := []struct {
		file string
		want string
	}{
		{"os-release-ubuntu", "Ubuntu 24.04.1 LTS"},
		{"os-release-alpine", "Alpine Linux v3.20"},
		{"os-release-noprettyname", "rocky 9.4"},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			fields, err := ParseOSRelease(openTestdata(t, tt.file))
			if err != nil {
				t.Fatal(err)
			}
			if got := OSName(fields); got != tt.want {
				t.Errorf("OSName = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseOSReleaseQuotes(t *testing.T) {
	fields, err := ParseOSRelease(openTestdata(t, "os-release-alpine"))
	if err != nil {
		t.Fatal(err)
	}
	if got := fields["BUG_REPORT_URL"]; got != "https://gitlab.alpinelinux.org/alpine/aports/-/issues" {
		t.Errorf("single-quoted value = %q", got)
	}
	if _, ok := fields["# a comment line"]; ok {
		t.Error("comment parsed as a field")
	}
}

func TestParseMemInfo(t *testing.T) {
	mi, err := ParseMemInfo(openTestdata(t, "meminfo"))
	if err != nil {
		t.Fatal(err)
	}
	want := MemInfo{TotalBytes: 8130212 * 1024, AvailableBytes: 5893412 * 1024}
	if mi != want {
		t.Errorf("got %+v, want %+v", mi, want)
	}
}

func TestParseMemInfoOldKernelEstimatesAvailable(t *testing.T) {
	in := "MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 20 kB\nCached: 300 kB\n"
	mi, err := ParseMemInfo(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if mi.AvailableBytes != 420*1024 {
		t.Errorf("available = %d", mi.AvailableBytes)
	}
}

func TestParseMemInfoMissingTotal(t *testing.T) {
	if _, err := ParseMemInfo(strings.NewReader("MemFree: 1 kB\n")); err == nil {
		t.Error("want error without MemTotal")
	}
}

func TestParseLoadAvgAndUptime(t *testing.T) {
	load, err := ParseLoadAvg(string(readTestdata(t, "loadavg")))
	if err != nil || load != 0.42 {
		t.Errorf("load = %v, %v", load, err)
	}
	up, err := ParseUptime(string(readTestdata(t, "uptime")))
	if err != nil || up != 3600 {
		t.Errorf("uptime = %v, %v", up, err)
	}
	if _, err := ParseLoadAvg(""); err == nil {
		t.Error("empty loadavg: want error")
	}
	if _, err := ParseUptime("-5 1"); err == nil {
		t.Error("negative uptime: want error")
	}
}

func TestParseDpkg(t *testing.T) {
	got, err := ParseDpkg(openTestdata(t, "dpkg-query"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{
		{Name: "bash", Version: "5.2.21-2ubuntu4", Arch: "amd64"},
		{Name: "libc6", Version: "2.39-0ubuntu8.3", Arch: "amd64"},
		{Name: "libc6", Version: "2.39-0ubuntu8.3", Arch: "i386"},
		{Name: "openssl", Version: "3.0.13-0ubuntu3.4", Arch: "amd64"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestParseRPM(t *testing.T) {
	got, err := ParseRPM(openTestdata(t, "rpm-qa"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{
		{Name: "bash", Version: "5.1.8-9.el9", Arch: "x86_64"},
		{Name: "glibc", Version: "2.34-100.el9_4.2", Arch: "x86_64"},
		{Name: "kernel-core", Version: "5.14.0-427.13.1.el9_4", Arch: "x86_64"},
		{Name: "openssl", Version: "1:3.0.7-27.el9", Arch: "x86_64"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestParseAPK(t *testing.T) {
	got, err := ParseAPK(openTestdata(t, "apk-list"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{
		{Name: "alpine-baselayout", Version: "3.6.5-r0", Arch: "x86_64"},
		{Name: "busybox", Version: "1.36.1-r29", Arch: "x86_64"},
		{Name: "ca-certificates-bundle", Version: "20240705-r0", Arch: "x86_64", SourceName: "ca-certificates"},
		{Name: "libcrypto3", Version: "3.3.2-r0", Arch: "x86_64", SourceName: "openssl"},
		{Name: "musl", Version: "1.2.5-r0", Arch: "x86_64"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestDetectManagerAndList(t *testing.T) {
	has := func(names ...string) LookPath {
		return func(n string) bool {
			for _, x := range names {
				if x == n {
					return true
				}
			}
			return false
		}
	}
	if got := DetectManager(has("rpm", "apk")); got != ManagerRPM {
		t.Errorf("got %q", got)
	}
	if got := DetectManager(has("dpkg-query", "rpm")); got != ManagerDpkg {
		t.Errorf("got %q", got)
	}
	if got := DetectManager(has()); got != ManagerNone {
		t.Errorf("got %q", got)
	}

	var gotArgs []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		gotArgs = append([]string{name}, args...)
		return readTestdata(t, "apk-list"), nil
	}
	pkgs, err := ListPackages(context.Background(), run, ManagerAPK)
	if err != nil || len(pkgs) != 5 {
		t.Fatalf("pkgs=%d err=%v", len(pkgs), err)
	}
	if strings.Join(gotArgs, " ") != "apk list --installed" {
		t.Errorf("ran %q", gotArgs)
	}
	if _, err := ListPackages(context.Background(), run, ManagerNone); !errors.Is(err, ErrNoPackageManager) {
		t.Errorf("err = %v", err)
	}
}

// fakeRoot builds a minimal Linux-like tree under a temp dir.
func fakeRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, content := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func testCollector(root string) *Collector {
	return &Collector{
		Root:     root,
		Run:      func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("no") },
		LookPath: func(string) bool { return false },
		Hostname: func() (string, error) { return "web-1", nil },
		StatFS:   func(string) (uint64, uint64, error) { return 100, 40, nil },
	}
}

func TestCollectorHostAndMetrics(t *testing.T) {
	root := fakeRoot(t, map[string]string{
		"/etc/os-release":            string(readTestdata(t, "os-release-ubuntu")),
		"/proc/sys/kernel/osrelease": "6.8.0-45-generic\n",
		"/proc/meminfo":              string(readTestdata(t, "meminfo")),
		"/proc/loadavg":              string(readTestdata(t, "loadavg")),
		"/proc/uptime":               string(readTestdata(t, "uptime")),
	})
	c := testCollector(root)

	h := c.Host("1.2.3")
	if h.Hostname != "web-1" || h.OS != "Ubuntu 24.04.1 LTS" || h.Kernel != "6.8.0-45-generic" ||
		h.AgentVersion != "1.2.3" || h.Arch != runtime.GOARCH {
		t.Errorf("host = %+v", h)
	}

	m := c.Metrics("/")
	if m.UptimeSeconds != 3600 || m.Load1 != 0.42 || m.MemTotalBytes != 8130212*1024 ||
		m.DiskTotalBytes != 100 || m.DiskFreeBytes != 40 || m.CPUCount < 1 {
		t.Errorf("metrics = %+v", m)
	}
}

func TestCollectorMissingSourcesYieldZeros(t *testing.T) {
	c := testCollector(t.TempDir())
	c.StatFS = func(string) (uint64, uint64, error) { return 0, 0, errors.ErrUnsupported }
	m := c.Metrics("/")
	if m.UptimeSeconds != 0 || m.Load1 != 0 || m.MemTotalBytes != 0 || m.DiskTotalBytes != 0 {
		t.Errorf("want zeros, got %+v", m)
	}
	h := c.Host("v")
	if h.OS != "" || h.Kernel != "" || h.Hostname != "web-1" {
		t.Errorf("host = %+v", h)
	}
}

func TestAuthLogsDetection(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"journald", map[string]string{"/var/log/journal/abc123/system.journal": "x"}, AuthLogsJournald},
		{"volatile journald", map[string]string{"/run/log/journal/abc/system.journal": "x"}, AuthLogsJournald},
		{"debian text log", map[string]string{"/var/log/auth.log": "x"}, AuthLogsAuthLog},
		{"rhel text log", map[string]string{"/var/log/secure": ""}, AuthLogsSecure},
		{"nothing", nil, AuthLogsNone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := testCollector(fakeRoot(t, tt.files))
			if got := c.AuthLogs(); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAuthLogsUnreadableIsNone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not enforce Unix file modes")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	root := fakeRoot(t, map[string]string{"/var/log/secure": "secret"})
	if err := os.Chmod(filepath.Join(root, "var", "log", "secure"), 0o000); err != nil {
		t.Fatal(err)
	}
	if got := testCollector(root).AuthLogs(); got != AuthLogsNone {
		t.Errorf("got %q, want none: the file exists but is not readable", got)
	}
}

// Real package manager output (debian:12, ubuntu:24.04, rockylinux:9,
// alpine:3.20 containers) with the source package fields.
func TestParseSourcePackages(t *testing.T) {
	tests := []struct {
		file  string
		parse func(io.Reader) ([]Package, error)
		// want maps a package to {source name, source version}.
		want map[string][2]string
	}{
		{"dpkg-query-source-debian12", ParseDpkg, map[string][2]string{
			"bash":        {"", "5.2.15-2"}, // binNMU: +b13 is not in the source
			"bsdutils":    {"util-linux", "2.38.1-5+deb12u4"},
			"gcc-12-base": {"gcc-12", ""},
			"libc6":       {"glibc", ""},
			"libcap2":     {"", "1:2.66-4+deb12u3"},
		}},
		{"dpkg-query-source-ubuntu2404", ParseDpkg, map[string][2]string{
			"coreutils":  {"", ""},
			"gpgv":       {"gnupg2", ""},
			"libattr1":   {"attr", ""},
			"libssl3t64": {"openssl", ""},
		}},
		{"rpm-qa-source-rocky9", ParseRPM, map[string][2]string{
			"bash":          {"", ""},
			"device-mapper": {"lvm2", "2.03.33-6.el9"},
			"krb5-libs":     {"krb5", ""},
			"openssl-libs":  {"openssl", ""}, // epoch 1 stays with the package version
			"perl-Errno":    {"perl", "5.32.1-484.el9_8"},
			"perl-libs":     {"perl", ""},
		}},
		{"apk-list-source-alpine320", ParseAPK, map[string][2]string{
			"alpine-baselayout-data": {"alpine-baselayout", ""},
			"busybox-binsh":          {"busybox", ""},
			"libssl3":                {"openssl", ""},
			"musl":                   {"", ""},
			"scanelf":                {"pax-utils", ""},
			"ssl_client":             {"busybox", ""},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			pkgs, err := tt.parse(openTestdata(t, tt.file))
			if err != nil {
				t.Fatal(err)
			}
			got := make(map[string][2]string, len(pkgs))
			for _, p := range pkgs {
				got[p.Name] = [2]string{p.SourceName, p.SourceVersion}
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v\nwant %v", got, tt.want)
			}
		})
	}
}

func TestParseSourceRPM(t *testing.T) {
	tests := []struct {
		in, name, version string
		ok                bool
	}{
		{"openssl-3.5.9-1.el9_9.src.rpm", "openssl", "3.5.9-1.el9_9", true},
		{"xorg-x11-server-1.20.11-24.el9.src.rpm", "xorg-x11-server", "1.20.11-24.el9", true},
		{"kmod-x-1.0-1.el9.nosrc.rpm", "kmod-x", "1.0-1.el9", true},
		{"(none)", "", "", false},
		{"odd.src.rpm", "", "", false},
	}
	for _, tt := range tests {
		name, version, ok := parseSourceRPM(tt.in)
		if name != tt.name || version != tt.version || ok != tt.ok {
			t.Errorf("parseSourceRPM(%q) = %q, %q, %v", tt.in, name, version, ok)
		}
	}
}

func TestHostOSIdentifiers(t *testing.T) {
	tests := []struct {
		name, osRelease, id, versionID string
	}{
		{"debian", "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nVERSION_ID=\"12\"\nID=debian\n", "debian", "12"},
		{"ubuntu", string(readTestdata(t, "os-release-ubuntu")), "ubuntu", "24.04"},
		{"alpine", "ID=alpine\nVERSION_ID=3.20.10\n", "alpine", "3.20.10"},
		{"rocky", "ID=\"rocky\"\nVERSION_ID=\"9.9\"\n", "rocky", "9.9"},
		{"almalinux", "ID=\"almalinux\"\nVERSION_ID=\"9.9\"\n", "almalinux", "9.9"},
		{"rolling release without a version", "ID=arch\n", "arch", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := testCollector(fakeRoot(t, map[string]string{"/etc/os-release": tt.osRelease})).Host("v")
			if h.OSID != tt.id || h.OSVersionID != tt.versionID {
				t.Errorf("got %q %q, want %q %q", h.OSID, h.OSVersionID, tt.id, tt.versionID)
			}
		})
	}
}
