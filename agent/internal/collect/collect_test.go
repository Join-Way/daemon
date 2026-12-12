package collect

import (
	"context"
	"errors"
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
		{"bash", "5.2.21-2ubuntu4", "amd64"},
		{"libc6", "2.39-0ubuntu8.3", "amd64"},
		{"libc6", "2.39-0ubuntu8.3", "i386"},
		{"openssl", "3.0.13-0ubuntu3.4", "amd64"},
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
		{"bash", "5.1.8-9.el9", "x86_64"},
		{"glibc", "2.34-100.el9_4.2", "x86_64"},
		{"kernel-core", "5.14.0-427.13.1.el9_4", "x86_64"},
		{"openssl", "1:3.0.7-27.el9", "x86_64"},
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
		{"alpine-baselayout", "3.6.5-r0", "x86_64"},
		{"busybox", "1.36.1-r29", "x86_64"},
		{"ca-certificates-bundle", "20240705-r0", "x86_64"},
		{"libcrypto3", "3.3.2-r0", "x86_64"},
		{"musl", "1.2.5-r0", "x86_64"},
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
