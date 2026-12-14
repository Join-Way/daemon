package collect

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func find(t *testing.T, list []Update, name string) Update {
	t.Helper()
	for _, u := range list {
		if u.Name == name {
			return u
		}
	}
	t.Fatalf("%s not in %d updates", name, len(list))
	return Update{}
}

func isTrue(b *bool) bool  { return b != nil && *b }
func isFalse(b *bool) bool { return b != nil && !*b }

func TestParseAptSimulationDebian(t *testing.T) {
	list, err := ParseAptSimulation(openTestdata(t, "apt-get-sim-debian12"))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 49 { // "49 upgraded, 0 newly installed"
		t.Fatalf("got %d updates, want 49", len(list))
	}
	libc := find(t, list, "libc6")
	if libc.CurrentVersion != "2.36-9" || libc.CandidateVersion != "2.36-9+deb12u15" || libc.Arch != "amd64" ||
		libc.Origin != "Debian-Security:12/oldstable-security" || !isTrue(libc.Security) {
		t.Errorf("libc6: %+v", libc)
	}
	if bash := find(t, list, "bash"); bash.CurrentVersion != "5.2.15-2+b2" || !isFalse(bash.Security) {
		t.Errorf("bash: %+v", bash)
	}
	// Two origins, one of them a security suite.
	if g := find(t, list, "libgcrypt20"); !isTrue(g.Security) || !strings.Contains(g.Origin, ", ") {
		t.Errorf("libgcrypt20: %+v", g)
	}
	// An epoch stays part of the version; tzdata is "all".
	if b := find(t, list, "bsdutils"); b.CurrentVersion != "1:2.38.1-5+b1" || b.CandidateVersion != "1:2.38.1-5+deb12u4" {
		t.Errorf("bsdutils: %+v", b)
	}
	if tz := find(t, list, "tzdata"); tz.Arch != "all" {
		t.Errorf("tzdata: %+v", tz)
	}
}

func TestParseAptSimulationUbuntuNewPackage(t *testing.T) {
	list, err := ParseAptSimulation(openTestdata(t, "apt-get-sim-ubuntu2404"))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 68 { // 67 upgraded, 1 newly installed
		t.Fatalf("got %d updates, want 68", len(list))
	}
	if n := find(t, list, "libdb5.3t64"); n.CurrentVersion != "" || n.CandidateVersion == "" {
		t.Errorf("new package: %+v", n)
	}
	if g := find(t, list, "gcc-14-base"); g.CurrentVersion != "14-20240412-0ubuntu1" || !isTrue(g.Security) {
		t.Errorf("gcc-14-base: %+v", g)
	}
	if b := find(t, list, "base-files"); !isFalse(b.Security) || b.Origin != "Ubuntu:24.04/noble-updates" {
		t.Errorf("base-files: %+v", b)
	}
}

func TestParseAptSimulationMultiarch(t *testing.T) {
	in := "Inst libc6:i386 [2.36-9] (2.36-9+deb12u15 Debian:12.15/oldstable [i386])\n" +
		"Conf libc6:i386 (2.36-9+deb12u15 Debian:12.15/oldstable [i386])\n"
	list, err := ParseAptSimulation(strings.NewReader(in))
	if err != nil || len(list) != 1 || list[0].Name != "libc6" || list[0].Arch != "i386" {
		t.Fatalf("%+v %v", list, err)
	}
}

func TestParseDnfCheckUpdate(t *testing.T) {
	list, err := ParseDnfCheckUpdate(openTestdata(t, "dnf-check-update-rocky9"))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 112 {
		t.Fatalf("got %d updates, want 112", len(list))
	}
	if v := find(t, list, "vim-minimal"); v.Arch != "x86_64" || v.CandidateVersion != "2:8.2.2637-44.el9_9" || v.Origin != "baseos" {
		t.Errorf("vim-minimal: %+v", v)
	}
	if v := find(t, list, "ca-certificates"); v.Arch != "noarch" || v.Security != nil || v.CurrentVersion != "" {
		t.Errorf("ca-certificates: %+v", v)
	}
}

func TestParseDnfCheckUpdateWrappedAndObsoletes(t *testing.T) {
	in := "\n" +
		"python3-a-very-long-package-name-that-wraps.noarch\n" +
		"                                1.2-3.el9                  appstream\n" +
		"bash.x86_64                     5.1.8-9.el9                baseos\n" +
		"Security: kernel-core-5.14.0-362.el9.x86_64 is an installed security update\n" +
		"Obsoleting Packages\n" +
		"grub2-tools.x86_64              1:2.06-77.el9              baseos\n" +
		"    grub2-tools.x86_64          1:2.06-70.el9              @baseos\n"
	list, err := ParseDnfCheckUpdate(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Name != "bash" || list[1].Name != "python3-a-very-long-package-name-that-wraps" ||
		list[1].CandidateVersion != "1.2-3.el9" || list[1].Origin != "appstream" {
		t.Fatalf("%+v", list)
	}
}

func TestParseDnfSecurity(t *testing.T) {
	sec, err := ParseDnfSecurity(openTestdata(t, "dnf-updateinfo-security-rocky9"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"binutils.x86_64", "ca-certificates.noarch", "curl-minimal.x86_64", "coreutils-single.x86_64"} {
		if !sec[want] {
			t.Errorf("%s not marked as security", want)
		}
	}
	if sec["alternatives.x86_64"] || sec["basesystem.noarch"] {
		t.Errorf("non-security packages marked: %v", sec)
	}
}

func TestParseAPKUpgradable(t *testing.T) {
	list, err := ParseAPKUpgradable(openTestdata(t, "apk-list-upgradable"))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 10 {
		t.Fatalf("got %d updates, want 10", len(list))
	}
	ssl := find(t, list, "libssl3")
	if ssl.CurrentVersion != "3.3.0-r2" || ssl.CandidateVersion != "3.3.7-r0" || ssl.Arch != "x86_64" || ssl.Security != nil {
		t.Errorf("libssl3: %+v", ssl)
	}
	if b := find(t, list, "ca-certificates-bundle"); b.CurrentVersion != "20240226-r0" || b.CandidateVersion != "20261020-r0" {
		t.Errorf("ca-certificates-bundle: %+v", b)
	}
}

func TestParseAPKUpgradableIgnoresWarnings(t *testing.T) {
	in := "WARNING: opening from cache https://dl-cdn.alpinelinux.org/alpine/v3.20/main: No such file or directory\n"
	list, err := ParseAPKUpgradable(strings.NewReader(in))
	if err != nil || len(list) != 0 {
		t.Fatalf("%+v %v", list, err)
	}
}

// fakeTools makes a collector whose commands answer from a table.
func fakeTools(t *testing.T, root string, have []string, answers map[string]func() ([]byte, error)) *Collector {
	t.Helper()
	c := testCollector(root)
	c.LookPath = func(name string) bool {
		for _, h := range have {
			if h == name {
				return true
			}
		}
		return false
	}
	c.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmd := strings.Join(append([]string{name}, args...), " ")
		answer, ok := answers[cmd]
		if !ok {
			t.Errorf("unexpected command %q", cmd)
			return nil, errors.New("unexpected command")
		}
		return answer()
	}
	return c
}

func ok(b []byte) func() ([]byte, error) { return func() ([]byte, error) { return b, nil } }

const aptCmd = "apt-get -s -o Debug::NoLocking=1 dist-upgrade"

func TestUpdatesApt(t *testing.T) {
	root := fakeRoot(t, map[string]string{"/var/lib/apt/periodic/update-success-stamp": ""})
	c := fakeTools(t, root, []string{"dpkg-query", "apt-get"}, map[string]func() ([]byte, error){
		aptCmd: ok(readTestdata(t, "apt-get-sim-debian12")),
	})
	r := c.Updates(context.Background(), nil)
	if r == nil || r.Manager != "apt" || r.Error != "" || len(r.Updates) != 49 || r.MetadataAt == nil {
		t.Fatalf("%+v", r)
	}
}

func TestUpdatesAptFailure(t *testing.T) {
	c := fakeTools(t, t.TempDir(), []string{"dpkg-query", "apt-get"}, map[string]func() ([]byte, error){
		aptCmd: func() ([]byte, error) {
			return nil, &ExitError{Name: "apt-get", Code: 100, Stderr: "E: The package lists or status file could not be parsed or opened."}
		},
	})
	r := c.Updates(context.Background(), nil)
	if r == nil || !strings.Contains(r.Error, "could not be parsed") || r.Updates != nil || r.MetadataAt != nil {
		t.Fatalf("%+v", r)
	}
}

func TestUpdatesDnf(t *testing.T) {
	root := fakeRoot(t, map[string]string{"/var/cache/dnf/baseos.solv": "x"})
	installed := []Package{{Name: "vim-minimal", Version: "2:8.2.2637-20.el9_1", Arch: "x86_64"}}
	c := fakeTools(t, root, []string{"rpm", "dnf"}, map[string]func() ([]byte, error){
		"dnf -C -q check-update": func() ([]byte, error) {
			return readTestdata(t, "dnf-check-update-rocky9"), &ExitError{Name: "dnf", Code: 100}
		},
		"dnf -C -q updateinfo list --updates --security": ok(readTestdata(t, "dnf-updateinfo-security-rocky9")),
	})
	r := c.Updates(context.Background(), installed)
	if r == nil || r.Manager != "dnf" || r.Error != "" || len(r.Updates) != 112 || r.MetadataAt == nil {
		t.Fatalf("%+v", r)
	}
	if v := find(t, r.Updates, "vim-minimal"); v.CurrentVersion != "2:8.2.2637-20.el9_1" || v.Security == nil {
		t.Errorf("vim-minimal: %+v", v)
	}
	if v := find(t, r.Updates, "curl-minimal"); !isTrue(v.Security) {
		t.Errorf("curl-minimal: %+v", v)
	}
	if v := find(t, r.Updates, "alternatives"); !isFalse(v.Security) {
		t.Errorf("alternatives: %+v", v)
	}
}

func TestUpdatesDnfWithoutUpdateinfo(t *testing.T) {
	c := fakeTools(t, t.TempDir(), []string{"rpm", "dnf"}, map[string]func() ([]byte, error){
		"dnf -C -q check-update": func() ([]byte, error) {
			return []byte("bash.x86_64  5.1.8-9.el9  baseos\n"), &ExitError{Name: "dnf", Code: 100}
		},
		"dnf -C -q updateinfo list --updates --security": func() ([]byte, error) {
			return nil, &ExitError{Name: "dnf", Code: 1}
		},
	})
	r := c.Updates(context.Background(), nil)
	if r == nil || len(r.Updates) != 1 || r.Updates[0].Security != nil {
		t.Fatalf("security must stay unknown: %+v", r)
	}
}

func TestUpdatesDnfUpToDateAndBroken(t *testing.T) {
	answers := map[string]func() ([]byte, error){
		"dnf -C -q check-update":                         ok(nil),
		"dnf -C -q updateinfo list --updates --security": ok(nil),
	}
	c := fakeTools(t, t.TempDir(), []string{"rpm", "dnf"}, answers)
	if r := c.Updates(context.Background(), nil); r == nil || r.Error != "" || len(r.Updates) != 0 {
		t.Fatalf("up to date: %+v", r)
	}
	answers["dnf -C -q check-update"] = func() ([]byte, error) {
		return nil, &ExitError{Name: "dnf", Code: 1, Stderr: "Error: Cache-only enabled but no cache for 'baseos'"}
	}
	if r := c.Updates(context.Background(), nil); r == nil || !strings.Contains(r.Error, "no cache") {
		t.Fatalf("broken: %+v", r)
	}
}

func TestUpdatesApk(t *testing.T) {
	c := fakeTools(t, t.TempDir(), []string{"apk"}, nil)
	if r := c.Updates(context.Background(), nil); r == nil || !strings.Contains(r.Error, "apk update") {
		t.Fatalf("no index: %+v", r)
	}

	root := fakeRoot(t, map[string]string{"/var/cache/apk/APKINDEX.4a3f9d1c.tar.gz": "x"})
	c = fakeTools(t, root, []string{"apk"}, map[string]func() ([]byte, error){
		"apk list --upgradable": ok(readTestdata(t, "apk-list-upgradable")),
	})
	if r := c.Updates(context.Background(), nil); r == nil || r.Error != "" || len(r.Updates) != 10 || r.MetadataAt == nil {
		t.Fatalf("%+v", r)
	}
}

func TestUpdatesWithoutSupportedTool(t *testing.T) {
	// rpm without dnf or yum (for example zypper hosts).
	if r := fakeTools(t, t.TempDir(), []string{"rpm"}, nil).Updates(context.Background(), nil); r != nil {
		t.Fatalf("%+v", r)
	}
	if r := fakeTools(t, t.TempDir(), nil, nil).Updates(context.Background(), nil); r != nil {
		t.Fatalf("%+v", r)
	}
}
