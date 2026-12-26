package vulns

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// render gives one line per target: "name version source [binaries] kernel".
func render(targets []Target) []string {
	var out []string
	for _, t := range targets {
		line := fmt.Sprintf("%s %s %s %v", t.Name, t.Version, t.Source, t.Binaries)
		if t.Kernel {
			line += " kernel"
		}
		out = append(out, line)
	}
	return out
}

// pkg reads "name version [source [sourceVersion]]", with "-" for an empty
// source name.
func pkg(line string) Package {
	f := strings.Fields(line)
	p := Package{Name: f[0], Version: f[1], Arch: "x86_64"}
	if len(f) > 2 && f[2] != "-" {
		p.SourceName = f[2]
	}
	if len(f) > 3 {
		p.SourceVersion = f[3]
	}
	return p
}

func TestTargets(t *testing.T) {
	// Names, sources and versions as dpkg and rpm report them on real
	// installs of these releases.
	for _, tc := range []struct {
		name, ecosystem, kernel string
		packages, want          []string
	}{
		{
			name: "debian groups by source", ecosystem: "Debian:12",
			packages: []string{
				"libssl3 3.0.11-1 openssl", "openssl 3.0.11-1", "openssl 3.0.11-1",
				"bash 5.2.15-2+b13 - 5.2.15-2", "bsdutils 1:2.38.1-5 util-linux 2.38.1-5",
				"linux-base 4.9",
			},
			want: []string{
				"bash 5.2.15-2 bash [bash]",
				"linux-base 4.9 linux-base [linux-base]",
				"openssl 3.0.11-1 openssl [libssl3 openssl]",
				"util-linux 2.38.1-5 util-linux [bsdutils]",
			},
		},
		{
			// Claiming a kernel source does not get another package past the
			// running kernel filter.
			name: "debian package posing as a kernel source", ecosystem: "Debian:12", kernel: "6.1.0-59-amd64",
			packages: []string{"foo 1.0 linux-aws", "bar 2.0 linux", "linux-base 4.9"},
			want:     []string{"linux-base 4.9 linux-base [linux-base]"},
		},
		{
			name: "debian signed kernel", ecosystem: "Debian:12", kernel: "6.1.0-59-cloud-amd64",
			packages: []string{
				"linux-image-6.1.0-59-cloud-amd64 6.1.195-1 linux-signed-amd64 6.1.195+1",
				"linux-image-6.1.0-50-cloud-amd64 6.1.176-1 linux-signed-amd64 6.1.176+1",
				"linux-image-cloud-amd64 6.1.195-1 linux-signed-amd64 6.1.195+1",
				"linux-headers-6.1.0-59-cloud-amd64 6.1.195-1 linux",
				"linux-libc-dev 6.1.195-1 linux",
				"linux-kbuild-6.1 6.1.195-1 linux",
				"bpftool 7.1.0+6.1.195-1 linux 6.1.195-1",
			},
			want: []string{
				"linux 6.1.195-1 linux [linux-headers-6.1.0-59-cloud-amd64 linux-image-6.1.0-59-cloud-amd64] kernel",
			},
		},
		{
			name: "ubuntu signed hwe kernel", ecosystem: "Ubuntu:22.04:LTS", kernel: "6.8.0-163-generic",
			packages: []string{
				"linux-image-6.8.0-163-generic 6.8.0-163.163~22.04.1 linux-signed-hwe-6.8",
				"linux-modules-6.8.0-163-generic 6.8.0-163.163~22.04.1 linux-hwe-6.8",
				"linux-hwe-6.8-headers-6.8.0-163 6.8.0-163.163~22.04.1 linux-hwe-6.8",
				"linux-image-5.15.0-217-generic 5.15.0-217.227 linux-signed",
				"linux-modules-5.15.0-217-generic 5.15.0-217.227 linux",
				"linux-image-generic-hwe-22.04 6.8.0-163.163~22.04.1 linux-meta-hwe-6.8",
				"linux-firmware 20220329.git681281e4-0ubuntu3",
			},
			want: []string{
				"linux-firmware 20220329.git681281e4-0ubuntu3 linux-firmware [linux-firmware]",
				"linux-hwe-6.8 6.8.0-163.163~22.04.1 linux-hwe-6.8 [linux-image-6.8.0-163-generic linux-modules-6.8.0-163-generic] kernel",
			},
		},
		{
			name: "ubuntu signed kernel", ecosystem: "Ubuntu:24.04:LTS", kernel: "6.8.0-163-generic",
			packages: []string{"linux-image-6.8.0-163-generic 6.8.0-163.163 linux-signed"},
			want:     []string{"linux 6.8.0-163.163 linux [linux-image-6.8.0-163-generic] kernel"},
		},
		{
			name: "container: the running kernel is not installed", ecosystem: "Debian:12", kernel: "6.6.87.2-microsoft-standard-WSL2",
			packages: []string{"linux-libc-dev 6.1.195-1 linux", "linux-image-6.1.0-59-amd64 6.1.195-1 linux-signed-amd64"},
		},
		{
			name: "alpine", ecosystem: "Alpine:v3.18", kernel: "6.1.38-0-lts",
			packages: []string{
				"libcrypto3 3.1.1-r1 openssl", "libssl3 3.1.1-r1 openssl",
				"linux-lts 6.1.38-r0", "linux-virt 6.1.38-r0", "linux-headers 6.3-r0",
				"linux-pam 1.5.2-r10", "linux-firmware-none 20230625-r0 linux-firmware",
			},
			want: []string{
				"linux-firmware 20230625-r0 linux-firmware [linux-firmware-none]",
				"linux-lts 6.1.38-r0 linux-lts [linux-lts] kernel",
				"linux-pam 1.5.2-r10 linux-pam [linux-pam]",
				"openssl 3.1.1-r1 openssl [libcrypto3 libssl3]",
			},
		},
		{
			name: "almalinux asks by binary name", ecosystem: "AlmaLinux:9",
			packages: []string{"krb5-libs 1.21.1-1.el9 krb5", "python3 3.9.18-1.el9 python3.9"},
			want: []string{
				"krb5-libs 1.21.1-1.el9 krb5 [krb5-libs]",
				"python3 3.9.18-1.el9 python3.9 [python3]",
			},
		},
		{
			name: "rocky asks by both, with the epoch", ecosystem: "Rocky Linux:9",
			packages: []string{
				"openssl 1:3.5.9-1.el9_9", "openssl-libs 1:3.5.9-1.el9_9 openssl",
				"python3-libs 3.9.25-16.el9_9 python3.9",
				// Source version differs: the epoch comes from a sibling...
				"device-mapper 9:1.02.198-2.el9 lvm2 2.03.24-2.el9",
				"lvm2-libs 9:2.03.24-2.el9 lvm2",
				// ...and without one the source is not asked about.
				"perl-Errno 1.30-481.el9 perl 5.32.1-481.el9",
			},
			want: []string{
				"device-mapper 9:1.02.198-2.el9 lvm2 [device-mapper]",
				"lvm2 9:2.03.24-2.el9 lvm2 [device-mapper lvm2-libs]",
				"lvm2-libs 9:2.03.24-2.el9 lvm2 [lvm2-libs]",
				"openssl 1:3.5.9-1.el9_9 openssl [openssl openssl-libs]",
				"openssl-libs 1:3.5.9-1.el9_9 openssl [openssl-libs]",
				"perl-Errno 1.30-481.el9 perl [perl-Errno]",
				"python3-libs 3.9.25-16.el9_9 python3.9 [python3-libs]",
				"python3.9 3.9.25-16.el9_9 python3.9 [python3-libs]",
			},
		},
		{
			name: "only the running rpm kernel", ecosystem: "Rocky Linux:9", kernel: "5.14.0-570.el9_6.x86_64",
			packages: []string{
				"kernel-core 5.14.0-570.el9_6 kernel", "kernel-core 5.14.0-503.el9_5 kernel",
				"kernel 5.14.0-570.el9_6", "kernel 5.14.0-503.el9_5",
				"kernel-headers 5.14.0-611.el9_7 kernel", "kernel-srpm-macros 1.0-13.el9",
			},
			want: []string{
				"kernel 5.14.0-570.el9_6 kernel [kernel kernel-core] kernel",
				"kernel-core 5.14.0-570.el9_6 kernel [kernel-core] kernel",
				"kernel-srpm-macros 1.0-13.el9 kernel-srpm-macros [kernel-srpm-macros]",
			},
		},
		{
			name: "rpm container", ecosystem: "AlmaLinux:9", kernel: "6.8.0-45-generic",
			packages: []string{"kernel-headers 5.14.0-570.el9_6 kernel"},
		},
		{name: "unknown ecosystem", ecosystem: "Gentoo", packages: []string{"bash 5.2"}},
	} {
		var packages []Package
		for _, line := range tc.packages {
			packages = append(packages, pkg(line))
		}
		got := render(Targets(Host{Kernel: tc.kernel}, tc.ecosystem, packages))
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

func TestTargetsSkipsUnusablePackages(t *testing.T) {
	long := strings.Repeat("a", 1000)
	got := Targets(Host{}, "Debian:12", []Package{
		{Name: "", Version: "1"}, {Name: "a", Version: ""}, {Name: long, Version: "1"},
		{Name: "a", Version: long}, {Name: "a", Version: "1", SourceName: long},
	})
	if len(got) != 0 {
		t.Errorf("got %d targets", len(got))
	}
}

func TestTargetsLinuxMintBuilds(t *testing.T) {
	// Versions from a real Linux Mint 22.3 install.
	mint := []Package{
		pkg("firefox 146.0.1+linuxmint1+zena"),
		pkg("packagekit 1.2.8+mint2+xia"),
		pkg("libthunarx-3-0 4.18.8+mint1 thunar"),
		pkg("transmission-gtk 4.0.5-1build5mint1+wilma transmission"),
		pkg("base-files 13ubuntu10mint22.3.0"),
		pkg("zenity 3.44.2-1+wilma"),
		pkg("ubuntu-system-adjustments 2025.12.16-zena"),
	}
	ubuntu := []Package{pkg("openssl 3.0.13-0ubuntu3.6"), pkg("bash 5.2.21-2ubuntu4")}
	all := append(slices.Clone(mint), ubuntu...)

	got := render(Targets(Host{OSID: "linuxmint", OSVersionID: "22.3"}, "Ubuntu:24.04:LTS", all))
	want := []string{
		"bash 5.2.21-2ubuntu4 bash [bash]",
		"openssl 3.0.13-0ubuntu3.6 openssl [openssl]",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Linux Mint: got %q, want %q", got, want)
	}
	// The rule is only about Linux Mint hosts.
	if n := len(Targets(Host{OSID: "ubuntu", OSVersionID: "24.04"}, "Ubuntu:24.04:LTS", all)); n != len(all) {
		t.Errorf("Ubuntu: %d targets, want %d", n, len(all))
	}
}
