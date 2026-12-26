package vulns

import "testing"

func TestFixCommand(t *testing.T) {
	for _, tc := range []struct {
		os     string
		names  []string
		want   string
		reboot bool
	}{
		{"debian", []string{"openssl", "libssl3", "openssl"}, "sudo apt-get update && sudo apt-get install --only-upgrade libssl3 openssl", false},
		{"ubuntu", []string{"linux-libc-dev", "linux-base"}, "sudo apt-get update && sudo apt-get install --only-upgrade linux-base linux-libc-dev", false},
		{"debian", []string{"linux-image-6.1.0-59-cloud-amd64"}, "sudo apt-get update && sudo apt-get dist-upgrade", true},
		{"ubuntu", []string{"linux-modules-extra-6.8.0-163-generic"}, "sudo apt-get update && sudo apt-get dist-upgrade", true},
		{"linuxmint", []string{"openssl"}, "sudo apt-get update && sudo apt-get install --only-upgrade openssl", false},
		{"linuxmint", []string{"linux-image-6.14.0-37-generic"}, "sudo apt-get update && sudo apt-get dist-upgrade", true},
		{"rocky", []string{"openssl-libs"}, "sudo dnf upgrade openssl-libs", false},
		{"almalinux", []string{"kernel-core", "kernel-modules-core"}, "sudo dnf upgrade kernel-core kernel-modules-core", true},
		{"rocky", []string{"kernel-headers"}, "sudo dnf upgrade kernel-headers", false},
		{"alpine", []string{"libssl3"}, "sudo apk update && sudo apk upgrade libssl3", false},
		{"alpine", []string{"linux-lts"}, "sudo apk update && sudo apk upgrade linux-lts", true},
		{"fedora", []string{"openssl"}, "", false},
		{"debian", nil, "", false},
		{"debian", []string{"ok", "a; rm -rf /"}, "", false},
		{"debian", []string{"$(id)"}, "", false},
		// "apt-get install gzip-" removes gzip, even with --only-upgrade.
		{"debian", []string{"ok", "gzip-"}, "", false},
		{"ubuntu", []string{"sed-"}, "", false},
		{"rocky", []string{"openssl-"}, "", false},
		// "+" ends real names; with --only-upgrade it installs nothing new.
		{"debian", []string{"g++"}, "sudo apt-get update && sudo apt-get install --only-upgrade g++", false},
		{"debian", []string{"a`id`"}, "", false},
		{"debian", []string{"-oAPT::Update::Pre-Invoke::=id"}, "", false},
		{"rocky", []string{"--setopt=x"}, "", false},
		{"alpine", []string{"a\nid"}, "", false},
		{"alpine", []string{"a b"}, "", false},
		{"alpine", []string{""}, "", false},
		{"debian", []string{"./evil.deb"}, "", false},
		{"rocky", []string{"*"}, "", false},
	} {
		if got := FixCommand(tc.os, tc.names); got != tc.want {
			t.Errorf("FixCommand(%q, %q) = %q; want %q", tc.os, tc.names, got, tc.want)
		}
		if tc.want != "" && NeedsReboot(tc.os, tc.names) != tc.reboot {
			t.Errorf("NeedsReboot(%q, %q) != %v", tc.os, tc.names, tc.reboot)
		}
	}
}
