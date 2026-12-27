package vulns

import "testing"

func TestEcosystem(t *testing.T) {
	for _, tc := range []struct{ id, version, want string }{
		{"debian", "12", "Debian:12"},
		{"debian", "13", "Debian:13"},
		{"ubuntu", "22.04", "Ubuntu:22.04:LTS"},
		{"ubuntu", "24.04", "Ubuntu:24.04:LTS"},
		{"ubuntu", "24.10", "Ubuntu:24.10"},
		{"ubuntu", "25.04", "Ubuntu:25.04"},
		{"ubuntu", "25.10", "Ubuntu:25.10"},
		{"linuxmint", "20.3", "Ubuntu:20.04:LTS"},
		{"linuxmint", "21", "Ubuntu:22.04:LTS"},
		{"linuxmint", "22.3", "Ubuntu:24.04:LTS"},
		{"linuxmint", "6", ""}, // LMDE
		{"linuxmint", "23", ""},
		{"linuxmint", "", ""},
		{"alpine", "3.18.4", "Alpine:v3.18"},
		{"alpine", "3.20", "Alpine:v3.20"},
		{"rocky", "9.4", "Rocky Linux:9"},
		{"almalinux", "9.4", "AlmaLinux:9"},
		{"rocky", "10", "Rocky Linux:10"},
		{"debian", "", ""},
		{"debian", "trixie/sid", ""},
		{"ubuntu", "22", ""},
		{"ubuntu", "22.04.1", ""},
		{"alpine", "3", ""},
		{"alpine", "3.21_alpha20240923", ""},
		{"rocky", "9; rm", ""},
		{"centos", "9", ""},
		{"fedora", "40", ""},
		{"", "12", ""},
	} {
		got, ok := Ecosystem(tc.id, tc.version)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("Ecosystem(%q, %q) = %q, %v; want %q", tc.id, tc.version, got, ok, tc.want)
		}
	}
}
