package vulns

import "testing"

func TestOtherStream(t *testing.T) {
	for _, c := range []struct {
		source, installed, fixed string
		other                    bool
	}{
		{"nodejs", "1:24.14.1-1.module_el9", "1:26.12.1-1.module_el9", true},
		{"nodejs", "1:24.14.1-1.module_el9", "1:24.18.0-1.module_el9", false},
		{"nodejs", "1:16.20.2-3.el9", "1:18.12.1-1.module_el9", true},
		{"postgresql", "15.10-1.module_el9", "16.4-1.module_el9", true},
		{"postgresql", "16.4-1.module_el9", "0:16.8-1.module+el9", false},
		{"postgresql", "9.6.20-1.module_el8", "9.6.22-1.module_el8", false},
		{"php", "8.2.28-1.module_el9", "8.3.26-1.module_el9", true},
		{"ruby", "3.1.4-1.module_el9", "3.3.5-1.module_el9", true},
		{"mariadb", "3:10.5.22-1.module_el8", "3:10.11.10-1.module_el8", true},
		{"nginx", "1:1.22.1-1.module_el9", "2:1.26.3-1.module_el9", true},
		{"redis", "6.0.9-1.module_el8", "6.2.7-1.module_el8", false},
		// No module build on either side: a rebase dnf does install.
		{"ruby", "3.0.4-1.el9", "3.2.1-1.el9", false},
		{"nodejs", "unreadable.module", "1:26.1-1.module_el9", false},
	} {
		if got := OtherStream(c.source, c.installed, c.fixed); got != c.other {
			t.Errorf("OtherStream(%s, %s, %s) = %v", c.source, c.installed, c.fixed, got)
		}
	}
}
