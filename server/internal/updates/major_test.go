package updates

import "testing"

func TestIsMajor(t *testing.T) {
	for _, c := range []struct {
		current, candidate string
		want               bool
	}{
		// Real pairs from Debian 12, Ubuntu 24.04, Rocky 9 and Alpine 3.20.
		{"5.2.15-2+b2", "5.2.15-2+b13", false},
		{"1:2.38.1-5+b1", "1:2.38.1-5+deb12u4", false},
		{"14-20240412-0ubuntu1", "14.2.0-4ubuntu2~24.04.2", false},
		{"252.6-1", "252.39-1~deb12u2", false},
		{"2.35.2-42.el9", "2.35.2-72.el9", false},
		{"3.3.0-r2", "3.3.7-r0", false},
		// Major jumps.
		{"18.19.0-1nodesource1", "20.11.0-1nodesource1", true},
		{"5:24.0.7-1~debian.12~bookworm", "5:25.0.0-1~debian.12~bookworm", true},
		{"1:3.0.7-25.el9", "1:4.0.1-1.el9", true},
		// Routine bumps that only look big (seen on Debian 12 and Rocky 9).
		{"0.9.1-1", "0.10.0-1", false},
		{"0.24.1-2.el9", "0.26.4-1.el9_8", false},
		{"0.189-3.el9", "0.195-1.el9.rocky.0.1", false},
		{"35", "37~deb12u1", false},
		// Calendar versions never count.
		{"2024a-0+deb12u1", "2026f-0+deb12u1", false},
		{"20240226-r0", "20261020-r0", false},
		{"20230311", "20261020", false},
		// The epoch alone, a new package, unreadable versions.
		{"1.2-1", "1:1.2-1", false},
		{"", "2.0-1", false},
		{"git20230101-1", "git20240101-1", false},
		{"1.0-1", "rc2", false},
		// Downgrades are not major updates.
		{"3.0-1", "2.9-1", false},
	} {
		if got := IsMajor(c.current, c.candidate); got != c.want {
			t.Errorf("IsMajor(%q, %q) = %v, want %v", c.current, c.candidate, got, c.want)
		}
	}
}
