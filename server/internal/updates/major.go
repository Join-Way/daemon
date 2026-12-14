// Package updates holds the server-side rules for pending package updates
// (ADR-0005). Pure functions, no database.
package updates

import (
	"strconv"
	"strings"
)

// calendarVersion is the smallest leading number treated as a date or a
// year (tzdata 2024a, ca-certificates 20240226), never as a major version.
const calendarVersion = 1000

// IsMajor reports whether going from current to candidate raises the major
// version: the leading number of a dotted upstream version ("18.19.0").
// Epochs and packaging revisions are ignored. Not major: a package that is
// not installed yet (current == ""), a version this heuristic cannot read,
// a plain counter without dots (usr-is-merged 35 → 37), and a 0.x minor
// bump: long-lived 0.x projects (elfutils 0.189 → 0.195, p11-kit 0.24 →
// 0.26) ship routine distribution updates that way.
func IsMajor(current, candidate string) bool {
	if current == "" {
		return false
	}
	cur, ok1 := leadingNumbers(upstream(current))
	cand, ok2 := leadingNumbers(upstream(candidate))
	if !ok1 || !ok2 || len(cur) < 2 || len(cand) < 2 || cur[0] >= calendarVersion || cand[0] >= calendarVersion {
		return false
	}
	return cand[0] > cur[0]
}

// upstream strips the epoch ("1:") and the packaging revision (after the
// last "-": Debian revision, RPM release, apk "-rN").
func upstream(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		if _, err := strconv.Atoi(v[:i]); err == nil {
			v = v[i+1:]
		}
	}
	if i := strings.LastIndexByte(v, '-'); i > 0 {
		v = v[:i]
	}
	return v
}

// leadingNumbers reads up to two dot-separated numbers at the start of v:
// "18.19.0" gives [18 19], "1.2.13.dfsg" gives [1 2], "3rc1" gives [3].
func leadingNumbers(v string) ([]int, bool) {
	parts := strings.SplitN(v, ".", 3)
	var out []int
	for _, part := range parts[:min(2, len(parts))] {
		digits := len(part) - len(strings.TrimLeft(part, "0123456789"))
		if digits == 0 {
			break
		}
		n, err := strconv.Atoi(part[:digits])
		if err != nil {
			break
		}
		out = append(out, n)
		if digits < len(part) {
			break // "3rc1": nothing after the number counts
		}
	}
	return out, len(out) > 0
}
