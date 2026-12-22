package vulns

import (
	"regexp"
	"strings"
)

// streamByMinor are the module sources whose streams are a major.minor
// version, checked against AlmaLinux and Rocky Linux records on 2026-12-22.
// Everything else (nodejs, postgresql from 10, redis, squid) has one stream
// per major version; redis:6 was even rebased from 6.0 to 6.2.
var streamByMinor = map[string]bool{
	"mariadb": true, "maven": true, "mysql": true, "nginx": true, "perl": true,
	"php": true, "ruby": true, "subversion": true,
}

var versionNumberRe = regexp.MustCompile(`^([0-9]+)(?:\.([0-9]+))?`)

// stream is the module stream of an rpm version such as
// "1:24.14.1-1.module_el9".
func stream(source, version string) string {
	_, rest := splitEpoch(version)
	m := versionNumberRe.FindStringSubmatch(rest)
	if m == nil {
		return ""
	}
	// PostgreSQL before 10 had major.minor releases (9.6).
	if streamByMinor[source] || (source == "postgresql" && len(m[1]) == 1) {
		return m[1] + "." + m[2]
	}
	return m[1]
}

// HasModules tells whether a distribution ships module streams.
func HasModules(ecosystem string) bool {
	return strings.HasPrefix(ecosystem, ecoRocky) || strings.HasPrefix(ecosystem, ecoAlma)
}

// OtherStream tells whether fixed is a module build of another stream than
// the installed version, so that "dnf upgrade" never gets there: the enabled
// stream stays until an administrator switches it. source is the source
// package; installed and fixed are versions of the same binary package. A
// version that cannot be read counts as the same stream.
func OtherStream(source, installed, fixed string) bool {
	if !strings.Contains(installed, ".module") && !strings.Contains(fixed, ".module") {
		return false
	}
	have, want := stream(source, installed), stream(source, fixed)
	return have != "" && want != "" && have != want
}
