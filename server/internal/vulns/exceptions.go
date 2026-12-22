package vulns

import "regexp"

// kevExceptions lists catalog entries that must not mark a source package as
// exploited, because they are about other software that merely appears in the
// package's advisory. The finding itself stays. Add a pair only when the
// catalog names a product the package does not provide.
var kevExceptions = []struct {
	source *regexp.Regexp
	cve    string
}{
	// A jQuery XSS: Red Hat's gcc advisories list it because the generated
	// HTML documentation of libstdc++ bundles jQuery. Nothing on a server
	// runs that. jQuery packages themselves are not excepted.
	{regexp.MustCompile(`^(gcc|gcc-[0-9]+|gcc-toolset-[0-9]+-gcc)$`), "CVE-2020-11023"},
}

// KEVIgnored returns the catalog entries that do not apply to a source
// package.
func KEVIgnored(source string) []string {
	out := []string{}
	for _, e := range kevExceptions {
		if e.source.MatchString(source) {
			out = append(out, e.cve)
		}
	}
	return out
}
