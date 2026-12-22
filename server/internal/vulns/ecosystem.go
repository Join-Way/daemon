package vulns

import (
	"regexp"
	"strconv"
	"strings"
)

// Ecosystem prefixes, as OSV spells them.
const (
	ecoDebian = "Debian:"
	ecoUbuntu = "Ubuntu:"
	ecoAlpine = "Alpine:"
	ecoRocky  = "Rocky Linux:"
	ecoAlma   = "AlmaLinux:"
)

var (
	majorRe  = regexp.MustCompile(`^([1-9][0-9]{0,2})(\.[0-9]{1,3})?$`)
	ubuntuRe = regexp.MustCompile(`^([0-9]{2})\.(04|10)$`)
	alpineRe = regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,3})(\.[0-9]{1,3})?$`)
)

// Ecosystem returns the OSV ecosystem of a distribution, from the ID and
// VERSION_ID of os-release. It returns false for a distribution that cannot
// be matched, which must be shown as "not supported", never as "no
// vulnerabilities".
func Ecosystem(osID, versionID string) (string, bool) {
	switch osID {
	case "debian", "rocky", "almalinux":
		m := majorRe.FindStringSubmatch(versionID)
		if m == nil {
			return "", false
		}
		prefix := map[string]string{"debian": ecoDebian, "rocky": ecoRocky, "almalinux": ecoAlma}[osID]
		return prefix + m[1], true
	case "ubuntu":
		m := ubuntuRe.FindStringSubmatch(versionID)
		if m == nil {
			return "", false
		}
		name := ecoUbuntu + versionID
		// Long-term support releases are the April ones of even years.
		if year, err := strconv.Atoi(m[1]); err == nil && year%2 == 0 && m[2] == "04" {
			name += ":LTS"
		}
		return name, true
	case "alpine":
		m := alpineRe.FindStringSubmatch(versionID)
		if m == nil {
			return "", false
		}
		return ecoAlpine + "v" + m[1], true
	}
	return "", false
}

func isDeb(ecosystem string) bool {
	return strings.HasPrefix(ecosystem, ecoDebian) || strings.HasPrefix(ecosystem, ecoUbuntu)
}
