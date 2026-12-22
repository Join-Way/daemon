package vulns

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"

	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"
)

// Vuln is the part of an OSV record that is used.
type Vuln struct {
	ID               string          `json:"id"`
	Modified         string          `json:"modified"`
	Withdrawn        string          `json:"withdrawn"`
	Summary          string          `json:"summary"`
	Details          string          `json:"details"`
	Aliases          []string        `json:"aliases"`
	Upstream         []string        `json:"upstream"`
	Severity         []CVSS          `json:"severity"`
	Affected         []Affected      `json:"affected"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

// CVSS is an entry of a severity list: a CVSS vector, or a distribution's
// own rating (type "Ubuntu").
type CVSS struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// Affected lists the versions of one package in one distribution release.
type Affected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced string `json:"introduced"`
			Fixed      string `json:"fixed"`
		} `json:"events"`
	} `json:"ranges"`
	Severity          []CVSS          `json:"severity"`
	EcosystemSpecific json.RawMessage `json:"ecosystem_specific"`
	DatabaseSpecific  json.RawMessage `json:"database_specific"`
}

// Severity is the rating of a vulnerability.
type Severity string

// The severities, worst first.
const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityUnknown  Severity = "unknown"
)

// Finding is what a record says about one target.
type Finding struct {
	ID           string
	CVEs         []string // sorted
	Summary      string   // one line, may be empty
	Severity     Severity
	CVSS         *float64 // base score, if the record has a v3 or v4 vector
	FixedVersion *string  // nil: no fix yet
	Drop         bool     // not a finding: withdrawn, or unimportant in Debian
}

const (
	maxSummaryLen = 200
	maxCVEs       = 1000
)

var (
	cveRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
	// idCVERe finds the CVE in ids such as DEBIAN-CVE-2023-5363.
	idCVERe = regexp.MustCompile(`(?:^|-)(CVE-[0-9]{4}-[0-9]{4,19})$`)
)

// Interpret reads a record for a target it matched. A record covers many
// releases and packages, so only the affected entries of this ecosystem and
// the queried name count.
func Interpret(v *Vuln, ecosystem string, t Target) Finding {
	var entries []Affected
	for _, a := range v.Affected {
		if a.Package.Ecosystem == ecosystem && a.Package.Name == t.Name {
			entries = append(entries, a)
		}
	}
	f := Finding{
		ID:           v.ID,
		CVEs:         cves(v),
		Summary:      summary(v),
		FixedVersion: fixedVersion(entries),
		Drop:         v.Withdrawn != "" || unimportant(ecosystem, entries),
	}
	f.Severity, f.CVSS = severity(v, entries)
	return f
}

func cves(v *Vuln) []string {
	var out []string
	for _, ids := range [][]string{v.Upstream, v.Aliases} {
		for _, id := range ids {
			if cveRe.MatchString(id) && len(out) < maxCVEs {
				out = append(out, id)
			}
		}
	}
	if m := idCVERe.FindStringSubmatch(v.ID); m != nil {
		out = append(out, m[1])
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func summary(v *Vuln) string {
	if s := cleanLine(v.Summary, maxSummaryLen); s != "" {
		return s
	}
	for line := range strings.Lines(v.Details) {
		if s := cleanLine(line, maxSummaryLen); s != "" {
			return s
		}
	}
	return ""
}

// cleanLine drops control and formatting characters, collapses white space
// and shortens to at most limit runes.
func cleanLine(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(truncate(s, 8*limit), ""))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > limit {
		s = strings.TrimSpace(string(r[:limit-1])) + "…"
	}
	return s
}

// truncate cuts s to at most n bytes.
func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// fixedVersion picks the version that fixes the matched packages.
//
// A range can hold several introduced/fixed pairs, one per affected branch,
// and telling which one the installed version is in needs a version
// comparison, which is not done here. OSV lists events in ascending order, so
// the last fixed version is taken: upgrading to it or beyond is never too
// little. If the last branch has no fix (an "introduced" without a following
// "fixed"), or two ranges disagree on where they end, no version is given.
func fixedVersion(entries []Affected) *string {
	fixed := ""
	for _, a := range entries {
		for _, r := range a.Ranges {
			if r.Type != "ECOSYSTEM" {
				continue
			}
			last := ""
			for _, e := range r.Events {
				switch {
				case e.Introduced != "":
					last = ""
				case e.Fixed != "":
					last = e.Fixed
				}
			}
			if last == "" || (fixed != "" && fixed != last) || len(last) > maxVersionLen {
				return nil
			}
			fixed = last
		}
	}
	if fixed == "" {
		return nil
	}
	return &fixed
}

// specific is what is read from the free-form *_specific objects.
type specific struct {
	Urgency  string `json:"urgency"`
	Severity string `json:"severity"`
}

func readSpecific(raw json.RawMessage) specific {
	var s specific
	if json.Unmarshal(raw, &s) != nil {
		return specific{}
	}
	return s
}

// unimportant tells whether Debian rates the issue as not worth fixing in
// every matched entry.
func unimportant(ecosystem string, entries []Affected) bool {
	if !strings.HasPrefix(ecosystem, ecoDebian) || len(entries) == 0 {
		return false
	}
	for _, a := range entries {
		if readSpecific(a.EcosystemSpecific).Urgency != "unimportant" {
			return false
		}
	}
	return true
}

// rating maps the words distributions use to a severity.
func rating(word string) Severity {
	switch strings.ToLower(word) {
	case "critical":
		return SeverityCritical
	case "high", "important":
		return SeverityHigh
	case "medium", "moderate":
		return SeverityMedium
	case "low", "negligible":
		return SeverityLow
	}
	return SeverityUnknown
}

func scoreSeverity(score float64) Severity {
	switch {
	case score >= 9:
		return SeverityCritical
	case score >= 7:
		return SeverityHigh
	case score >= 4:
		return SeverityMedium
	}
	return SeverityLow
}

// severity prefers the distribution's own rating over CVSS: Ubuntu's
// priority, or the word that starts the summary of a Rocky or AlmaLinux
// advisory ("Important: openssl security update"). After CVSS come ratings
// the record gives elsewhere, including Debian's urgency.
func severity(v *Vuln, entries []Affected) (Severity, *float64) {
	// The lists of the matched entries are more specific than the record's.
	var list []CVSS
	for _, a := range entries {
		list = append(list, a.Severity...)
	}
	own := len(list)
	list = append(list, v.Severity...)

	var v3, v4 *float64
	distro := SeverityUnknown
	for i, s := range list {
		switch s.Type {
		case "Ubuntu":
			// The first known rating wins, and the entry's come first.
			if distro == SeverityUnknown {
				distro = rating(s.Score)
			}
		case "CVSS_V3", "CVSS_V4":
			// Record-level vectors count only if the entries have none.
			if i >= own && slices.ContainsFunc(list[:own], isCVSS) {
				continue
			}
			score, ok := baseScore(s.Score)
			if !ok {
				continue
			}
			best := &v3
			if s.Type == "CVSS_V4" {
				best = &v4
			}
			if *best == nil || score > **best {
				*best = &score
			}
		}
	}
	score := v3
	if v4 != nil {
		score = v4
	}

	if distro == SeverityUnknown && isAdvisory(v.ID) {
		if word, _, ok := strings.Cut(v.Summary, ":"); ok {
			distro = rating(word)
		}
	}
	switch {
	case distro != SeverityUnknown:
		return distro, score
	case score != nil:
		return scoreSeverity(*score), score
	}
	words := []string{readSpecific(v.DatabaseSpecific).Severity}
	for _, a := range entries {
		e := readSpecific(a.EcosystemSpecific)
		words = append(words, e.Severity, readSpecific(a.DatabaseSpecific).Severity, e.Urgency)
	}
	for _, word := range words {
		if s := rating(word); s != SeverityUnknown {
			return s, nil
		}
	}
	return SeverityUnknown, nil
}

// isAdvisory tells whether the id is a Rocky or AlmaLinux advisory.
func isAdvisory(id string) bool {
	return strings.HasPrefix(id, "RLSA-") || strings.HasPrefix(id, "RXSA-") || strings.HasPrefix(id, "ALSA-")
}

func isCVSS(s CVSS) bool { return s.Type == "CVSS_V3" || s.Type == "CVSS_V4" }

func baseScore(vector string) (float64, bool) {
	if len(vector) > 512 {
		return 0, false
	}
	switch {
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		if c, err := gocvss40.ParseVector(vector); err == nil {
			return c.Score(), true
		}
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		if c, err := gocvss31.ParseVector(vector); err == nil {
			return c.BaseScore(), true
		}
	case strings.HasPrefix(vector, "CVSS:3.0/"):
		if c, err := gocvss30.ParseVector(vector); err == nil {
			return c.BaseScore(), true
		}
	}
	return 0, false
}
