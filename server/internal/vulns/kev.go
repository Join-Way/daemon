package vulns

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// DefaultKEVURL is CISA's Known Exploited Vulnerabilities feed.
const DefaultKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

const (
	maxKEVBytes = 32 << 20
	// The catalog passed 1000 entries in 2023 and only grows: far fewer means
	// a broken or truncated feed.
	minKEVEntries = 1000
	maxKEVNameLen = 300
)

// KEVEntry is one vulnerability known to be exploited.
type KEVEntry struct {
	CVE        string
	DateAdded  time.Time // zero if the feed's date is unreadable
	Name       string
	Ransomware bool // known to be used in ransomware campaigns
}

// KEVClient downloads the catalog.
type KEVClient struct {
	url        string
	http       *http.Client
	backoff    time.Duration
	minEntries int
}

// NewKEVClient returns a client. An empty url means DefaultKEVURL; a nil
// httpClient means one with a timeout.
func NewKEVClient(url string, httpClient *http.Client) *KEVClient {
	if url == "" {
		url = DefaultKEVURL
	}
	return &KEVClient{url: url, http: orDefaultClient(httpClient), backoff: time.Second, minEntries: minKEVEntries}
}

// Fetch downloads and parses the catalog. An unusable feed is an error, never
// an empty list: "could not check" must not read as "nothing is exploited".
func (c *KEVClient) Fetch(ctx context.Context) ([]KEVEntry, error) {
	data, err := fetch(ctx, c.http, c.backoff, http.MethodGet, c.url, nil, maxKEVBytes)
	if err != nil {
		return nil, fmt.Errorf("kev: %w", err)
	}
	return parseKEV(data, c.minEntries)
}

func parseKEV(data []byte, minEntries int) ([]KEVEntry, error) {
	var feed struct {
		Count           int `json:"count"`
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Name       string `json:"vulnerabilityName"`
			DateAdded  string `json:"dateAdded"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &feed); err != nil {
		return nil, fmt.Errorf("kev: decode feed: %w", err)
	}
	if feed.Count > 0 && len(feed.Vulnerabilities) != feed.Count {
		return nil, fmt.Errorf("kev: feed declares %d entries and has %d", feed.Count, len(feed.Vulnerabilities))
	}
	out := make([]KEVEntry, 0, len(feed.Vulnerabilities))
	seen := make(map[string]bool, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		if !cveRe.MatchString(v.CVE) || seen[v.CVE] {
			continue
		}
		seen[v.CVE] = true
		added, _ := time.Parse(time.DateOnly, v.DateAdded)
		out = append(out, KEVEntry{
			CVE:        v.CVE,
			DateAdded:  added,
			Name:       cleanLine(v.Name, maxKEVNameLen),
			Ransomware: v.Ransomware == "Known",
		})
	}
	if len(out) < minEntries {
		return nil, fmt.Errorf("kev: only %d usable entries, expected at least %d", len(out), minEntries)
	}
	return out, nil
}
