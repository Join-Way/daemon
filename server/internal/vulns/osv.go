package vulns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultOSVURL is the public OSV API.
const DefaultOSVURL = "https://api.osv.dev"

const (
	userAgent = "daemon-server"

	// OSV accepts at most 1000 queries in one batch.
	batchSize = 1000
	// A safety stop: a result is paged per 1000 records or so, and no
	// package has a hundred thousand.
	maxPages = 100

	maxBatchBytes = 32 << 20
	maxVulnBytes  = 32 << 20

	requestTimeout = 90 * time.Second
	maxAttempts    = 4
	maxRetryAfter  = 30 * time.Second
)

var vulnIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$`)

// ErrNotFound is returned for a record or document the server does not have.
var ErrNotFound = errors.New("not found")

// OSVClient calls the OSV API.
type OSVClient struct {
	baseURL string
	http    *http.Client
	backoff time.Duration // before the first retry; doubles after each
}

// NewOSVClient returns a client. An empty baseURL means DefaultOSVURL; a nil
// httpClient means one with a timeout.
func NewOSVClient(baseURL string, httpClient *http.Client) *OSVClient {
	if baseURL == "" {
		baseURL = DefaultOSVURL
	}
	return &OSVClient{baseURL: strings.TrimRight(baseURL, "/"), http: orDefaultClient(httpClient), backoff: time.Second}
}

func orDefaultClient(c *http.Client) *http.Client {
	if c == nil {
		// Records are fetched in parallel: keep those connections open (the
		// default keeps two per host, which matters without HTTP/2).
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.MaxIdleConnsPerHost = 16
		return &http.Client{Timeout: requestTimeout, Transport: transport}
	}
	return c
}

// VulnRef names a record matching a target. A record needs fetching again
// only when Modified changes.
type VulnRef struct {
	ID       string
	Modified time.Time
}

type osvQuery struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Version   string `json:"version,omitempty"`
	PageToken string `json:"page_token,omitempty"`
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// advisoryRe matches Debian and Ubuntu advisories.
var advisoryRe = regexp.MustCompile(`^(DSA|DLA|DTSA|USN|LSN)-`)

// maxRefs caps how many matches one call collects. A real host has tens of
// thousands at most; an agent reporting invented packages could reach hundreds
// of millions.
const maxRefs = 500_000

// ErrTooManyRefs is returned when a host's packages match implausibly much.
var ErrTooManyRefs = errors.New("the reported packages match too many vulnerabilities")

// QueryBatch asks which records affect each target. The result has one entry
// per target, in the same order. Any failure fails the whole call, so a
// partial answer is never mistaken for a clean host.
//
// For Debian and Ubuntu the advisories (DSA, DLA, USN) are left out. OSV has a
// record per CVE (DEBIAN-CVE-..., UBUNTU-CVE-...), and an advisory only
// repeats them without a severity. It also lists CVEs that were fixed in the
// same upload but never affected this release, which would show as false
// findings.
func (c *OSVClient) QueryBatch(ctx context.Context, ecosystem string, targets []Target) ([][]VulnRef, error) {
	out := make([][]VulnRef, len(targets))
	total := 0
	seen := make([]map[string]bool, len(targets))

	type pending struct {
		index int
		token string
	}
	queue := make([]pending, len(targets))
	for i := range targets {
		queue[i] = pending{index: i}
		seen[i] = map[string]bool{}
	}

	for page := 0; len(queue) > 0; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("osv: more than %d pages of results", maxPages)
		}
		var next []pending
		for start := 0; start < len(queue); start += batchSize {
			chunk := queue[start:min(start+batchSize, len(queue))]
			var req struct {
				Queries []osvQuery `json:"queries"`
			}
			req.Queries = make([]osvQuery, len(chunk))
			for i, p := range chunk {
				q := &req.Queries[i]
				q.Package.Ecosystem = ecosystem
				q.Package.Name = targets[p.index].Name
				q.Version = targets[p.index].Version
				q.PageToken = p.token
			}
			body, err := json.Marshal(req)
			if err != nil {
				return nil, fmt.Errorf("osv: encode query: %w", err)
			}
			var resp osvBatchResponse
			if err := c.doJSON(ctx, http.MethodPost, "/v1/querybatch", body, maxBatchBytes, &resp); err != nil {
				return nil, fmt.Errorf("osv: querybatch: %w", err)
			}
			if len(resp.Results) != len(chunk) {
				return nil, fmt.Errorf("osv: querybatch: %d results for %d queries", len(resp.Results), len(chunk))
			}
			for i, r := range resp.Results {
				index := chunk[i].index
				for _, v := range r.Vulns {
					if !vulnIDRe.MatchString(v.ID) || seen[index][v.ID] || (isDeb(ecosystem) && advisoryRe.MatchString(v.ID)) {
						continue
					}
					if total++; total > maxRefs {
						return nil, ErrTooManyRefs
					}
					seen[index][v.ID] = true
					modified, _ := time.Parse(time.RFC3339Nano, v.Modified) // zero if unreadable
					out[index] = append(out[index], VulnRef{ID: v.ID, Modified: modified.UTC()})
				}
				if r.NextPageToken != "" {
					next = append(next, pending{index: index, token: r.NextPageToken})
				}
			}
		}
		queue = next
	}
	return out, nil
}

// coverageProbe is a source package every covered distribution release has
// records for.
const coverageProbe = "openssl"

// Covers tells whether OSV has records of single vulnerabilities for a
// release. It answers a release it knows nothing about with an empty list, the
// same as a clean host, so this has to be asked first. For Debian and Ubuntu
// advisories do not count: QueryBatch leaves them out.
func (c *OSVClient) Covers(ctx context.Context, ecosystem string) (bool, error) {
	// No version: every record of the package.
	refs, err := c.QueryBatch(ctx, ecosystem, []Target{{Name: coverageProbe}})
	if err != nil {
		return false, err
	}
	return len(refs[0]) > 0, nil
}

// GetVuln fetches one record.
func (c *OSVClient) GetVuln(ctx context.Context, id string) (*Vuln, error) {
	if !vulnIDRe.MatchString(id) {
		return nil, fmt.Errorf("osv: invalid record id %q", truncate(id, 64))
	}
	var v Vuln
	if err := c.doJSON(ctx, http.MethodGet, "/v1/vulns/"+url.PathEscape(id), nil, maxVulnBytes, &v); err != nil {
		return nil, fmt.Errorf("osv: get %s: %w", id, err)
	}
	if v.ID != id {
		return nil, fmt.Errorf("osv: get %s: the answer is for another record", id)
	}
	return &v, nil
}

func (c *OSVClient) doJSON(ctx context.Context, method, path string, body []byte, limit int64, out any) error {
	data, err := fetch(ctx, c.http, c.backoff, method, c.baseURL+path, body, limit)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// fetch performs a request, retrying a few times on transport errors, 429 and
// 5xx, and returns a body of at most limit bytes.
func fetch(ctx context.Context, client *http.Client, backoff time.Duration,
	method, target string, body []byte, limit int64,
) ([]byte, error) {
	wait := backoff
	for attempt := 1; ; attempt++ {
		data, retryAfter, retry, err := fetchOnce(ctx, client, method, target, body, limit)
		if err == nil || !retry || attempt == maxAttempts {
			return data, err
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w (after: %w)", ctx.Err(), err)
		case <-time.After(max(wait, retryAfter)):
		}
		wait *= 2
	}
}

func fetchOnce(ctx context.Context, client *http.Client, method, target string, body []byte, limit int64,
) (data []byte, retryAfter time.Duration, retry bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, 0, false, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, true, err
	}
	defer func() { _ = resp.Body.Close() }()

	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusNotFound:
		return nil, 0, false, ErrNotFound
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			retryAfter = min(time.Duration(min(s, 3600))*time.Second, maxRetryAfter)
		}
		return nil, retryAfter, true, fmt.Errorf("status %d", resp.StatusCode)
	default:
		return nil, 0, false, fmt.Errorf("status %d", resp.StatusCode)
	}

	data, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, 0, true, fmt.Errorf("read response: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, 0, false, fmt.Errorf("response is larger than %d bytes", limit)
	}
	return data, 0, false, nil
}
