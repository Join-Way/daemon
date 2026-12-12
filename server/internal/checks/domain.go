package checks

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
)

const (
	ianaRDAPBootstrap = "https://data.iana.org/rdap/dns.json"
	ianaWhois         = "whois.iana.org"
	whoisPort         = "43"
	bootstrapTTL      = 24 * time.Hour
	maxWhoisBytes     = 256 << 10
	maxRDAPBytes      = 4 << 20
)

// multiLabelSuffixes are second-level registry suffixes where the registrable
// domain has three labels. Not a full public suffix list: it covers what
// agencies in our region commonly use.
var multiLabelSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"com.au": true, "net.au": true, "org.au": true,
	"com.ru": true, "net.ru": true, "org.ru": true, "pp.ru": true, "msk.ru": true, "spb.ru": true,
	"com.kz": true, "org.kz": true, "gov.kz": true, "edu.kz": true,
	"com.ua": true, "kiev.ua": true, "com.by": true, "co.il": true, "com.tr": true,
	"com.br": true, "co.jp": true,
}

// RegistrableDomain is the domain a registrar sells, for example
// "shop.example.co.uk" -> "example.co.uk". IP addresses and single labels
// have no domain expiry and return "".
func RegistrableDomain(hostname string) string {
	host := strings.ToLower(strings.Trim(hostname, "."))
	if host == "" || strings.Contains(host, ":") || net.ParseIP(host) != nil {
		return ""
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return ""
	}
	if len(labels) >= 3 && multiLabelSuffixes[strings.Join(labels[len(labels)-2:], ".")] {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

var zoneNote = regexp.MustCompile(`\s*\([^)]*\)\s*$`)

// dateLayouts are the formats registries use in RDAP and WHOIS answers.
var dateLayouts = []string{
	time.RFC3339Nano,
	"2006-01-02T15:04:05Z0700",
	"2006-01-02T15:04:05.999999999",
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05Z07:00",
	"2006-01-02 15:04:05",
	"2006-01-02",
	"2006.01.02",
	"02.01.2006",
	"02-Jan-2006",
	"2006/01/02",
}

// parseDate reads a registry date. A trailing zone note such as "(GMT+0:00)"
// is dropped; dates without a zone are UTC.
func parseDate(v string) (time.Time, bool) {
	v = zoneNote.ReplaceAllString(strings.TrimSpace(v), "")
	for _, layout := range dateLayouts {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

type rdapDomain struct {
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
}

// RDAPExpiry returns the expiration date from an RDAP domain response.
func RDAPExpiry(doc []byte) (time.Time, bool) {
	var d rdapDomain
	if json.Unmarshal(doc, &d) != nil {
		return time.Time{}, false
	}
	for _, e := range d.Events {
		if e.Action == "expiration" && e.Date != "" {
			return parseDate(e.Date)
		}
	}
	return time.Time{}, false
}

type rdapBootstrap struct {
	Services [][][]string `json:"services"`
}

// RDAPBaseURL returns the RDAP server for a TLD from the IANA bootstrap file,
// preferring https, with a trailing slash. It returns "" when the TLD has none.
func RDAPBaseURL(bootstrap []byte, tld string) string {
	var b rdapBootstrap
	if json.Unmarshal(bootstrap, &b) != nil {
		return ""
	}
	for _, svc := range b.Services {
		if len(svc) < 2 || len(svc[1]) == 0 {
			continue
		}
		for _, t := range svc[0] {
			if !strings.EqualFold(t, tld) {
				continue
			}
			url := svc[1][0]
			for _, u := range svc[1] {
				if strings.HasPrefix(u, "https://") {
					url = u
					break
				}
			}
			return strings.TrimRight(url, "/") + "/"
		}
	}
	return ""
}

var (
	whoisExpiryRe = regexp.MustCompile(`(?im)^\s*(?:paid-till|registry expiry date|registrar registration expiration date|` +
		`expiration date|expiry date|expires on|expires|expire date|` +
		// KazNIC pads keys with dots: "Expiration date........: 2031-01-01 18:59:59 (GMT+0:00)"
		`domain expiration date|free-date|expiration time)[\s.]*:\s*(.+?)\s*$`)
	whoisReferRe = regexp.MustCompile(`(?im)^\s*(?:refer|whois)\s*:\s*(\S+)\s*$`)
)

// WhoisExpiry returns the expiration date from a WHOIS answer, across common
// registry formats (Verisign, TCI for .ru, KazNIC for .kz, ...).
func WhoisExpiry(text string) (time.Time, bool) {
	for _, m := range whoisExpiryRe.FindAllStringSubmatch(text, -1) {
		if t, ok := parseDate(m[1]); ok {
			return t, true
		}
	}
	return time.Time{}, false
}

// WhoisReferral returns the TLD's WHOIS server from a whois.iana.org answer.
func WhoisReferral(text string) string {
	if m := whoisReferRe.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

// WhoisFunc queries a WHOIS server. Tests replace it.
type WhoisFunc func(ctx context.Context, server, query string) (string, error)

// QueryWhois asks server (port 43) about query and returns the answer.
func QueryWhois(ctx context.Context, server, query string) (string, error) {
	ascii, err := idna.Lookup.ToASCII(query)
	if err != nil {
		return "", fmt.Errorf("whois %s: %w", query, err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(server, whoisPort))
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write([]byte(ascii + "\r\n")); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(bufio.NewReader(conn), maxWhoisBytes))
	if err != nil && len(data) == 0 {
		return "", err
	}
	return strings.ToValidUTF8(string(data), "�"), nil
}

// ErrDomainLookup wraps a lookup that found no answer.
var ErrDomainLookup = errors.New("domain lookup")

// DomainLookup finds when a domain expires: RDAP first, WHOIS for TLDs that
// have no RDAP service (.ru, .kz, ...). It caches the IANA bootstrap for a day.
type DomainLookup struct {
	HTTP  *http.Client
	Whois WhoisFunc

	mu          sync.Mutex
	bootstrap   []byte
	bootstrapAt time.Time
	now         func() time.Time
}

// NewDomainLookup returns a lookup that uses client for RDAP.
func NewDomainLookup(client *http.Client) *DomainLookup {
	return &DomainLookup{HTTP: client, Whois: QueryWhois, now: time.Now}
}

func (l *DomainLookup) rdapBootstrap(ctx context.Context) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now
	if l.now != nil {
		now = l.now
	}
	if l.bootstrap != nil && now().Sub(l.bootstrapAt) < bootstrapTTL {
		return l.bootstrap, nil
	}
	body, status, err := l.get(ctx, ianaRDAPBootstrap, "application/json")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("RDAP bootstrap: HTTP %d", status)
	}
	l.bootstrap, l.bootstrapAt = body, now()
	return body, nil
}

func (l *DomainLookup) get(ctx context.Context, url, accept string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", accept)
	resp, err := l.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRDAPBytes))
	return body, resp.StatusCode, err
}

// Expiry returns when domain expires.
func (l *DomainLookup) Expiry(ctx context.Context, domain string) (time.Time, error) {
	tld := domain[strings.LastIndex(domain, ".")+1:]
	bootstrap, err := l.rdapBootstrap(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if base := RDAPBaseURL(bootstrap, tld); base != "" {
		body, status, err := l.get(ctx, base+"domain/"+domain, "application/rdap+json")
		switch {
		case err != nil:
			// fall through to WHOIS
		case status == http.StatusOK:
			if t, ok := RDAPExpiry(body); ok {
				return t, nil
			}
		case status == http.StatusNotFound:
			return time.Time{}, fmt.Errorf("%w: %s: not found in RDAP", ErrDomainLookup, domain)
		}
	}

	iana, err := l.Whois(ctx, ianaWhois, tld)
	if err != nil {
		return time.Time{}, err
	}
	server := WhoisReferral(iana)
	if server == "" {
		return time.Time{}, fmt.Errorf("%w: %s: no RDAP or WHOIS server for .%s", ErrDomainLookup, domain, tld)
	}
	answer, err := l.Whois(ctx, server, domain)
	if err != nil {
		return time.Time{}, err
	}
	t, ok := WhoisExpiry(answer)
	if !ok {
		return time.Time{}, fmt.Errorf("%w: %s: no expiry date in WHOIS from %s", ErrDomainLookup, domain, server)
	}
	return t, nil
}
