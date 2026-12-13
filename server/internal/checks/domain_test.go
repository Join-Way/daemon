package checks

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func utc(y int, m time.Month, d, h, mi, s int) time.Time {
	return time.Date(y, m, d, h, mi, s, 0, time.UTC)
}

func TestRegistrableDomain(t *testing.T) {
	cases := map[string]string{
		"example.com":          "example.com",
		"www.shop.example.com": "example.com",
		"shop.example.co.uk":   "example.co.uk",
		"client.com.kz":        "client.com.kz",
		"api.client.kz":        "client.kz",
		"www.gov.kz":           "www.gov.kz",
		"EXAMPLE.RU.":          "example.ru",
		"localhost":            "",
		"192.168.1.10":         "",
		"::1":                  "",
		"":                     "",
	}
	for host, want := range cases {
		if got := RegistrableDomain(host); got != want {
			t.Errorf("RegistrableDomain(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestRDAPExpiry(t *testing.T) {
	got, ok := RDAPExpiry([]byte(fixture(t, "rdap-example-com.json")))
	if !ok || !got.Equal(utc(2027, 8, 13, 4, 0, 0)) {
		t.Errorf("got %v %v", got, ok)
	}
	if _, ok := RDAPExpiry([]byte(`{"events": []}`)); ok {
		t.Error("expiry found in a document without one")
	}
}

func TestRDAPBaseURLPrefersHTTPS(t *testing.T) {
	b := []byte(fixture(t, "rdap-bootstrap.json"))
	for tld, want := range map[string]string{
		"COM": "https://rdap.verisign.com/com/v1/",
		"org": "https://rdap.publicinterestregistry.org/rdap/",
		"ru":  "",
	} {
		if got := RDAPBaseURL(b, tld); got != want {
			t.Errorf("%s: got %q, want %q", tld, got, want)
		}
	}
}

func TestWhoisExpiryFormats(t *testing.T) {
	cases := []struct {
		text string
		want time.Time
	}{
		{fixture(t, "whois-tcinet-ru.txt"), utc(2027, 9, 30, 21, 0, 0)},
		{fixture(t, "whois-verisign-com.txt"), utc(2027, 8, 13, 4, 0, 0)},
		{fixture(t, "whois-kaznic-kz.txt"), utc(2031, 1, 1, 18, 59, 59)},
		{"Expiration Date: 14.02.2028\n", utc(2028, 2, 14, 0, 0, 0)},
	}
	for i, c := range cases {
		got, ok := WhoisExpiry(c.text)
		if !ok || !got.Equal(c.want) {
			t.Errorf("case %d: got %v %v, want %v", i, got, ok, c.want)
		}
	}
	if _, ok := WhoisExpiry("domain: x\ncreated: 2020-01-01\n"); ok {
		t.Error("creation date taken for expiry")
	}
}

func TestWhoisReferral(t *testing.T) {
	if got := WhoisReferral(fixture(t, "whois-iana-ru.txt")); got != "whois.tcinet.ru" {
		t.Errorf("got %q", got)
	}
	if got := WhoisReferral("nothing here"); got != "" {
		t.Errorf("got %q", got)
	}
}

// rdapServer serves the bootstrap (pointing .com at itself) and RDAP documents.
func lookupWith(t *testing.T, rdap http.HandlerFunc, whois map[string]string) *DomainLookup {
	t.Helper()
	srv := httptest.NewTLSServer(rdap)
	t.Cleanup(srv.Close)
	client := srv.Client()
	// Every request goes to the test server, whatever host it names.
	base := client.Transport.(*http.Transport).Clone()
	client.Transport = rewriteTransport{target: srv.URL, next: base}
	l := NewDomainLookup(client)
	l.Whois = func(_ context.Context, server, query string) (string, error) {
		answer, ok := whois[server+" "+query]
		if !ok {
			return "", fmt.Errorf("unexpected whois %s %s", server, query)
		}
		return answer, nil
	}
	return l
}

type rewriteTransport struct {
	target string
	next   http.RoundTripper
}

func (rt rewriteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Original-URL", r.URL.String())
	u := *r.URL
	u.Scheme, u.Host = "https", strings.TrimPrefix(rt.target, "https://")
	r.URL = &u
	return rt.next.RoundTrip(r)
}

func TestLookupUsesRDAPWhenAvailable(t *testing.T) {
	l := lookupWith(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Original-URL") {
		case ianaRDAPBootstrap:
			_, _ = w.Write([]byte(fixture(t, "rdap-bootstrap.json")))
		case "https://rdap.verisign.com/com/v1/domain/example.com":
			_, _ = w.Write([]byte(fixture(t, "rdap-example-com.json")))
		default:
			t.Errorf("unexpected request %s", r.Header.Get("X-Original-URL"))
			http.NotFound(w, r)
		}
	}, nil)
	got, err := l.Expiry(context.Background(), "example.com")
	if err != nil || !got.Equal(utc(2027, 8, 13, 4, 0, 0)) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func bootstrapOnly(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Original-URL") != ianaRDAPBootstrap {
			t.Errorf("unexpected request %s", r.Header.Get("X-Original-URL"))
		}
		_, _ = w.Write([]byte(fixture(t, "rdap-bootstrap.json")))
	}
}

func TestLookupFallsBackToWhoisForTLDsWithoutRDAP(t *testing.T) {
	l := lookupWith(t, bootstrapOnly(t), map[string]string{
		"whois.iana.org ru":          fixture(t, "whois-iana-ru.txt"),
		"whois.tcinet.ru example.ru": fixture(t, "whois-tcinet-ru.txt"),
	})
	got, err := l.Expiry(context.Background(), "example.ru")
	if err != nil || !got.Equal(utc(2027, 9, 30, 21, 0, 0)) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestLookupReportsMissingExpiry(t *testing.T) {
	l := lookupWith(t, bootstrapOnly(t), map[string]string{
		"whois.iana.org ru":          fixture(t, "whois-iana-ru.txt"),
		"whois.tcinet.ru example.ru": "domain: x\n",
	})
	_, err := l.Expiry(context.Background(), "example.ru")
	if !errors.Is(err, ErrDomainLookup) || !strings.Contains(err.Error(), "no expiry date") {
		t.Fatalf("err = %v", err)
	}
}

func TestBootstrapIsCached(t *testing.T) {
	calls := 0
	l := lookupWith(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(fixture(t, "rdap-bootstrap.json")))
	}, map[string]string{
		"whois.iana.org ru":          fixture(t, "whois-iana-ru.txt"),
		"whois.tcinet.ru example.ru": fixture(t, "whois-tcinet-ru.txt"),
	})
	for range 3 {
		if _, err := l.Expiry(context.Background(), "example.ru"); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Errorf("bootstrap fetched %d times, want 1", calls)
	}
}
