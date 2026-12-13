package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIsSuccess(t *testing.T) {
	for status, want := range map[int]bool{199: false, 200: true, 301: true, 399: true, 400: false, 503: false} {
		if IsSuccess(status) != want {
			t.Errorf("%d: want %v", status, want)
		}
	}
}

func TestProbeHTTPDoesNotFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); got != "daemon-server/test" {
			t.Errorf("User-Agent = %q", got)
		}
		http.Redirect(w, r, "https://elsewhere.invalid/", http.StatusFound)
	}))
	defer srv.Close()
	res := ProbeHTTP(context.Background(), NewHTTPClient("daemon-server/test"), srv.URL)
	if !res.OK || *res.Status != http.StatusFound || res.Error != nil || res.LatencyMS == nil {
		t.Fatalf("%+v", res)
	}
}

func TestProbeHTTPReportsServerErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	res := ProbeHTTP(context.Background(), NewHTTPClient("t"), srv.URL)
	if res.OK || *res.Status != 503 || *res.Error != "HTTP 503" {
		t.Fatalf("%+v", res)
	}
}

func TestProbeHTTPReportsConnectionErrors(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	res := ProbeHTTP(context.Background(), NewHTTPClient("t"), url)
	if res.OK || res.Status != nil || res.Error == nil || strings.Contains(*res.Error, url) {
		t.Fatalf("%+v", res)
	}
}

func TestCertExpiryRejectsUntrustedCertificates(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	// The test server's certificate is self-signed: the probe must refuse it.
	if _, err := CertExpiry(context.Background(), srv.URL); err == nil {
		t.Fatal("self-signed certificate accepted")
	}
	if _, err := CertExpiry(context.Background(), "http://example.com/"); err == nil {
		t.Fatal("plain http accepted")
	}
}

func TestShortError(t *testing.T) {
	long := strings.Repeat("я", 400)
	if got := ShortError(errString(long)); len([]rune(got)) != 301 {
		t.Errorf("len = %d", len([]rune(got)))
	}
}

type errString string

func (e errString) Error() string { return string(e) }
