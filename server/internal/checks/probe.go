// Package checks probes sites from the server: HTTP status and latency, the
// TLS certificate's expiry and the domain's expiry. Parsers are pure functions
// tested on real responses; network code is thin and replaceable in tests.
package checks

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// ProbeTimeout bounds every single probe.
const ProbeTimeout = 10 * time.Second

// HTTPResult is the outcome of one HTTP probe.
type HTTPResult struct {
	OK        bool
	Status    *int
	LatencyMS *int
	Error     *string
}

// IsSuccess reports whether an HTTP status counts as up: 2xx and 3xx. A
// redirect means the site answered.
func IsSuccess(status int) bool { return status >= 200 && status < 400 }

// NewHTTPClient returns the client used for site probes: no redirects (a
// redirect is an answer), no cookies, a per-request timeout.
func NewHTTPClient(userAgent string) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = 2
	return &http.Client{
		Timeout:   ProbeTimeout,
		Transport: userAgentTransport{agent: userAgent, next: transport},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type userAgentTransport struct {
	agent string
	next  http.RoundTripper
}

func (t userAgentTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("User-Agent", t.agent)
	return t.next.RoundTrip(r)
}

// ProbeHTTP fetches url once and reports status and latency.
func ProbeHTTP(ctx context.Context, client *http.Client, rawURL string) HTTPResult {
	started := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return failed(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return failed(fmt.Errorf("timeout after %.0fs", ProbeTimeout.Seconds()))
		}
		return failed(unwrapURLError(err))
	}
	// Read a little of the body so keep-alive works, then stop.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	latency := int(time.Since(started).Milliseconds())
	status := resp.StatusCode
	res := HTTPResult{OK: IsSuccess(status), Status: &status, LatencyMS: &latency}
	if !res.OK {
		msg := fmt.Sprintf("HTTP %d", status)
		res.Error = &msg
	}
	return res
}

func failed(err error) HTTPResult {
	msg := ShortError(err)
	return HTTPResult{Error: &msg}
}

// unwrapURLError drops the "Get \"https://…\":" prefix: the URL is already
// shown next to the error.
func unwrapURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

// ShortError renders err in at most 300 characters.
func ShortError(err error) string {
	s := err.Error()
	if r := []rune(s); len(r) > 300 {
		return string(r[:300]) + "…"
	}
	return s
}

// CertExpiry connects to an https URL and returns when the certificate the
// site presents expires. It fails when the handshake fails, including when
// the certificate does not verify.
func CertExpiry(ctx context.Context, rawURL string) (time.Time, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return time.Time{}, err
	}
	host := u.Hostname()
	if u.Scheme != "https" || host == "" {
		return time.Time{}, errors.New("not an https URL")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	ctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = conn.Close() }()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return time.Time{}, errors.New("no peer certificate")
	}
	return certs[0].NotAfter.UTC(), nil
}
