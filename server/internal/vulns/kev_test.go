package vulns

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func kevServer(t *testing.T, status int, body string) *KEVClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "daemon-server" {
			t.Errorf("user agent %q", r.UserAgent())
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c := NewKEVClient(srv.URL, srv.Client())
	c.backoff, c.minEntries = time.Millisecond, 3
	return c
}

func TestKEVFetch(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "kev.json"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := kevServer(t, http.StatusOK, string(data)).Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].CVE != "CVE-2026-152070" || got[0].Ransomware || !got[2].Ransomware ||
		got[0].DateAdded.Format(time.DateOnly) != "2026-12-18" || got[0].Name == "" {
		t.Errorf("got %+v", got)
	}
}

func TestKEVFetchRejectsBadFeeds(t *testing.T) {
	one := `{"cveID":"CVE-2024-0001"}`
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"not json":       {200, "<html>blocked</html>"},
		"empty object":   {200, "{}"},
		"no entries":     {200, `{"count":0,"vulnerabilities":[]}`},
		"too few":        {200, `{"count":1,"vulnerabilities":[` + one + `]}`},
		"wrong count":    {200, `{"count":9,"vulnerabilities":[` + one + `]}`},
		"repeated entry": {200, `{"vulnerabilities":[` + strings.Repeat(one+",", 3) + one + `]}`},
		"not found":      {404, ""},
		"server error":   {503, ""},
	} {
		if got, err := kevServer(t, tc.status, tc.body).Fetch(context.Background()); err == nil {
			t.Errorf("%s: no error, %d entries", name, len(got))
		}
	}
}
