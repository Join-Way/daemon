package vulns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func osvServer(t *testing.T, h http.HandlerFunc) *OSVClient {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := NewOSVClient(srv.URL+"/", srv.Client())
	c.backoff = time.Millisecond
	return c
}

type batchRequest struct {
	Queries []osvQuery `json:"queries"`
}

func targetList(n int) []Target {
	out := make([]Target, n)
	for i := range out {
		out[i] = Target{Name: fmt.Sprintf("p%d", i), Version: "1"}
	}
	return out
}

func TestQueryBatchChunksAndPages(t *testing.T) {
	var sizes []int
	c := osvServer(t, func(w http.ResponseWriter, r *http.Request) {
		var req batchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || r.URL.Path != "/v1/querybatch" {
			t.Errorf("request %s: %v", r.URL.Path, err)
		}
		sizes = append(sizes, len(req.Queries))
		var results []string
		for _, q := range req.Queries {
			switch {
			case q.Package.Ecosystem != "Debian:12" || q.Version != "1":
				t.Errorf("query %+v", q)
			case q.Package.Name == "p1001" && q.PageToken == "":
				results = append(results, `{"vulns":[{"id":"A-1","modified":"2024-05-01T10:00:00.5Z"}],"next_page_token":"t2"}`)
				continue
			case q.Package.Name == "p1001":
				results = append(results, `{"vulns":[{"id":"A-1"},{"id":"A-2"},{"id":"../etc"}]}`)
				continue
			}
			results = append(results, `{}`)
		}
		_, _ = fmt.Fprintf(w, `{"results":[%s]}`, strings.Join(results, ","))
	})
	got, err := c.QueryBatch(context.Background(), "Debian:12", targetList(1500))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(sizes) != "[1000 500 1]" {
		t.Errorf("batch sizes %v", sizes)
	}
	if len(got) != 1500 || len(got[0]) != 0 || len(got[1001]) != 2 ||
		got[1001][0].ID != "A-1" || got[1001][1].ID != "A-2" || got[1001][0].Modified.Nanosecond() != 5e8 {
		t.Errorf("got %+v", got[1001])
	}
}

func TestQueryBatchLeavesOutDebianAdvisories(t *testing.T) {
	c := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"DSA-1-1"},{"id":"DLA-2-1"},{"id":"USN-3-1"},
			{"id":"LSN-4-1"},{"id":"UBUNTU-CVE-2024-1"},{"id":"RLSA-2024:1"}]}]}`)
	})
	for ecosystem, want := range map[string]int{"Debian:12": 2, "Ubuntu:22.04:LTS": 2, "Rocky Linux:9": 6} {
		got, err := c.QueryBatch(context.Background(), ecosystem, targetList(1))
		if err != nil || len(got[0]) != want {
			t.Errorf("%s: %+v %v", ecosystem, got, err)
		}
	}
}

func TestQueryBatchFailures(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"bad request": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) },
		"not json":    func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>") },
		"missing results": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"results":[{}]}`)
		},
		"pages forever": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"results":[{"next_page_token":"x"},{"next_page_token":"x"}]}`)
		},
	} {
		if _, err := osvServer(t, h).QueryBatch(context.Background(), "Debian:12", targetList(2)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestRetry(t *testing.T) {
	for name, tc := range map[string]struct {
		status, failures, calls int
		ok                      bool
	}{
		"429 then ok":     {429, 2, 3, true},
		"503 then ok":     {503, 3, 4, true},
		"gives up":        {500, 100, maxAttempts, false},
		"400 is final":    {400, 100, 1, false},
		"404 is reported": {404, 100, 1, false},
	} {
		var calls atomic.Int32
		c := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
			if int(calls.Add(1)) <= tc.failures {
				w.WriteHeader(tc.status)
				return
			}
			_, _ = io.WriteString(w, `{"id":"A-1"}`)
		})
		_, err := c.GetVuln(context.Background(), "A-1")
		if (err == nil) != tc.ok || int(calls.Load()) != tc.calls || errors.Is(err, ErrNotFound) != (tc.status == 404 && !tc.ok) {
			t.Errorf("%s: err %v after %d calls", name, err, calls.Load())
		}
	}
}

func TestRetryStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		cancel()
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	start := time.Now()
	_, err := c.GetVuln(ctx, "A-1")
	if !errors.Is(err, context.Canceled) || time.Since(start) > 5*time.Second {
		t.Errorf("err %v after %v", err, time.Since(start))
	}
}

func TestGetVuln(t *testing.T) {
	c := osvServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/vulns/RLSA-2026:1":
			_, _ = io.WriteString(w, `{"id":"RLSA-2026:1","summary":"s"}`)
		case "/v1/vulns/OTHER":
			_, _ = io.WriteString(w, `{"id":"A-1"}`)
		case "/v1/vulns/HUGE":
			_, _ = io.WriteString(w, `{"id":"HUGE","details":"`)
			_, _ = io.CopyN(w, endless{}, maxVulnBytes)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	})
	ctx := context.Background()
	if v, err := c.GetVuln(ctx, "RLSA-2026:1"); err != nil || v.Summary != "s" {
		t.Errorf("v %+v err %v", v, err)
	}
	for _, id := range []string{"OTHER", "HUGE", "", "../x", "a/b", "a?b", "a b", "a%2f", strings.Repeat("a", 200)} {
		if _, err := c.GetVuln(ctx, id); err == nil {
			t.Errorf("%q: no error", id)
		}
	}
}

type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

// A host that reports enough invented packages must not make the server
// collect references without end.
func TestQueryBatchCapsReferences(t *testing.T) {
	refs := make([]string, 1000)
	for i := range refs {
		refs[i] = fmt.Sprintf(`{"id":"CVE-%d"}`, i)
	}
	result := fmt.Sprintf(`{"vulns":[%s]}`, strings.Join(refs, ","))
	c := osvServer(t, func(w http.ResponseWriter, r *http.Request) {
		var req batchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		_, _ = fmt.Fprintf(w, `{"results":[%s]}`, strings.TrimSuffix(strings.Repeat(result+",", len(req.Queries)), ","))
	})
	if _, err := c.QueryBatch(context.Background(), "Debian:12", targetList(500)); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if _, err := c.QueryBatch(context.Background(), "Debian:12", targetList(501)); err == nil {
		t.Error("over the limit: no error")
	}
}
