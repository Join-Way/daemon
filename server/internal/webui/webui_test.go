package webui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

// built imitates dist/ after `make web`, with the docs page.
var built = fstest.MapFS{
	"index.html":                {Data: []byte("<title>spa</title>")},
	"assets/index-abc.js":       {Data: []byte("js")},
	"docs/index.html":           {Data: []byte("<title>docs</title>")},
	"docs/swagger-ui-bundle.js": {Data: []byte("swagger")},
}

func get(h http.Handler, path string) (int, string, http.Header) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	b, _ := io.ReadAll(rec.Result().Body)
	return rec.Code, string(b), rec.Header()
}

func TestUnknownPathsServeIndex(t *testing.T) {
	h := handler(built, true)
	for _, p := range []string{"/", "/index.html", "/servers/web-1", "/sites?x=1", "/assets/missing.js"} {
		code, body, hdr := get(h, p)
		if code != http.StatusOK || body != "<title>spa</title>" || hdr.Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: %d %q", p, code, body)
		}
	}
	if code, body, hdr := get(h, "/assets/index-abc.js"); code != http.StatusOK || body != "js" ||
		!strings.Contains(hdr.Get("Cache-Control"), "immutable") {
		t.Errorf("asset: %d %q %v", code, body, hdr)
	}
}

func TestDocs(t *testing.T) {
	h := handler(built, true)
	if code, _, hdr := get(h, "/docs"); code != http.StatusMovedPermanently || hdr.Get("Location") != "/docs/" {
		t.Fatalf("/docs: %d %v", code, hdr)
	}
	if code, body, _ := get(h, "/docs/"); code != http.StatusOK || body != "<title>docs</title>" {
		t.Fatalf("/docs/: %d %q", code, body)
	}
	if code, body, _ := get(h, "/docs/swagger-ui-bundle.js"); code != http.StatusOK || body != "swagger" {
		t.Fatalf("asset: %d %q", code, body)
	}
	if code, _, _ := get(h, "/docs/nope.js"); code != http.StatusNotFound {
		t.Fatalf("missing docs file: %d", code)
	}
}

func TestDocsCanBeDisabled(t *testing.T) {
	h := handler(built, false)
	for _, p := range []string{"/docs", "/docs/", "/docs/swagger-ui-bundle.js"} {
		if code, _, _ := get(h, p); code != http.StatusNotFound {
			t.Errorf("%s served while disabled: %d", p, code)
		}
	}
}

func TestDocsNotBuilt(t *testing.T) {
	code, body, _ := get(handler(fstest.MapFS{"index.html": {Data: []byte("spa")}}, true), "/docs/")
	if code != http.StatusNotFound || !strings.Contains(body, "/openapi.yaml") {
		t.Fatalf("%d %q", code, body)
	}
}

func TestEmbeddedPlaceholderBuilds(t *testing.T) {
	code, body, _ := get(Handler(true), "/")
	if code != http.StatusOK || !strings.Contains(body, "<title>daemon</title>") {
		t.Fatalf("%d", code)
	}
}

func TestOnlyGetAndHead(t *testing.T) {
	rec := httptest.NewRecorder()
	handler(built, true).ServeHTTP(rec, httptest.NewRequest("POST", "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("%d", rec.Code)
	}
}

func TestTraversalStaysInside(t *testing.T) {
	h := handler(built, true)
	for _, p := range []string{"/docs/../../etc/passwd", "/docs/..%2f..%2fetc%2fpasswd", "/../index.html"} {
		code, body, _ := get(h, p)
		if code == http.StatusOK && body != "<title>spa</title>" {
			t.Errorf("%s: %d %q", p, code, body)
		}
	}
}
