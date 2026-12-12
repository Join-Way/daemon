// Package webui serves the built React SPA, embedded in the binary.
//
// web/ is built with Vite and copied into dist/ before `go build` (go:embed
// cannot reach outside the module). A placeholder dist/index.html is
// committed so the server builds and tests without Node.
package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var embedded embed.FS

// Handler serves the SPA. Unknown paths get index.html so client-side routes
// work on reload. /docs/ (the API docs page and its assets) is served only
// when docs is true. /api/* never reaches this handler.
func Handler(docs bool) http.Handler {
	dist, err := fs.Sub(embedded, "dist")
	if err != nil {
		panic(err) // the embed directive guarantees the directory exists
	}
	return handler(dist, docs)
}

func handler(dist fs.FS, docs bool) http.Handler {
	files := http.FileServerFS(dist)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// path.Clean drops a trailing slash, so "/docs" and "/docs/" are told
		// apart by the raw path.
		p := path.Clean("/" + r.URL.Path)
		if p == "/docs" || strings.HasPrefix(p, "/docs/") {
			if !docs {
				http.NotFound(w, r)
				return
			}
			if r.URL.Path == "/docs" {
				http.Redirect(w, r, "/docs/", http.StatusMovedPermanently)
				return
			}
			name := strings.TrimPrefix(p, "/")
			if name == "docs" {
				name = "docs/index.html"
				if !exists(dist, name) {
					http.Error(w, "API docs are not built into this binary; the spec is at /openapi.yaml", http.StatusNotFound)
					return
				}
			}
			if !exists(dist, name) {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Cache-Control", "no-cache")
			// name comes from path.Clean of a rooted path (no ".."), and fs.FS
			// rejects anything outside the embedded tree anyway.
			http.ServeFileFS(w, r, dist, name) //nolint:gosec // see above
			return
		}
		name := strings.TrimPrefix(p, "/")
		if name != "" && name != "index.html" && exists(dist, name) {
			if strings.HasPrefix(name, "assets/") {
				// Vite puts a content hash in every asset name.
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			files.ServeHTTP(w, r)
			return
		}
		serveIndex(w, dist)
	})
}

func exists(fsys fs.FS, name string) bool {
	st, err := fs.Stat(fsys, name)
	return err == nil && !st.IsDir()
}

func serveIndex(w http.ResponseWriter, dist fs.FS) {
	b, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		http.Error(w, "web UI missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(b)
}
