package api

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/join-way/daemon/server/internal/auth"
)

// NewHandler returns the whole HTTP surface of daemon-server:
//
//	/api/v1/*, /healthz  the API (gate + generated strict handlers)
//	/openapi.yaml        the embedded contract, as-is
//	everything else      the web UI (and /docs when enabled), from web
func NewHandler(s *Server, web http.Handler) (http.Handler, error) {
	s.enrollLimit = auth.NewLimiter(s.now)
	g, err := newGate(Spec, s.q(), s.Config.AdminToken, auth.NewLimiter(s.now), s.Log)
	if err != nil {
		return nil, err
	}
	strict := NewStrictHandlerWithOptions(s, nil, StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
		},
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			s.Log.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
		},
	})
	apiMux := http.NewServeMux()
	HandlerWithOptions(strict, StdHTTPServerOptions{
		BaseRouter: apiMux,
		ErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
		},
	})
	api := g.wrap(apiMux)

	root := http.NewServeMux()
	root.Handle("/api/", api)
	root.Handle("/healthz", api)
	root.HandleFunc("GET /openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		_, _ = w.Write(Spec)
	})
	root.Handle("/", web)
	return logRequests(s.Log, root), nil
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// logRequests logs method, path, status and duration of API requests. It
// never logs headers or bodies: they carry tokens.
func logRequests(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if p := recover(); p != nil {
				if p == http.ErrAbortHandler { //nolint:errorlint // sentinel compared by identity, as net/http does
					panic(p)
				}
				log.Error("panic in handler", "path", r.URL.Path, "panic", p)
				if rec.status == http.StatusOK {
					writeError(rec, http.StatusInternalServerError, "internal error")
				}
			}
			if strings.HasPrefix(r.URL.Path, "/api/") || rec.status >= 500 {
				log.Info("request", "method", r.Method, "path", r.URL.Path, "status", rec.status,
					"took_ms", time.Since(started).Milliseconds())
			}
		}()
		next.ServeHTTP(rec, r)
	})
}
