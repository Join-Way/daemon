package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/join-way/daemon/protocol"
	"github.com/join-way/daemon/server/internal/auth"
	"github.com/join-way/daemon/server/internal/db"
)

// Security scheme names from api/openapi.yaml.
const (
	schemeAgent = "agentToken"
	schemeAdmin = "adminToken"
)

// Request body limits. A heartbeat may carry up to 50 000 packages.
const (
	maxBodyDefault   = 64 << 10
	maxBodyHeartbeat = 16 << 20
)

// gate runs before every API handler. Everything it does comes from the spec:
//
//  1. find the operation; unknown paths get a JSON 404 or 405;
//  2. authenticate as the operation's `security` requires, before reading
//     the body (operations without `security` are public); too many wrong
//     admin tokens from one address get a 429;
//  3. cap the body size;
//  4. validate parameters and body against the spec (422 on mismatch).
//
// Handlers can therefore trust that the caller is authenticated and the input
// matches the contract.
type gate struct {
	router     routers.Router
	queries    *db.Queries
	adminToken string
	adminLimit *auth.Limiter
	log        *slog.Logger
}

func newGate(spec []byte, q *db.Queries, adminToken string, adminLimit *auth.Limiter, log *slog.Logger) (*gate, error) {
	doc, err := LoadSpec(spec)
	if err != nil {
		return nil, err
	}
	router, err := gorillamux.NewRouter(doc)
	if err != nil {
		return nil, err
	}
	return &gate{router: router, queries: q, adminToken: adminToken, adminLimit: adminLimit, log: log}, nil
}

// LoadSpec parses and validates the embedded OpenAPI document.
func LoadSpec(spec []byte) (*openapi3.T, error) {
	doc, err := openapi3.NewLoader().LoadFromData(spec)
	if err != nil {
		return nil, fmt.Errorf("parse openapi.yaml: %w", err)
	}
	if err := doc.Validate(context.Background()); err != nil {
		return nil, fmt.Errorf("invalid openapi.yaml: %w", err)
	}
	return doc, nil
}

// requiredScheme returns the single security scheme an operation needs, or
// "" for a public operation. Anything else is a spec this gate does not
// understand, and the request is refused rather than let through.
func requiredScheme(op *openapi3.Operation) (string, error) {
	if op.Security == nil || len(*op.Security) == 0 {
		return "", nil
	}
	reqs := *op.Security
	if len(reqs) != 1 || len(reqs[0]) != 1 {
		return "", fmt.Errorf("operation %s: only a single security scheme is supported", op.OperationID)
	}
	for name := range reqs[0] {
		if name == schemeAgent || name == schemeAdmin {
			return name, nil
		}
		return "", fmt.Errorf("operation %s: unknown security scheme %q", op.OperationID, name)
	}
	return "", nil
}

func (g *gate) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route, pathParams, err := g.router.FindRoute(r)
		if err != nil {
			if errors.Is(err, routers.ErrMethodNotAllowed) {
				writeError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			writeError(w, http.StatusNotFound, "not found")
			return
		}

		scheme, err := requiredScheme(route.Operation)
		if err != nil {
			g.log.Error("refusing request", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		clientIP := auth.ClientIP(r)
		ctx := withClientIP(r.Context(), clientIP)
		switch scheme {
		case schemeAdmin:
			token := auth.BearerToken(r)
			if token == "" { // not a guess, so it does not count as one
				unauthorized(w, "admin token required")
				return
			}
			result, wait := g.adminLimit.Try(clientIP, token, g.adminToken)
			switch result {
			case auth.Accepted:
			case auth.Limited:
				w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(wait)))
				writeError(w, http.StatusTooManyRequests, tooManyAttempts)
				return
			default:
				if result == auth.LimitReached {
					g.log.Warn("too many wrong admin tokens, limiting this address", "client_ip", clientIP)
				}
				unauthorized(w, "admin token required")
				return
			}
		case schemeAgent:
			id, msg, err := g.agentFromToken(ctx, auth.BearerToken(r))
			if err != nil {
				g.log.Error("agent lookup failed", "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			if msg != "" {
				unauthorized(w, msg)
				return
			}
			ctx = withAgent(ctx, id)
		}

		limit := int64(maxBodyDefault)
		if route.Operation.OperationID == "heartbeat" {
			limit = maxBodyHeartbeat
		}
		r = r.WithContext(ctx)
		r.Body = http.MaxBytesReader(w, r.Body, limit)

		input := &openapi3filter.RequestValidationInput{
			Request: r, PathParams: pathParams, Route: route,
			Options: &openapi3filter.Options{
				// Authentication was done above; the validator only checks the shape.
				AuthenticationFunc: openapi3filter.NoopAuthenticationFunc,
			},
		}
		if err := openapi3filter.ValidateRequest(ctx, input); err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body larger than %d bytes", limit))
				return
			}
			writeError(w, http.StatusUnprocessableEntity, validationMessage(err))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// agentFromToken returns the agent a token belongs to, or a message for the
// 401 response when it belongs to none.
func (g *gate) agentFromToken(ctx context.Context, token string) (uuid.UUID, string, error) {
	if !auth.LooksLikeAgentToken(token) {
		return uuid.Nil, "agent token required", nil
	}
	hash := auth.HashToken(token)
	row, err := g.queries.GetAgentByTokenHash(ctx, hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, "unknown agent token; re-enroll this host", nil
	}
	if err != nil {
		return uuid.Nil, "", err
	}
	// The lookup is by hash; compare again in constant time so the check never
	// depends on how the database compares strings.
	if !auth.Equal(row.TokenHash, hash) {
		return uuid.Nil, "unknown agent token; re-enroll this host", nil
	}
	return row.ID, "", nil
}

// validationMessage turns a kin-openapi error into a short, useful reason
// such as `body /metrics/load1: number must be at least 0`.
func validationMessage(err error) string {
	var se *openapi3.SchemaError
	if errors.As(err, &se) {
		where := "/" + strings.Join(se.JSONPointer(), "/")
		return "body " + where + ": " + se.Reason
	}
	var re *openapi3filter.RequestError
	if errors.As(err, &re) {
		if re.Parameter != nil {
			return fmt.Sprintf("parameter %s: %s", re.Parameter.Name, re.Reason)
		}
		if re.Reason != "" {
			return re.Reason
		}
	}
	return "request does not match the API contract"
}

type ctxKey int

const (
	agentKey    ctxKey = 1
	clientIPKey ctxKey = 2
)

func withAgent(ctx context.Context, id uuid.UUID) context.Context {
	return context.WithValue(ctx, agentKey, id)
}

// agentFrom returns the authenticated agent. Handlers for agent operations
// fail closed if it is missing.
func agentFrom(ctx context.Context) (uuid.UUID, bool) {
	id, ok := ctx.Value(agentKey).(uuid.UUID)
	return id, ok && id != uuid.Nil
}

func withClientIP(ctx context.Context, ip netip.Addr) context.Context {
	return context.WithValue(ctx, clientIPKey, ip)
}

// clientIPFrom returns the address of the client. Without one it returns the
// zero Addr, for which all callers share one limit.
func clientIPFrom(ctx context.Context) netip.Addr {
	ip, _ := ctx.Value(clientIPKey).(netip.Addr)
	return ip
}

const tooManyAttempts = "too many wrong tokens from this address; wait and try again"

// retryAfterSeconds rounds up, so a client that obeys it is never early.
func retryAfterSeconds(wait time.Duration) int {
	return max(int(math.Ceil(wait.Seconds())), 1)
}

func unauthorized(w http.ResponseWriter, detail string) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeError(w, http.StatusUnauthorized, detail)
}

// writeError writes {"detail": ...}. It is only used outside the generated
// handlers (gate, router); handlers return typed responses instead.
func writeError(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(protocol.Error{Detail: detail})
}
