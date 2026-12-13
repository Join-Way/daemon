# ADR-0003: Rewrite daemon-server in Go

- Status: accepted
- Date: 2026-12-13

## Context

The first control plane was FastAPI + SQLAlchemy + Alembic, with a
hand-written job scheduler. Most code in this repository is written by AI
agents and reviewed by humans, so what matters most is how much a reviewer
can trust and check, not how fast a person can type it:

- The compiler, `go vet` and golangci-lint (gosec, errcheck, staticcheck)
  reject a large class of mistakes before anything runs.
- Go has little implicit behavior (no ORM sessions, decorators or
  metaclasses), so every line does what it says.
- The agent is already Go. With a shared `protocol` module, agent and server
  cannot disagree about wire types, and later about task signatures.
- One static binary with the UI embedded is the simplest possible self-host.

## Decision

- `daemon-server` is Go: stdlib `net/http` (1.22 routing patterns),
  `log/slog`, pgx/v5 + sqlc (SQL in `.sql` files, no ORM), goose migrations
  embedded in the binary, River for jobs.
- `api/openapi.yaml` is the hand-written source of truth. oapi-codegen
  generates `protocol/` (models, shared with the agent) and the strict-server
  interface. Handlers return typed responses only.
- Authentication and request validation happen in one gate in front of the
  generated router. It reads each operation's `security` from the spec, so
  an operation without one is public. A test pins the public set to
  `{healthz, registerAgent}`. The gate checks the token **before** reading
  the body, caps body size with `http.MaxBytesReader`, then validates the
  request against the spec (kin-openapi).
- The SPA (and Swagger UI for `/docs`) is embedded with `go:embed`. The
  spec is served as-is at `/openapi.yaml`.
- The Docker image is the static binary on `distroless/static:nonroot`.

### No migration from the Python server

The Python server was never deployed and never held real data, so there is
nothing to migrate: no database adoption, no SQLAlchemy-style URLs, no
upgrade docs. The goose schema starts fresh.

The API keeps the paths, JSON field names, status codes, the `dmn_agt_`
token format and sha256 token hashes, because `api/openapi.yaml` is the
contract, not for backward compatibility. Decisions made with the rewrite:

- Every error body is `{"detail": "<message>"}`, validation errors (422)
  included.
- `/healthz` pings the database and returns 503 when it is unreachable.
- The server listens on `:8080` by default.
- Timestamps map to `time.Time` (UTC) and nullable columns to pointers in
  the sqlc output, instead of `pgtype.Timestamptz`. The database type is
  still `timestamptz`; the Go side is simpler to read and review.

## Consequences

- One language and one toolchain for agent and server. The repository
  contains no Python: tooling and tests are Go (plus Node for `web/`).
- Self-host is one binary plus PostgreSQL. The image is ~32 MB.
- Generated code (`gen.go`, sqlc output, `schema.d.ts`) is committed and
  reviewed through its inputs. The contract CI job fails when any of it is
  stale.
