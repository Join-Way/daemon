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

### Compatibility with the Python server

Existing agents must keep working without re-enrollment:

- Paths, JSON field names, status codes, the `dmn_agt_` token format and the
  sha256 token hashes are unchanged.
- On startup the migrator **adopts** a database the Python server left behind:
  if `alembic_version` is at the last Python revision (`176bdbe6788b`), one
  transaction aligns defaults, CHECK constraints and constraint names with
  `00001_init.sql`, drops `scheduled_jobs` and `alembic_version`, and marks
  goose version 1 as applied. Data is kept. Any other alembic revision is
  refused with instructions, and the database is left untouched. A test
  loads a real dump of a Python-era database and checks that the adopted
  schema equals a fresh one and that the old agent token still resolves.

Deliberate differences:

- Every error body is `{"detail": "<message>"}`. FastAPI returned a list of
  objects for validation errors (422).
- `/healthz` pings the database and returns 503 when it is unreachable.
- The default listen port is 8080 (was 8000). The compose file publishes
  `127.0.0.1:8080`; set `DAEMON_BIND=127.0.0.1:8000` to keep an existing
  reverse proxy unchanged.
- Timestamps map to `time.Time` (UTC) and nullable columns to pointers in
  the sqlc output, instead of `pgtype.Timestamptz`. The database type is
  still `timestamptz`; the Go side is simpler to read and review.

## Consequences

- One language and one toolchain for agent and server. Python, uv and
  Alembic are gone from the repository.
- Self-host is one binary plus PostgreSQL. The image is ~32 MB.
- Generated code (`gen.go`, sqlc output, `schema.d.ts`) is committed and
  reviewed through its inputs. The contract CI job fails when any of it is
  stale.
- The adoption code is only needed until every Python-era install has been
  upgraded once. It can be removed in a later release with a note.
