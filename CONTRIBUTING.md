# Contributing

**Outside pull requests are not accepted yet.** They will be once the project
has a Contributor License Agreement (CLA). Issues are welcome: bug reports,
questions and ideas. Do not report a vulnerability in an issue; see
[SECURITY.md](SECURITY.md).

The rest of this page is for the team. [AGENTS.md](AGENTS.md) has the full
design and the rules for code.

## Setup and checks

See [Development](README.md#development) for the requirements, the pre-commit
hooks, and the `make` targets for tests, lint and build. CI runs on every pull
request and must pass.

## Spec first

`api/openapi.yaml` is the source of truth for the HTTP API, and
`server/internal/db/queries/*.sql` for the database code. Edit these, run
`make generate` and commit the result. Never edit a generated file by hand:

- `protocol/gen.go`
- `server/internal/api/gen.go` and `server/internal/api/openapi.yaml`
- the sqlc output in `server/internal/db/` (`*.sql.go`, `db.go`, `models.go`,
  `copyfrom.go`)
- `web/src/api/schema.d.ts`

CI fails when generated files are stale.

## Tests

Database tests use a real PostgreSQL, never SQLite or mocks. Set
`TEST_DATABASE_URL` (see [Development](README.md#development)); without it
they are skipped on your machine, while CI requires them.

Do not change a test to make it pass. A failing security test (forged token,
wrong key) means the code is wrong.

## Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/):
  `feat(agent): …`, `fix(server): …`, `docs: …`. They decide the version and
  the changelog (see [Releasing](README.md#releasing)).
- Keep pull requests small and branches short (1–3 days). We squash-merge, so
  the pull request title needs a conventional prefix too.
- Code and docs are in English. Never commit a secret.

## Paths that need careful review

A human reads every diff before it is merged. These paths need a line-by-line
review ([CODEOWNERS](.github/CODEOWNERS)):

- `protocol/` and `api/openapi.yaml`
- `server/internal/auth/`, `server/internal/api/gate.go`,
  `server/internal/config/`
- `agent/internal/state/`, `agent/internal/keys/`,
  `agent/internal/atomicfile/`
- `server/internal/db/migrations/`
- `deploy/` and `.github/`
- anything else that touches tokens or file permissions

If a change alters what the agent can access or what leaves a host, update
[docs/threat-model.md](docs/threat-model.md) in the same pull request.

## Decisions

Record any non-obvious decision as half a page in `docs/adr/NNNN-title.md`:
context, decision, consequences.
