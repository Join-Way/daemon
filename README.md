# daemon

> Working name. Monitoring, security watch and self-verifying backups for
> agencies that run many client projects on their own servers.

**Status: early development.** The first module, Hangar, works end to end. Of
Дежурный CVE matching and listening ports are built; RestoreRunner is not started. It has not run on a real server yet, so do not rely
on it in production. See the [roadmap](AGENTS.md#roadmap).

## Modules

1. **Hangar** (built): one dashboard for every client server, covering health, uptime, SSL and domain expiry, and pending package updates.
2. **Дежурный (on-call)** (started): read-only security watch. CVE matching (OSV, CISA KEV) and listening ports are built; login and baseline anomaly alerts are planned.
3. **RestoreRunner** (planned): restic backups with automatic restore verification.

What daemon does today:

- **Servers:** online/offline, load, memory and disk with charts over time,
  the package list and its changes, pending updates (security and major ones
  marked) and whether a reboot is due.
- **Ports:** what each server listens on, with a warning when a new port
  listens on every address or a public one.
- **Sites:** uptime, TLS certificate expiry and domain expiry, checked by URL
  without an agent.
- **Vulnerabilities:** known CVEs of each server's installed packages
  (Debian, Ubuntu, Alpine, Rocky Linux, AlmaLinux), which of them are being
  exploited, and the command that fixes them. Package names and versions are
  sent to api.osv.dev; `DAEMON_VULN_SCAN=false` turns it off.
- **Alerts:** an exploited vulnerability with a fix, offline server, site down, expiring certificate or domain,
  security updates or a reboot left pending, disk almost full, a new listening port. They go to
  Telegram in English or Russian and stay in the dashboard's history.

To install it, see [deploy/README.md](deploy/README.md).

## How it works

A small Go agent on each server makes outbound HTTPS calls to the control
plane, a single Go binary with the web UI embedded, backed by PostgreSQL. Monitored servers
open no ports, and the platform stores no SSH keys. Anything that changes a
server must be signed with an operator key that is pinned on the host and
never held by the platform. See [ADR-0001](docs/adr/0001-architecture.md)
and [ADR-0003](docs/adr/0003-go-server.md).

## Repository layout

| Path | What | License |
|---|---|---|
| `api/openapi.yaml` | The HTTP contract, hand-written; everything else is generated from it | — |
| `protocol/` | Go wire types shared by agent and server (generated) | Apache-2.0 |
| `agent/` | Go agent (`daemon-agent`) | Apache-2.0 |
| `server/` | Go control plane (`daemon-server`) | AGPL-3.0 |
| `web/` | React + Vite SPA, embedded in the server binary | AGPL-3.0 |
| `deploy/` | Compose file, Dockerfile, systemd unit, installer | — |
| `docs/adr/` | Architecture decision records | — |

## Development

Requirements: Go (see `server/go.mod`), Node 24, Docker (PostgreSQL for
tests, sqlc for code generation). `go.work` ties the three Go modules together.

```sh
pre-commit install   # gitleaks, gofmt, biome (pre-commit: https://pre-commit.com/#install)

# PostgreSQL for the server tests (each test gets its own schema)
docker run -d --name daemon-pg -e POSTGRES_USER=daemon -e POSTGRES_PASSWORD=daemon \
    -e POSTGRES_DB=daemon_test -p 5432:5432 postgres:17
export TEST_DATABASE_URL=postgresql://daemon:daemon@localhost:5432/daemon_test

make test        # agent, protocol, server (DB tests skip without TEST_DATABASE_URL)
make test-web    # web unit tests (needs Node)
make lint
make generate    # after editing api/openapi.yaml or server/internal/db/queries/*.sql
make build       # web + static binaries in bin/
```

Run the server locally (the web UI is a placeholder until `make web`):

```sh
export DAEMON_DATABASE_URL=postgresql://daemon:daemon@localhost:5432/daemon \
       DAEMON_ENROLL_TOKEN=$(openssl rand -hex 16) DAEMON_ADMIN_TOKEN=$(openssl rand -hex 16)
cd server && go run ./cmd/daemon-server          # http://localhost:8080, API docs at /docs
cd web && npm run dev                            # UI with hot reload, proxies /api to :8080
```

Without `make`, the commands in the `Makefile` work as they are in Git Bash.

## Releasing

[release-please](https://github.com/googleapis/release-please) reads the
[Conventional Commits](https://www.conventionalcommits.org/) on `main` and
keeps a release pull request open with the next version and `CHANGELOG.md`.

1. Merge the release pull request. This creates the tag and a draft release,
   and starts the `release` workflow on the tag.
2. Wait for the workflow to attach the binaries, SBOMs and signature to the
   draft and to push the server image.
3. Check the draft and press **Publish**. Do not create a new release by hand:
   it would have no files.

Only `feat`, `fix` and breaking changes (`!`) lead to a new version. A commit
without a conventional prefix is ignored, so give squash-merged pull requests a
conventional title. Checks may not start by themselves on the release pull
request; close and reopen it to run them.

Repository setting needed once: **Settings → Actions → General → Allow GitHub
Actions to create and approve pull requests**. Without it the `release-please`
workflow fails with "GitHub Actions is not permitted to create or approve pull
requests".

Do not open the release pull request by hand from the
`release-please--branches--main` branch. Without the label and description that
release-please adds, merging it raises the version but creates no tag and no
release. If that has happened, for example with version `X.Y.Z`:

1. Tag the merge commit of that pull request and push the tag. The `release`
   workflow starts on it and makes a draft release:

   ```sh
   git tag -a vX.Y.Z <merge commit> -m vX.Y.Z
   git push origin vX.Y.Z
   ```
2. The notes of this draft are empty: paste the version's section from
   `CHANGELOG.md`. Check the files and press **Publish**.
3. Re-run the latest `release-please` workflow run. The next release pull
   request then lists only the changes made after `vX.Y.Z`.

Contributor and agent guidelines are in [AGENTS.md](AGENTS.md).
