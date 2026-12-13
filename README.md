# daemon

> Working name. Monitoring, security watch and self-verifying backups for
> agencies that run many client projects on their own servers.

**Status: early development (Milestone 1).** Not ready for production use.

## Modules

1. **Hangar**: one dashboard for every client server, covering health, uptime, SSL and domain expiry, and vulnerable packages.
2. **Дежурный (on-call)**: read-only security watch with CVE matching (OSV, CISA KEV) and login/baseline anomaly alerts.
3. **RestoreRunner**: restic backups with automatic restore verification.

## How it works

A small Go agent on each server makes outbound HTTPS calls to the control
plane (FastAPI + PostgreSQL), which also serves the web UI. Monitored servers
open no ports, and the platform stores no SSH keys. Anything that changes a
server must be signed with an operator key that is pinned on the host and
never held by the platform. See [ADR-0001](docs/adr/0001-architecture.md).

## Repository layout

| Path | What | License |
|---|---|---|
| `agent/` | Go agent (`daemon-agent`) | Apache-2.0 |
| `server/` | FastAPI control plane (uv project) | AGPL-3.0 |
| `web/` | React + Vite SPA | AGPL-3.0 |
| `api/` | Generated OpenAPI contract | — |
| `deploy/` | Compose file, Dockerfile, systemd unit, installer | — |
| `docs/adr/` | Architecture decision records | — |

## Development

Requirements: Go (see `agent/go.mod`), [uv](https://docs.astral.sh/uv/), Node 24, Docker.

```sh
uv tool install pre-commit && pre-commit install   # gitleaks, formatters

cd agent  && go test ./...
cd server && uv sync && uv run pytest
cd web    && npm ci && npm run build
```

Contributor and agent guidelines are in [AGENTS.md](AGENTS.md).
