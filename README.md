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
  (Debian, Ubuntu, Linux Mint, Alpine, Rocky Linux, AlmaLinux), which of them are being
  exploited, and the command that fixes them. Package names and versions are
  sent to api.osv.dev; `DAEMON_VULN_SCAN=false` turns it off.
- **Alerts:** an exploited vulnerability with a fix, offline server, site down, expiring certificate or domain,
  security updates or a reboot left pending, disk almost full, a new listening port. They go to
  Telegram in English or Russian and stay in the dashboard's history.

## Quick start

One server, about 5 minutes. This is the short version of
[deploy/README.md](deploy/README.md), which explains each step.

You need a Linux VPS with Docker (Compose v2) and
[Caddy](https://caddyserver.com/docs/install), ports 80 and 443 open, a DNS
name such as `monitor.example.com` pointing at it, and
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) to check
the download. The server you monitor needs systemd.

**Do not monitor a host only from itself.** If `daemon-server` runs on the
server it watches, an outage takes down the alerts too and you hear nothing.
Run the control plane on a second small host, or add an external uptime check
([details](deploy/README.md#do-not-monitor-a-host-only-from-itself)).

While the server image is private, you need access to it and
`docker login ghcr.io` with a `read:packages` token.

**1. Control plane.**

```sh
git clone https://github.com/Join-Way/daemon.git && cd daemon
cp deploy/.env.example deploy/.env    # set 3 secrets, each from: openssl rand -hex 32
chmod 600 deploy/.env
docker compose -f deploy/docker-compose.yml up -d
curl http://127.0.0.1:8080/healthz    # {"status":"ok"}
```

**2. HTTPS.** Add this to `/etc/caddy/Caddyfile`, then run
`sudo systemctl reload caddy`:

```
monitor.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

**3. Agent,** on the server to monitor. From the
[latest release](https://github.com/Join-Way/daemon/releases/latest), download
`daemon-agent_<version>_linux_<amd64|arm64>.tar.gz`, `checksums.txt` and
`checksums.txt.sigstore.json`, then:

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
    --certificate-identity-regexp '^https://github\.com/Join-Way/daemon/\.github/workflows/release\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
tar xzf daemon-agent_*.tar.gz
sudo bash -c 'read -rsp "Enrollment token: " DAEMON_ENROLL_TOKEN && echo &&
    export DAEMON_ENROLL_TOKEN && ./install.sh \
    --server https://monitor.example.com --binary ./daemon-agent'
```

The command asks for the token: paste the value of `DAEMON_ENROLL_TOKEN` from
`deploy/.env` (nothing is shown). That keeps it out of the shell history and the
`sudo` log. This installs a read-only agent. To let the host accept signed changes from later modules, also
pass an [operator public key](deploy/README.md#2-operator-key-once-per-operator-on-your-own-machine)
as `DAEMON_OPERATOR_KEY`.

**4. Sign in** at `https://monitor.example.com` with `DAEMON_ADMIN_TOKEN`. The
server is already listed. Then
[protect the dashboard](deploy/README.md#protect-the-dashboard),
[set up Telegram alerts](deploy/README.md#4-telegram-alerts) and add your site
on the **Sites** tab.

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

Requirements: Go (see `server/go.mod`), Node 26, Docker (PostgreSQL for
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

### Opening the release pull request by hand

If the bot cannot open pull requests, a person can do it. release-please
recognises the pull request by its branch, title, label and description, so all
of them must match. Without the label and the description, merging raises the
version but creates no tag and no release.

1. Check that the latest `release-please` run has updated the branch: its last
   commit, `chore(main): release X.Y.Z`, sits on top of the current `main`.
2. Write `release-body.md` in this form. Copy the version's section, starting
   at its `## [X.Y.Z](…)` heading, from `CHANGELOG.md` on that branch:

   ```markdown
   :robot: I have created a release *beep* *boop*
   ---


   ## [X.Y.Z](https://github.com/Join-Way/daemon/compare/vA.B.C...vX.Y.Z) (YYYY-MM-DD)

   …

   ---
   This PR was generated with [Release Please](https://github.com/googleapis/release-please). See [documentation](https://github.com/googleapis/release-please#release-please).
   ```
3. Open the pull request:

   ```sh
   gh pr create --base main --head release-please--branches--main \
       --title "chore(main): release X.Y.Z" \
       --label "autorelease: pending" --body-file release-body.md
   ```
4. Merge nothing else into `main` until this pull request is merged. Then
   continue with the release steps above.

### A release pull request merged without a tag

This happens when the label or description was missing. For version `X.Y.Z`:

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

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md); guidelines for coding agents are in
[AGENTS.md](AGENTS.md). Report vulnerabilities privately, as
[SECURITY.md](SECURITY.md) describes.
