# Deploying daemon

This guide covers the most common setup: one product on one VPS, one domain,
Caddy for HTTPS and Telegram for alerts. You do not need to create a client or
a project anywhere.

You need:

- a Linux VPS with Docker (Compose v2) and ports 80 and 443 open;
- a DNS name such as `monitor.example.com` with an `A` record (and `AAAA`, if
  the host has IPv6) pointing at the control plane;
- [Caddy](https://caddyserver.com/docs/install) installed on that host.

Read [Do not monitor a host only from itself](#do-not-monitor-a-host-only-from-itself)
before you pick where the control plane runs.

## 1. Control plane: one binary + PostgreSQL

Get the repository (or just `deploy/docker-compose.yml` and
`deploy/.env.example`) onto the host, then:

```sh
cp deploy/.env.example deploy/.env      # fill in three secrets
chmod 600 deploy/.env
docker compose -f deploy/docker-compose.yml up -d
curl http://127.0.0.1:8080/healthz      # {"status":"ok"}
```

Generate each secret separately with `openssl rand -hex 32`. Hex is safe inside
the database URL that compose builds from `POSTGRES_PASSWORD`.

This runs the released image `ghcr.io/join-way/daemon-server`. Set
`DAEMON_VERSION` in `deploy/.env` to pin a release (`X.Y.Z`, without the `v`);
upgrade by changing it and running `docker compose … pull && docker compose … up -d`.
**Upgrade the server before the agents.** The API rejects unknown fields, so an
agent newer than the server sends only basic heartbeats (metrics, packages and
pending updates, without what vulnerability matching needs and without
listening ports) and logs "the server is older than this agent". After the
server is upgraded it sends everything again within an hour, or at once when
restarted. Agents up to v0.3.0 do not do this: against an older server they get
422 and show as offline.
Upgrade the agents afterwards: an older agent does not report what
vulnerability matching needs, and its server stays "not scanned yet".
While the package is private, run `docker login ghcr.io` first with a token
that has the `read:packages` scope. To build the image from a checkout instead:

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.build.yml up -d --build
```

The image is signed. To check it before running it:

```sh
cosign verify ghcr.io/join-way/daemon-server:X.Y.Z \
    --certificate-identity-regexp '^https://github\.com/Join-Way/daemon/\.github/workflows/release\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The server applies database migrations on every start and serves the web UI at
`/`, the API spec at `/openapi.yaml` and interactive API docs at `/docs`
(`DAEMON_API_DOCS=false` hides them).

Without Docker, run the `daemon-server` release binary with the same
`DAEMON_*` variables and `DAEMON_DATABASE_URL` pointing at your PostgreSQL.

The compose file passes on only the variables listed in `deploy/.env.example`.
To change one of these, add it to the `environment` of the `server` service:

| Variable | Default | What it does |
|---|---|---|
| `DAEMON_AUTO_MIGRATE` | `true` | `false` stops migrations on start; run `docker compose -f deploy/docker-compose.yml run --rm server migrate up` yourself |
| `DAEMON_RETENTION_RAW_DAYS` | 7 | raw metrics, one row per heartbeat |
| `DAEMON_RETENTION_5M_DAYS` | 90 | 5-minute averages |
| `DAEMON_RETENTION_1H_DAYS` | 730 | 1-hour averages |
| `DAEMON_RETENTION_CHECK_RESULTS_DAYS` | 30 | results of site checks |
| `DAEMON_RETENTION_INVENTORY_DAYS` | 365 | package change history |

### Outbound access and vulnerabilities

Besides Telegram and your sites, the server calls two hosts over HTTPS:
`api.osv.dev` (which installed packages have known vulnerabilities) and
`www.cisa.gov` (which of them are being exploited). Allow both if a firewall
limits outbound traffic. The server sends package names, versions and the
distribution to OSV, nothing that names a host
([threat model](../docs/threat-model.md)). Set `DAEMON_VULN_SCAN=false` in
`deploy/.env` to send nothing and check nothing.

A host is scanned when its packages or kernel change and every six hours. The
first scan of a long-unpatched host can take about ten minutes.

### HTTPS with Caddy

The server listens on `127.0.0.1:8080` only. Add this to
`/etc/caddy/Caddyfile` and run `sudo systemctl reload caddy`:

```
monitor.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Caddy gets and renews the certificate itself. Open
`https://monitor.example.com` and sign in with `DAEMON_ADMIN_TOKEN`. Then
[protect the dashboard](#protect-the-dashboard).

## 2. Operator key, once per operator, on your own machine

On Linux, with the `daemon-agent` binary from a release (see step 3):

```sh
mkdir -p ~/.config/daemon && chmod 700 ~/.config/daemon
daemon-agent keygen -out ~/.config/daemon/operator.key
```

Releases have no Windows or macOS build. There, run it from a checkout of this
repository with Go installed (the version in `agent/go.mod` or newer). On macOS
or in Git Bash:

```sh
mkdir -p ~/.config/daemon && chmod 700 ~/.config/daemon
cd agent
go run ./cmd/daemon-agent keygen -out ~/.config/daemon/operator.key
```

In PowerShell:

```powershell
New-Item -ItemType Directory -Force "$HOME\.config\daemon"
cd agent
go run ./cmd/daemon-agent keygen -out "$HOME\.config\daemon\operator.key"
```

Windows does not apply Unix file modes, so keep the key inside your own user
profile.

This prints the public key and its fingerprint. The private key never goes to
a server. Hosts pin the public key at install time. Without a pinned key a
host stays read-only for good. See [ADR-0001](../docs/adr/0001-architecture.md).

## 3. Agent, on each server

Each [release](https://github.com/Join-Way/daemon/releases) has
`daemon-agent_<version>_linux_<amd64|arm64>.tar.gz` with the binary and
`install.sh`, plus `checksums.txt` and its cosign signature. Download the
archive for the host's architecture, `checksums.txt` and
`checksums.txt.sigstore.json`, then check them before installing:

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
    --certificate-identity-regexp '^https://github\.com/Join-Way/daemon/\.github/workflows/release\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
tar xzf daemon-agent_*_linux_amd64.tar.gz
```

Then, on the host, run this one command with your operator public key and your
address. It asks for `DAEMON_ENROLL_TOKEN`; paste it and press Enter (nothing is
shown). The token is read inside the `sudo` shell, so it lands neither in the
shell history nor in the `sudo` log:

```sh
sudo bash -c 'read -rsp "Enrollment token: " DAEMON_ENROLL_TOKEN && echo &&
    export DAEMON_ENROLL_TOKEN && DAEMON_OPERATOR_KEY=… ./install.sh \
    --server https://monitor.example.com --binary ./daemon-agent'
```

The operator key is a public key, so it may stay on the command line.

Check that the printed fingerprint matches the one from `keygen`. The server
should appear in the dashboard within a few seconds.

Install profiles (`--profile`):

| Profile | Adds | Use it for |
|---|---|---|
| `hangar` (default, the only one for now) | nothing | metrics, packages, pending updates, liveness |

A `watch` profile (log-reading groups for login monitoring) arrives with the
Дежурный module; the installer refuses it until then.

Useful commands:

```sh
journalctl -u daemon-agent -f              # logs
sudo -u daemon-agent daemon-agent -once    # one heartbeat now, prints errors
systemd-analyze security daemon-agent      # hardening score (≈1.4)
./install.sh --print-unit                  # the unit the installer writes
```

If the host reaches the server only through a proxy: `sudo` drops `HTTPS_PROXY`,
so add `--preserve-env=HTTPS_PROXY` after `sudo` in the install and `-once`
commands, and give the service the variable with
`sudo systemctl edit daemon-agent` (`Environment=HTTPS_PROXY=…` under
`[Service]`).

If the server rejects the agent token, the agent exits with code 3 and
systemd stops restarting it. To re-enroll, remove
`/var/lib/daemon-agent/state.json` and run the installer again with an
enrollment token.

## 4. Telegram alerts

1. In Telegram, message [@BotFather](https://t.me/BotFather), send `/newbot`
   and copy the bot token.
2. Add the bot to your team chat (or open a private chat with it) and send
   `/start` there.
3. Read the chat id. This keeps the token out of your shell history:

   ```sh
   read -rs TG_TOKEN
   curl -s "https://api.telegram.org/bot$TG_TOKEN/getUpdates"
   unset TG_TOKEN
   ```

   Take `"chat":{"id":…}` from the answer. Group ids are negative.
4. Set both values in `deploy/.env` and recreate the server:

   ```sh
   DAEMON_TELEGRAM_BOT_TOKEN=…
   DAEMON_TELEGRAM_CHAT_ID=…
   DAEMON_ALERT_LANGUAGE=ru    # or en
   ```

   ```sh
   docker compose -f deploy/docker-compose.yml up -d
   ```

You get a message when a problem opens and when it is resolved:

| Problem | When |
|---|---|
| Exploited vulnerability | a package has a vulnerability on CISA's exploited list and a fix is available; one alert per server and package, with the command |
| New listening port | a port that was not in the server's first report and is not marked as expected listens on every address or a public one for 10 minutes. Mark it on the server page. Upgrade the server before the agents |
| Server offline | no heartbeat for `DAEMON_OFFLINE_AFTER_SECONDS` (90) |
| Site down | `DAEMON_CHECK_FAILURES_TO_DOWN` (2) failed checks in a row |
| TLS certificate expiring | `DAEMON_CERT_WARN_DAYS` (14) or fewer left |
| Domain expiring | `DAEMON_DOMAIN_WARN_DAYS` (30) or fewer left |
| Security updates not installed | a security update waits longer than `DAEMON_SECURITY_UPDATE_WARN_DAYS` (3) |
| Reboot required | the host waits for a reboot longer than `DAEMON_REBOOT_WARN_DAYS` (7) |
| Disk almost full | disk used reaches `DAEMON_DISK_WARN_PCT` (80%) or `DAEMON_DISK_CRIT_PCT` (90%); closes only when usage falls 5 points below the warning threshold, so a disk hovering near it does not flap. Silent hosts are not judged |

After the server was stopped or asleep, or lost its database, it waits about two
minutes (the offline threshold plus 15 s) before it announces a new offline
server or site, so agents can report first. Alerts already open stay open.

Updates are read from the host's package manager as it already knows them;
the agent never runs `apt-get update` or `dnf makecache` (that needs root and
changes the host). Keep the host's own refresh enabled (on Debian and Ubuntu
`apt-daily.timer` or `unattended-upgrades`, on RHEL `dnf-makecache.timer`,
on Alpine a cron job with `apk update`). The server page shows how old the
package lists are, so a host that never refreshes them is visible.

On **Linux Mint** (checked on 22.3):

- `apt-daily.timer` is enabled but refreshes nothing until apt is told to. To
  refresh the lists daily, without installing anything:

  ```sh
  echo 'APT::Periodic::Update-Package-Lists "1";' | sudo tee /etc/apt/apt.conf.d/10periodic
  ```

- Updates from Mint's own repository, Firefox included, are listed but not
  marked as security updates, so they never raise the "Security updates not
  installed" alert.
- Without the `update-notifier-common` package, only a new kernel is reported
  as needing a reboot, not an updated libc, for example.
- A laptop that sleeps is reported as offline after
  `DAEMON_OFFLINE_AFTER_SECONDS`.

Add your site on the **Sites** tab. To test delivery, stop the agent on a host
(`sudo systemctl stop daemon-agent`), wait about two minutes, then start it
again. Alerts that opened before Telegram was configured are not sent later. If
nothing arrives, look at `docker compose -f deploy/docker-compose.yml logs server`.

## Do not monitor a host only from itself

If `daemon-server` runs on the VPS it monitors, a VPS outage takes down the
dashboard and the alerts together with your site: **you get no message at all**.
A stopped Docker, a full disk or a broken network do the same.

- **Better:** run the control plane (this compose file and Caddy) on a second,
  small host, and only the agent on the VPS you care about.
- **If you have one host:** pair it with an uptime check that runs somewhere
  else (any hosted monitoring service) and watches
  `https://monitor.example.com/healthz`. It answers 200 when the server can
  reach its database and 503 when it cannot.

A single host still warns you about expiring certificates and domains, which is
useful on its own. It cannot report its own death.

## Protect the dashboard

The dashboard is public as soon as Caddy serves it, and one token opens it.

- **HTTPS only.** Keep the server on `127.0.0.1:8080` (the default
  `DAEMON_BIND`) so that Caddy is the only way in.
- **A long random token.** `DAEMON_ADMIN_TOKEN` from `openssl rand -hex 32`,
  different from the enrollment token. To rotate it, change `deploy/.env` and
  run `docker compose … up -d`. After 10 wrong tokens an address gets one
  attempt per 30 seconds; that slows guessing down but does not make a
  memorable token safe.
- **The proxy must send `X-Forwarded-For`.** Caddy does it by default; in
  nginx add `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`.
  Without it everyone shares one limit, and a stranger's wrong tokens can lock
  you out.
- **Hide the API docs** if you do not use them: `DAEMON_API_DOCS=false`.
- **Restrict who can reach it,** with one of the two options below.

Agents and your external uptime check have no way to sign in at a gateway, so
these paths must stay reachable from anywhere. The agent paths check their own
tokens; `/healthz` reveals only whether the server is up.

```
/api/v1/agents/register
/api/v1/agents/heartbeat
/api/v1/agents/tasks
/healthz
```

Do not open `/api/v1/agents*`: the list and delete endpoints are admin ones.

### Option A: IP allowlist in Caddy

For a fixed office or VPN address. Replace the example addresses with yours,
including IPv6 ones if the domain has an `AAAA` record:

```
monitor.example.com {
    @blocked {
        not remote_ip 203.0.113.7 2001:db8::/48
        not path /api/v1/agents/register /api/v1/agents/heartbeat /api/v1/agents/tasks /healthz
    }
    respond @blocked 403
    reverse_proxy 127.0.0.1:8080
}
```

Check it from a phone on mobile data: `/` must answer 403 and `/healthz` 200.

### Option B: Cloudflare Access

For people without a fixed address. The domain must be proxied through
Cloudflare (orange cloud) with SSL/TLS mode **Full (strict)**.

1. In Zero Trust, add a self-hosted application for `monitor.example.com` and
   allow only your team's e-mail addresses.
2. Add a second application (or one per path) for the four paths above with a
   **Bypass** policy for everyone. Without it agents stop reporting.
3. In the server's firewall, accept ports 80 and 443 only from
   [Cloudflare's address ranges](https://www.cloudflare.com/ips/). Otherwise
   anyone who finds the host's IP address goes around Access.
4. Tell Caddy the visitor's real address. Behind Cloudflare, Caddy sees only
   Cloudflare's edge address, so without this every visitor shares one limit
   on wrong tokens and a stranger can lock the admin out:

   ```
   monitor.example.com {
       reverse_proxy 127.0.0.1:8080 {
           header_up X-Forwarded-For {http.request.header.CF-Connecting-IP}
       }
   }
   ```

   This replaces any `X-Forwarded-For` the visitor sent with exactly one
   entry, Cloudflare's `CF-Connecting-IP`. It is safe only together with
   step 3: if anyone but Cloudflare can reach ports 80 and 443, they can send
   a forged `CF-Connecting-IP` and pick the address they are limited as.

Access is a second lock: you still sign in with `DAEMON_ADMIN_TOKEN`.

## What the agent can access

See [docs/threat-model.md](../docs/threat-model.md).
