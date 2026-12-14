# ADR-0005: Pending package updates and reboot status

- Status: accepted
- Date: 2026-12-14

## Context

The package count on the dashboard says nothing about what to do. For each
server the team wants to see which packages have updates, which of those are
security fixes, which are major version jumps that may break something, and
whether the host waits for a reboot. All of it must work without root
(AGENTS.md, "Privilege model") and without changing the host ("Agent
rules"). Only operating-system packages are in scope; application
dependencies (npm, composer, pip, go.mod) are not.

## Decision

**The agent reads what the package manager already knows. It never
refreshes the metadata.** `apt-get update`, `dnf makecache` and `apk update`
write to the host and need root, so they stay with the host's own timers
(apt-daily, dnf-makecache, cron). The agent reports how old the metadata
is, so a stale list is visible instead of looking like "up to date".

| Manager | Pending updates (unprivileged) | Security flag | Metadata age |
|---|---|---|---|
| apt | `apt-get -s -o Debug::NoLocking=1 dist-upgrade`, `Inst` lines | an origin suite ending in `-security` | newest of the `lists/` and `lists/partial/` directory mtimes and the `periodic/update*-stamp` files |
| dnf (yum) | `dnf -C -q check-update` (exit 100 = updates) | `dnf -C -q updateinfo list --updates --security` | newest `*.solv` in `/var/cache/dnf` |
| apk | `apk list --upgradable` | unknown (`null`) | newest `APKINDEX.*.tar.gz` in `/var/cache/apk` |

`-C` makes dnf read the system cache as an ordinary user. Commands run with
`LC_ALL=C` and without a shell. A failure becomes `error` in the report,
and the dashboard shows it; an empty list then means "unknown".

**Reboot status** comes from what exists on the host, as `true`, `false` or
`null` (cannot tell):

- `/run/reboot-required` (Debian and Ubuntu), with the packages listed in
  `reboot-required.pkgs`;
- `needs-restarting -r` when installed (RHEL family);
- the kernel: if the running kernel's modules are gone from `/lib/modules`,
  or a newer kernel of the same flavour is installed, the host runs an old
  kernel. Without `/lib/modules` (containers) this check says nothing.

**Cadence:** the report travels with the package inventory: on the first
heartbeat, then every `-inventory-interval` (1 h by default), and right
after the package database, the package lists or the reboot marker change
(the agent compares their mtimes on every heartbeat), so an upgrade shows
up within one heartbeat.

**The server decides what "major" means**, so the heuristic can improve
without an agent release: drop the epoch and the packaging revision, compare
the leading number of a dotted version. A leading number of 1000 or more is
a calendar version (`2024a`, `20240226`) and never counts, nor does a plain
counter without dots (`usr-is-merged 35 → 37`) or a `0.x` bump: on real
Debian 12 and Rocky 9 hosts, `elfutils 0.189 → 0.195` and
`p11-kit 0.24 → 0.26` are routine updates. A package that is pulled in new
is not major.

**Storage:** the latest successful list lives in `package_updates`, one row
per `(agent, name, arch)`. Each report replaces the rows but keeps
`first_seen_at` for packages that still have an update, so "a security
update has been waiting for N days" is answerable. A failed check keeps the
previous list and records the error and its time. Status columns on
`agents` hold the manager, check times, metadata age and reboot state
(`reboot_required_since` set when it turns true).

**Alerts** (Hangar): security updates pending longer than
`DAEMON_SECURITY_UPDATE_WARN_DAYS`, and a reboot pending longer than
`DAEMON_REBOOT_WARN_DAYS`. Both are warnings.

## Consequences

- If the host never refreshes its metadata, the list stays empty or stale.
  The dashboard says how old the metadata is instead of hiding it.
- apk hosts get no security flag. Matching packages against vulnerability
  data is Дежурный's job (osv-scanner), not this heuristic's.
- `apt-get -s` costs a second or two of CPU once an hour; dnf with `-C` does
  no network I/O.
- "Major" is a heuristic. It catches `nodejs 18 → 20` and
  `docker-ce 5:24 → 5:25`; it misses renamed packages such as
  `postgresql-15 → postgresql-16`, which are new packages, not updates.
