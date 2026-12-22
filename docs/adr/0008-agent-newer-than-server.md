# ADR-0008: An agent newer than its server

## Context

The API rejects unknown fields. An agent that had learnt new ones got 422 from
an older server on registration and on every heartbeat, so the host showed as
offline although it was fine. Agents and the server are upgraded separately.

## Decision

When a registration or heartbeat gets 422, the agent sends the **basic form**
in the same attempt: only what the request of a v0.3.0 server has (host facts,
metrics, the four capabilities of that agent, packages and pending updates
without source packages). It is an allowlist that copies field by field
(`agent/internal/client/basic.go`), so a new field is not in it, and a test
fails if one gets in.

The agent keeps to the basic form for an hour, then tries the full one with the
inventory and the listening ports; a restart tries it at once. It logs one
warning when it changes to the basic form. A 422 for the basic form too is a
real error. 401 means what it did before.

The server does not change, and no version is negotiated: servers that are
already installed could not take part.

## Consequences

- **Server first stays the recommended order.** With a newer agent the host
  stays online with metrics, packages and updates, but has no distribution id,
  source packages or listening ports, so it is not matched against
  vulnerabilities as it should be.
- After a server upgrade the full data arrives within an hour, or at once when
  the agent is restarted.
- v0.1.0, a pre-release, does not know pending updates, so this does not help
  against it.
- A 422 caused by a fault in a new field also leads to the basic form. The
  warning carries the server's message.
- An agent released before this decision still needs the server first.
