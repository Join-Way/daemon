# Security policy

## Reporting a vulnerability

Report it privately through GitHub Security Advisories: open the **Security**
tab of this repository and press **Report a vulnerability**. Do not put the
details in a public issue, pull request or discussion. If you do not see the
button, open an issue that only asks for a private channel.

Please include the version, what an attacker needs to have, what they gain and
the steps to reproduce it. Leave out real tokens, keys and data from your
servers.

## Supported versions

Only the [latest release](https://github.com/Join-Way/daemon/releases/latest)
gets security fixes.

## Scope

In scope is the code and the release files of this repository: the agent, the
server and its web UI, the installer and systemd unit, the container image and
the release workflow.

[docs/threat-model.md](docs/threat-model.md) says what each part is trusted
for and what an attacker gains by compromising it. Anything that breaks those
guarantees is in scope, for example:

- the server, or someone on the network, making an agent run code or change
  its pinned operator keys;
- reading data or acting as admin without the admin token;
- one agent token giving access to another host;
- the agent reading or sending more than the document says.

The document also lists [known gaps](docs/threat-model.md#known-gaps-mvp).
They are deliberate, but tell us if one is worse than described there.
