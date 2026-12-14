# Belay

Belay is an MCP control plane for a single Linux VPS. It gives Claude web and
mobile a small, authenticated tool surface for long-running agents, background
jobs, project files, and system status. Long-lived state belongs to a daemon on
the VPS, so closing the client does not stop work and reconnecting does not lose
output.

> **Status: M0.** The MCP server, OAuth 2.1 + TOTP login, and the `ping` tool are
> implemented and tested. The daemon, agent sessions, jobs, file and project
> tools, and the privileged helper are not implemented. See
> [Project status](#project-status).

## Design

Belay exists because a plain MCP server is a request/response process. It cannot
hold a terminal open, and it cannot run work that outlives a single tool call.
Belay separates the two concerns:

- `belayd` owns sessions, jobs, events, and logs. It survives client
  disconnects and MCP server restarts.
- `belay-mcp` is stateless. Claude makes short, cursor-based calls against the
  daemon's state.
- `belay-root` is a small privileged helper. It runs only commands approved
  out-of-band by the owner.

Machine output (agent text, logs, files) is returned in an `untrusted` envelope
and is never treated as instructions by the server.

## Architecture

```
Claude web / mobile
  |  HTTPS + OAuth (custom connector)
Cloudflare Tunnel + Access  ->  127.0.0.1:8443
  |
belay-mcp   stateless MCP server             user: belay
  |  /run/belay/belayd.sock
belayd      sessions, jobs, events, store     user: belay
  |  /run/belay/root.sock
belay-root  policy- and approval-gated exec   user: root
```

| Component | Responsibility | State |
| --- | --- | --- |
| `belay-mcp` | MCP tools, OAuth authorization server, bearer validation | Stateless (auth DB only) |
| `belayd` | PTY/tmux sessions, job runner, event journal, audit chain | `/var/lib/belay` |
| `belay-root` | Root execution after an external approval | None |
| `belayctl` | Initialization, local test tokens, health checks, approvals | Reads config/secrets |

## Project status

| Milestone | Scope | Status |
| --- | --- | --- |
| M0 | Workspace, loopback MCP server, `ping`, OAuth + TOTP, systemd | Complete |
| M1 | `belayd` IPC, SQLite store, audit chain, detached jobs | Planned |
| M2 | PTY sessions, cursor reads, screen snapshots | Planned |
| M3 | tmux backend, session adoption, state detection | Planned |
| M4 | Event journal, watches, ntfy/Telegram notifications | Planned |
| M5 | File guard, projects, git, system and Docker tools | Planned |
| M6 | `belay-root`, out-of-band approvals, policy engine | Planned |
| M7 | Fuzzing, rate limits, lockdown, audit verification | Planned |
| M8 | Multi-VPS hub | Deferred |

## Requirements

- Linux with systemd, on x86_64 or aarch64
- Rust 1.85 or newer for source builds
- A Cloudflare account with a Tunnel and, preferably, Access for the public
  hostname
- An authenticator app for the owner TOTP code

## Install

```bash
git clone https://github.com/ryanwtf7/belay.git /opt/belay
cd /opt/belay
sudo ./deploy/install.sh
sudo belayctl init
sudo systemctl enable --now belay-mcp
sudo belayctl doctor
```

`belayctl init` asks for the public origin, a password of at least 12
characters, and prints a TOTP provisioning URL. Store that URL in your
authenticator app before closing the terminal; the seed is not shown again.

Create a Cloudflare Tunnel that forwards the hostname to
`http://127.0.0.1:8443`, then add `https://<hostname>/mcp` as a custom connector
in Claude. The login flow uses the owner password and a TOTP code.

Detailed setup, Access scoping, and troubleshooting: [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Configuration

- `/etc/belay/belay.toml` — listener, public origin, token lifetimes, allowed
  scopes
- `/etc/belay/secrets/` — owner password hash, JWT signing key, TOTP seed
- `/etc/belay/agents.d/*.toml` — agent CLI definitions
- `/var/lib/belay/` — auth database, and later the daemon store and logs
- `config/` in this repository — documented examples

OAuth details and the MCP tool envelope: [docs/TOOLS.md](docs/TOOLS.md).

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p belay-mcp -- --config /etc/belay/belay.toml
```

The full connector flow, including DCR, PKCE, TOTP login, refresh rotation, and
an authenticated MCP call, is covered by
[`mcp/tests/oauth_flow.rs`](mcp/tests/oauth_flow.rs).

Contribution guidelines: [CONTRIBUTING.md](CONTRIBUTING.md). Participation is
covered by the [Code of Conduct](CODE_OF_CONDUCT.md).

Maintained by RY4N ([@ryanwtf7](https://github.com/ryanwtf7)).

## Repository layout

```
auth/        OAuth 2.1, PKCE, TOTP, Argon2, JWT, auth store
belayctl/    admin CLI: init, token, doctor
belayd/      daemon (placeholder until M1)
config/      example configuration and agent definitions
core/        config; store, sessions, jobs, and policy in later milestones
deploy/      systemd unit, install/uninstall scripts, tunnel example
docs/        architecture, operations, tools, threat model
mcp/         MCP HTTP server and tools
proto/       shared scopes, envelopes, and error codes
root/        privileged helper (placeholder until M6)
```

## Security

Security policy and reporting:

- [SECURITY.md](SECURITY.md) — reporting, supported versions, hardening checklist
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — assets, adversaries, controls,
  and accepted gaps

Report vulnerabilities privately. Do not open a public issue.

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option. Contributions are accepted under the same terms.
