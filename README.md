# Belay

Belay is an MCP control plane for a single Linux VPS. It gives Claude web and
mobile a small, authenticated tool surface for long-running agents, background
jobs, project files, and system status. Long-lived state belongs to a daemon on
the VPS, so closing the client does not stop work and reconnecting does not lose
output.

> **Status: M0–M7 implemented and tested; M8 (multi-VPS hub) is deferred.**
> The daemon, agent sessions, jobs, events, watches, file/project/git/system
> tools, approvals, and the privileged helper are implemented. See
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
| M1 | `belayd` IPC, SQLite store, audit chain, detached jobs | Complete |
| M2 | PTY sessions, cursor reads, screen snapshots | Complete |
| M3 | tmux backend, session adoption, state detection | Complete |
| M4 | Event journal, watches, ntfy/Telegram notifications | Complete |
| M5 | File guard, projects, git, system and Docker tools | Complete |
| M6 | `belay-root`, out-of-band approvals, policy engine | Complete |
| M7 | Rate limits, redaction, lockdown, audit verification | Complete |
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
sudo systemctl enable --now belay-root belayd belay-mcp
sudo belayctl doctor
```

- `belayctl init` asks for the public origin, a password of at least 12
  characters, and prints a TOTP provisioning URL. Store that URL in your
  authenticator app before closing the terminal; the seed is not shown again.
  It also creates the daemon state database and log directories.

Create a Cloudflare Tunnel that forwards the hostname to
`http://127.0.0.1:8443`, then add `https://<hostname>/mcp` as a custom connector
in Claude. The login flow uses the owner password and a TOTP code.

Detailed setup, Access scoping, and troubleshooting:
[Operations runbook](https://ryanwtf7.github.io/belay/operations/runbook/).

## Container image

Version tags publish `ghcr.io/ryanwtf7/belay`. The server binds loopback only,
so the container requires host networking, and the mounted config, secrets, and
state must be accessible to UID 10001. The systemd installation remains the
production path; the image is provided for environments that package services
as containers.

```bash
docker run --rm --network host \
  -v /etc/belay:/etc/belay:ro \
  -v /var/lib/belay:/var/lib/belay \
  ghcr.io/ryanwtf7/belay:latest
```


## Configuration

- `/etc/belay/belay.toml` — listener, public origin, token lifetimes, allowed
  scopes
- `/etc/belay/secrets/` — owner password hash, JWT signing key, TOTP seed
- `/etc/belay/agents.d/*.toml` — agent CLI definitions
- `/var/lib/belay/` — auth database, and later the daemon store and logs
- `config/` in this repository — documented examples

OAuth details and the MCP tool envelope:
[Tool catalog](https://ryanwtf7.github.io/belay/reference/tools/).

## Documentation

The documentation site lives in `docs/` (Astro + Starlight) and deploys to
GitHub Pages:

- https://ryanwtf7.github.io/belay/
- Build: `cd docs && npm ci && npm run build`
- Preview: `cd docs && npm run dev`

Set **Settings → Pages → Build and deployment → Source** to **GitHub Actions**
before the first deploy. `.github/workflows/docs.yml` handles the rest.

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p belay-mcp -- --config /etc/belay/belay.toml
```

The full connector flow, including DCR, PKCE, TOTP login, refresh rotation, and
an authenticated MCP call, is covered by
[`mcp/tests/oauth_flow.rs`](mcp/tests/oauth_flow.rs). The same test drives the
daemon: detached jobs, PTY sessions, watches, file jail, approvals, lockdown,
and panic handling. Job, PTY/tmux, git, system, policy, redaction, rate-limit,
and root-execution paths have separate tests under `core/tests/` and
`root/tests/`.

Contribution guidelines: [CONTRIBUTING.md](CONTRIBUTING.md). Participation is
covered by the [Code of Conduct](CODE_OF_CONDUCT.md).

Maintained by RY4N ([@ryanwtf7](https://github.com/ryanwtf7)).

## Repository layout

```
auth/        OAuth 2.1, PKCE, TOTP, Argon2, JWT, auth store
belayctl/    admin CLI: init, token, doctor, approve, audit, lockdown, panic
belayd/      daemon: IPC, sessions, jobs, events, watches
config/      example configuration and agent definitions
core/        store, audit, policy, sessions, jobs, fs/git/system, projects
deploy/      systemd units, install/uninstall scripts, tunnel example
docs/  Astro + Starlight documentation (GitHub Pages)
mcp/         MCP HTTP server, tools, resources, prompts, OAuth
proto/       shared scopes, envelopes, and IPC types
root/        privileged, approval-gated helper
```

## Security

Security policy and reporting:

- [SECURITY.md](SECURITY.md) — reporting, supported versions, hardening checklist
- [Threat model](https://ryanwtf7.github.io/belay/security/threat-model/) — assets,
  adversaries, controls, and accepted gaps

Report vulnerabilities privately. Do not open a public issue.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and
[NOTICE](NOTICE).

Contributions are accepted under the same terms.
