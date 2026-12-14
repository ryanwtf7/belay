# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Project documentation: contributing guide, code of conduct, issue and pull
  request templates, CI workflow.
- Dual MIT/Apache-2.0 licensing files.

## [0.1.0] - 2026-12-14

Initial M0 implementation.

### Added

- Cargo workspace with `belay-proto`, `belay-core`, `belay-auth`, `belay-mcp`,
  `belayctl`, and placeholder `belayd` and `belay-root` binaries.
- Loopback-only MCP server using `rmcp` 3.13 Streamable HTTP.
- `ping` tool that reports server version, VPS time, resource audience, and the
  scopes of the calling token.
- OAuth 2.1 authorization server:
  - Protected resource metadata and authorization server metadata
  - Dynamic client registration for public clients
  - Authorization code flow with mandatory PKCE S256
  - Single-use authorization codes
  - Refresh tokens with hashed storage and rotation
- Owner login with Argon2id password verification and TOTP.
- Single-use TOTP steps, one-time login nonce bound to the authorization
  request, and a 60-second lockout after five failed logins.
- Scope hierarchy: `belay.root` implies `belay.admin`, `belay.operate`, and
  `belay.read`.
- OAuth tables in `/var/lib/belay/auth.sqlite3` with WAL mode.
- `belayctl init`, `belayctl token`, and `belayctl doctor`.
- systemd unit with `LoadCredential=`, a restricted capability set, and
  filesystem hardening.
- Install and uninstall scripts, Cloudflare Tunnel example, and example agent
  definitions for Claude Code, Codex, OpenCode, Cursor, Antigravity, Kiro,
  Gemini, and a generic CLI.
- Integration test covering discovery, registration, login, PKCE exchange, code
  reuse rejection, MCP initialization, tool authorization, refresh rotation,
  and a failed login.

### Security

- The MCP listener refuses non-loopback bind addresses.
- No unauthenticated mode is available.
- Access tokens are audience-bound HS256 JWTs with a 15-minute default
  lifetime.
- Secrets remain `root:root 0700`; the service receives copies through systemd
  credentials rather than group-readable files.
- Authorization failures fail closed.

### Notes

- Pre-1.0. The daemon, sessions, jobs, file tooling, root helper, audit chain,
  and rate limiting are not implemented.
- Dynamic client registration is implemented; OAuth Client ID Metadata
  Documents are deferred.
- OAuth tables live in `auth.sqlite3` until the daemon store replaces them.

[Unreleased]: https://github.com/ryanwtf7/belay/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/ryanwtf7/belay/releases/tag/v0.1.0
