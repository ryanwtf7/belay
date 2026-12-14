# Architecture

## Target shape

```
Claude mobile/web
  |  HTTPS + OAuth (custom connector)
Cloudflare Tunnel + Access -> 127.0.0.1:8443
  |
[belay-mcp]  stateless MCP server (user: belay)
  |  Unix socket /run/belay/belayd.sock
[belayd]     daemon: sessions, jobs, events, watches, store (user: belay)
  |  Unix socket /run/belay/root.sock
[belay-root] privileged helper (user: root), policy- and approval-gated
```

Long-lived state belongs to `belayd`, not to the MCP process. That is what makes
hours-later check-ins work: Claude sends short calls, `belayd` owns the PTY,
logs every byte, and cursors make reads lossless.

## M0 (implemented)

- `belay-mcp` serves Streamable HTTP on `127.0.0.1:8443`.
- OAuth endpoints and metadata are served from the same process:
  - `/.well-known/oauth-protected-resource` and the path-suffixed variant
  - `/.well-known/oauth-authorization-server`
  - `/oauth/register`, `/oauth/authorize`, `/oauth/token`
- Bearer validation happens in middleware; the `AuthContext` (subject, scopes,
  audience, expiry, jti) is injected into the request and read by tools.
- `ping` requires `belay.read` and returns server version, VPS time, resource,
  and the token's scopes.
- Auth state lives in `/var/lib/belay/auth.sqlite3` in M0. When the daemon store
  lands, either add these tables to `state.sqlite3` or keep the auth file as a
  separate WAL database; the tables are namespaced.

## Decisions worth remembering

- **JSON-RPC over streamable HTTP, JSON responses preferred.** rmcp's
  `json_response(true)` keeps short tools simple; long-poll tools still fit in
  one request/response cycle.
- **Scope hierarchy.** `belay.root` implies admin implies operate implies read.
  A token with `belay.operate` therefore satisfies `belay.read` checks.
- **Audience tolerance.** Both the bare origin and `origin + /mcp` are accepted
  as `resource` values, and either is embedded as the token audience. Clients
  differ on which form they send.
- **DCR, not CIMD, in M0.** The MCP authorization spec now prefers Client ID
  Metadata Documents and deprecates Dynamic Client Registration. Claude's
  connector still uses DCR; CIMD needs an SSRF-safe fetcher and is deferred to
  the hardening milestone. Pre-registered clients remain possible.
- **Tokens are stateless.** Revocation, token epochs, and lockdown arrive with
  the audit/hardening milestone; refresh rotation covers normal expiry.

## Not built yet

`belayd` (M1), PTY and tmux sessions (M2/M3), event journal and push (M4),
files/projects/git/system tools (M5), `belay-root` and approvals (M6), fuzzing
and lockdown (M7), multi-VPS hub (M8).
