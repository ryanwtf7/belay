# Threat model (M0)

## Assets

- The VPS and everything reachable as root.
- Agent sessions and their transcripts.
- OAuth signing key, TOTP seed, owner password hash.
- Project files and git credentials.
- The audit trail.

## Adversaries

1. **Prompt-injected model.** Reads hostile log lines, files, or web content and
   tries to turn them into actions.
2. **Network attacker.** Reaches the public connector URL.
3. **Stolen phone/laptop token.** Holds a bearer or refresh token.
4. **Local unprivileged process.** Runs as `belay` or another user on the VPS.
5. **Malicious client registration.** Registers a client to get a login page.

## Trust boundaries

- Internet → Cloudflare Access → tunnel → `belay-mcp` loopback.
- `belay-mcp` (unprivileged) → `belayd` socket → `belay-root` socket (M1/M6).
- Tool results → model context: machine text is untrusted data.
- Approval request → out-of-band approval channel (SSH/TOTP or Telegram).

## M0 controls

| Threat | Control |
| --- | --- |
| Public port scan | Bind enforced loopback; no inbound port; tunnel only |
| Unauthorized MCP calls | Bearer JWT required on `/mcp`; no bypass mode |
| Token theft | 15-minute access tokens, audience-bound; refresh rotation and 30-day cap |
| Code interception | PKCE S256 mandatory; one-time, 5-minute codes |
| Login brute force | Argon2id + TOTP; 5 failures → 60-second lockout |
| TOTP replay | Time step recorded and claimed atomically |
| Login CSRF | One-time nonce cookie, SameSite=Lax, checked before credentials |
| Scope escalation | Requested scopes must be in `allowed_scopes`; root not issued by default |
| Redirect hijack | Exact redirect URI match at authorize and token exchange |
| Secret exposure | `root:root 0700` secrets; systemd credentials; no secrets in errors |
| Command injection | No command execution in M0 |
| Prompt injection | Envelope + `untrusted` flag + instructions; no approvals in tool results |

## Accepted risks / gaps

- **No audit chain yet.** M1 adds hash-chained `audit.jsonl`. Until then, keep
  journald logs; they are not tamper-evident.
- **Access cannot cover machine paths without a service token.** Claude
  connectors present OAuth bearer tokens, not Cloudflare service tokens, so
  Access should allow the browser login paths and bypass the token/MCP paths.
  Belay's own OAuth is the boundary there. A hostname-wide Access policy that
  cannot pass service tokens will break the connector.
- **No revocation/lockdown yet.** Tokens are valid until expiry; kill switch
  arrives with M7. Rotating the signing key is the emergency stop today.
- **DCR is open to the tunnel.** Anyone who reaches `/oauth/register` can create
  a client, but cannot log in without the owner password and TOTP. Add a
  Cloudflare Access policy as the outer gate. Rate limiting on registration is
  part of M7.
- **No Origin/CORS enforcement.** The MCP endpoint is for non-browser clients;
  Cloudflare Access and bearer tokens are the boundary. Revisit if a browser
  client is added.
- **No CIMD.** Dynamic Client Registration is supported; the newer Client ID
  Metadata Document flow needs an SSRF-safe fetcher and is deferred.
- **Auth DB separate.** M0 uses `auth.sqlite3`; the spec puts OAuth tables in
  `state.sqlite3`. Tables are additive and namespaced, so a later merge is a
  migration, not a redesign.
- **Login page is unauthenticated HTML.** It reveals only that Belay is present.
  The TOTP URL and secrets are never rendered.

## Rules that must not be relaxed

- Root approvals never travel through the MCP channel.
- Tool results never contain approval tokens.
- Machine text is always marked untrusted.
- The MCP process never binds a public interface.
- `belay-mcp` and `belayd` stay unprivileged.
