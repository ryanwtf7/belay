# Security Policy

## Supported versions

Belay is pre-1.0. Security fixes are issued against the latest `0.1.x` release
and the `main` branch. Older snapshots are not supported.

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
| < 0.1 | No |

## Reporting a vulnerability

Do not open a public issue, discussion, or pull request for a suspected
vulnerability.

Use GitHub's private vulnerability reporting:
https://github.com/ryanwtf7/belay/security/advisories/new

If the repository is not yet public, contact the maintainer, RY4N, through
https://github.com/ryanwtf7.

Include:

- Affected version or commit
- Component and tool involved
- Reproduction steps or a proof of concept
- Impact, including whether root execution or secret disclosure is possible
- Any suggested mitigation

Do not include live credentials, tunnel hostnames, private keys, or TOTP seeds.
Redact logs before sending.

## Response

- Acknowledgement target: 3 business days
- Initial assessment target: 10 business days
- Fix and disclosure timeline: agreed with the reporter, normally within 90
  days

Credit is given in the release notes unless the reporter requests otherwise.

## Scope

In scope:

- OAuth 2.1 authorization, PKCE, dynamic client registration, token issuance,
  refresh rotation, and bearer validation
- Owner login, Argon2 password verification, TOTP generation and replay
  protection, login CSRF defenses
- MCP tool authorization, scope enforcement, and the untrusted-output envelope
- Path guard, command policy, approvals, and audit chain once implemented
- `belay-root` command binding, approval expiry, and privilege separation
- Secret storage, systemd unit hardening, and install scripts

Out of scope:

- A compromised host or a compromised `root` account
- A stolen owner device, password, or authenticator
- Misconfigured Cloudflare Tunnel or Access policies
- Denial of service by the authenticated owner
- Vulnerabilities in third-party agent CLIs, container images, or tools that
  Belay invokes
- Social engineering that does not exploit a Belay code path

## Security model

These properties are required. Changes that weaken them are rejected.

1. `belay-mcp` binds to a loopback address only. Public exposure is through a
   Cloudflare Tunnel.
2. No unauthenticated mode exists, including development mode. Local testing
   uses short-lived tokens from `belayctl token`.
3. Tools are deny-by-default and declare the scope they require. Broader scopes
   imply narrower ones; `belay.root` is not issued unless explicitly enabled.
4. Root execution never happens inside an MCP tool call. It requires a
   short-lived approval bound to the exact command hash, granted over a
   channel the model cannot control.
5. Machine-originated text is marked `untrusted` and is never interpreted as
   instructions by the server.
6. Secrets are stored under `/etc/belay/secrets` as `root:root 0700`. Services
   receive copies through systemd `LoadCredential=`.
7. Authentication codes and TOTP steps are single-use. A used approval,
   authorization code, or TOTP window is rejected.
8. Access tokens are audience-bound, short-lived, and never logged.
9. Authorization decisions fail closed on storage, parsing, or validation
   errors.
10. The audit log is append-only and hash-chained, and the `belay` user cannot
    rewrite it. (Implemented in M1.)

## Deployment checklist

- Keep `server.bind` on `127.0.0.1`; the server rejects non-loopback addresses.
- Put the hostname behind Cloudflare Tunnel. Do not open the application port.
- Scope Cloudflare Access to the browser login paths and bypass the token and
  MCP paths, which use Belay bearer tokens. A hostname-wide Access policy that
  cannot pass service tokens will break the connector.
- Verify `/etc/belay/secrets` is `root:root 0700` and that the auth database is
  owned by `belay:belay`.
- Run `belayctl doctor` after installation and after upgrades.
- Keep `belay.root` out of `allowed_scopes` except for a deliberate,
  short-lived grant.
- Back up `/etc/belay` and `/var/lib/belay`; protect backups as secrets.
- Monitor `journalctl -u belay-mcp` and, after M1, `belayctl audit verify`.

## Disclosure

Belay follows coordinated disclosure. Please allow time for a fix before
publishing details. The maintainers will coordinate a disclosure date with the
reporter and publish an advisory with affected versions, impact, and mitigation.
