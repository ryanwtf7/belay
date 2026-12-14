# Operations

## Install

```bash
git clone https://github.com/ryanwtf7/belay.git /opt/belay && cd /opt/belay
sudo ./deploy/install.sh
sudo belayctl init
sudo systemctl enable --now belay-mcp
sudo belayctl doctor
```

`install.sh` builds release binaries, creates the `belay` system user, installs
directories with the right modes, copies config examples, and installs the
`belay-mcp` unit. It does not start the service until you have run `init`.

## Cloudflare Tunnel + Access

1. `cloudflared tunnel create belay` and copy the credentials JSON to
   `/etc/cloudflared/`.
2. Copy `deploy/cloudflared/config.yml.example` to `/etc/cloudflared/config.yml`,
   set the tunnel UUID and hostname.
3. `sudo systemctl enable --now cloudflared`.
4. In Cloudflare Zero Trust, create a self-hosted Access application for the
   hostname. Interactive Access will challenge the browser during login, but it
   also blocks the connector's server-to-server calls unless you scope it:
   - allow the owner on `/oauth/authorize*` (the login page), and
   - bypass `/oauth/register`, `/oauth/token`, and `/mcp`, which are already
     protected by Belay's own bearer tokens and one-time codes.
   If you instead want Access on every path, use a service token and confirm
   your MCP client can send it; Claude connectors currently authenticate with
   OAuth only, so the path-scoped policy is the practical setup.
5. In Claude, add a custom connector with `https://<hostname>/mcp`.

The OAuth flow registers the connector via DCR, shows the Belay login page,
asks for the owner password and a TOTP code, and returns a short-lived token.

## Secrets

- `/etc/belay/secrets/` is `root:root 0700`:
  - `owner.pw` — Argon2id PHC hash
  - `oauth_signing.key` — 32-byte HMAC key, hex
  - `totp.secret` — 20-byte TOTP seed, hex
- The unit uses `LoadCredential=` so `belay-mcp` receives copies in
  `$CREDENTIALS_DIRECTORY` while remaining unprivileged.
- Rotating the signing key invalidates every access token. Rotate the TOTP seed
  only with a new `belayctl init --force` and re-enroll your authenticator.

## Local testing

```bash
sudo belayctl token --scope belay.read --ttl 300
sudo belayctl doctor
journalctl -u belay-mcp -f
curl -s http://127.0.0.1:8443/healthz
```

Never expose the connector without Cloudflare Access. Belay's loopback bind is a
hard check, but the tunnel is what keeps the port private.

## Logs and state

- Service logs: `journalctl -u belay-mcp`
- Auth database: `/var/lib/belay/auth.sqlite3` (WAL)
- Config: `/etc/belay/belay.toml`, agents in `/etc/belay/agents.d/`
- Agent examples ship as `*.toml.example`; copy to `*.toml` once the command
  and ready/approval regexes match your installed CLI version.

## Project roots

The default policy allows `/srv` and `/root`. The daemon runs as `belay`, so
`/root` contents are normally unreadable to it. Either grant the `belay` user
access to the specific project directories under `/root`, or move those
projects under `/srv`. Raising the daemon to root is not supported.

## Upgrade

```bash
cd /opt/belay && git pull
sudo ./deploy/install.sh
sudo systemctl restart belay-mcp
sudo belayctl doctor
```

Uninstall:

```bash
sudo ./deploy/uninstall.sh            # keeps config and state
sudo ./deploy/uninstall.sh --purge    # removes /etc/belay and /var/lib/belay
```
