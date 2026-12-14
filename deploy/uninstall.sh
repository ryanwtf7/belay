#!/usr/bin/env bash
# Remove Belay. Keeps config and state unless --purge is passed.
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

systemctl disable --now belay-mcp belayd belay-root 2>/dev/null || true
rm -f /etc/systemd/system/belay-mcp.service /etc/systemd/system/belayd.service /etc/systemd/system/belay-root.service
systemctl daemon-reload

for binary in belay-mcp belayctl belayd belay-root; do
  rm -f "/usr/local/bin/${binary}"
done

if [[ "${1:-}" == "--purge" ]]; then
  rm -rf /etc/belay /var/lib/belay /run/belay
  if id -u belay >/dev/null 2>&1; then
    userdel belay 2>/dev/null || true
  fi
  echo "Purged config, state, and the belay user."
else
  echo "Removed binaries and unit. Config and state kept in /etc/belay and /var/lib/belay."
  echo "Pass --purge to remove them too."
fi
