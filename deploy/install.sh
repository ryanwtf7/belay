#!/usr/bin/env bash
# Build and install Belay on this VPS.
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! id -u belay >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/belay --shell /usr/sbin/nologin belay
fi

install -d -m 0750 -o root -g belay /etc/belay
install -d -m 0700 -o root -g root /etc/belay/secrets
install -d -m 0750 -o belay -g belay /var/lib/belay
install -d -m 0755 -o belay -g belay /run/belay
install -d -m 0750 -o root -g belay /etc/belay/agents.d

cargo build --release -p belay-mcp -p belayctl -p belayd -p belay-root

for binary in belay-mcp belayctl belayd belay-root; do
  install -m 0755 "target/release/${binary}" "/usr/local/bin/${binary}"
done

if [[ ! -f /etc/belay/belay.toml ]]; then
  install -m 0640 -o root -g belay config/belay.toml.example /etc/belay/belay.toml
fi
for example in config/policy.toml.example config/projects.toml.example; do
  name="$(basename "${example}" .example)"
  [[ -f "/etc/belay/${name}" ]] || install -m 0640 -o root -g belay "${example}" "/etc/belay/${name}"
done
for example in config/agents.d/*.toml.example; do
  name="$(basename "${example}" .example)"
  [[ -f "/etc/belay/agents.d/${name}" ]] || install -m 0640 -o root -g belay "${example}" "/etc/belay/agents.d/${name}"
done

install -m 0644 deploy/systemd/belay-mcp.service /etc/systemd/system/belay-mcp.service
systemctl daemon-reload

echo
echo "Installed belay-mcp, belayctl, and placeholder belayd/belay-root."
if [[ ! -f /etc/belay/secrets/owner.pw ]]; then
  echo "Next: sudo belayctl init"
else
  echo "Secrets exist; enable the service with: systemctl enable --now belay-mcp"
fi
