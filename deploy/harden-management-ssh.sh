#!/usr/bin/env bash
# Production host hardening for the REAL management SSH (not the honeypot).
# Does not disable password authentication unless authorized_keys already exists
# for the login user. Never changes the honeypot listener on 2222.
set -euo pipefail
test "$(id -u)" = 0
export DEBIAN_FRONTEND=noninteractive

AUTH_KEYS="${HOME}/.ssh/authorized_keys"
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  AUTH_KEYS=$(getent passwd "$SUDO_USER" | cut -d: -f6)/.ssh/authorized_keys
fi
if [ "$HOME" = "/root" ] || [ -z "${SUDO_USER:-}" ]; then
  AUTH_KEYS=/root/.ssh/authorized_keys
fi

apt-get update -qq
apt-get install -y --no-install-recommends fail2ban

install -d -m 0755 /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/agentharbor-management.conf <<'EOF'
# Management SSH only. The deception listener is a separate process on 2222.
LoginGraceTime 30
MaxAuthTries 4
MaxSessions 4
PermitEmptyPasswords no
PubkeyAuthentication yes
KbdInteractiveAuthentication no
X11Forwarding no
AllowTcpForwarding no
PermitTunnel no
DebianBanner no
EOF

if [ -s "$AUTH_KEYS" ] && grep -qE '^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp256) ' "$AUTH_KEYS"; then
  cat >> /etc/ssh/sshd_config.d/agentharbor-management.conf <<'EOF'
PasswordAuthentication no
PermitRootLogin prohibit-password
EOF
  echo "password authentication disabled; pubkey present at $AUTH_KEYS"
else
  cat >> /etc/ssh/sshd_config.d/agentharbor-management.conf <<'EOF'
PasswordAuthentication yes
PermitRootLogin yes
EOF
  echo "WARNING: no authorized_keys at $AUTH_KEYS; left password login enabled" >&2
fi

sshd -t
systemctl reload ssh || systemctl reload sshd

cat > /etc/fail2ban/jail.d/sshd-agentharbor.local <<'EOF'
[sshd]
enabled = true
port = ssh
filter = sshd
logpath = /var/log/auth.log
maxretry = 4
findtime = 10m
bantime = 1h
backend = systemd
EOF
systemctl enable --now fail2ban
fail2ban-client reload || true
fail2ban-client status sshd || true
echo "management SSH hardened"
