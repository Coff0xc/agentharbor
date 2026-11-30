#!/usr/bin/env bash
# Run once on a dedicated Debian host. Does not change the management SSH port.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
test "$(id -u)" = 0
. /etc/os-release
test "$ID" = debian
case "$VERSION_CODENAME" in trixie|bookworm) ;; *) exit 1 ;; esac
ss -lntp '( sport = :22 )' | grep -q sshd
apt-get update -qq
apt-get install -y --no-install-recommends ca-certificates curl gnupg nftables python3 python3-bcrypt
install -m 0755 -d /etc/apt/keyrings
if [ ! -s /etc/apt/keyrings/docker.asc ]; then
  curl --fail --silent --show-error --location https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
fi
gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc | grep -q '9DC858229FC7DD38854AE2D88D81803C0EBFCD88'
cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/debian
Suites: $VERSION_CODENAME
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
apt-get update -qq
docker_version=$(apt-cache madison docker-ce | awk 'NR==1 {print $3}')
test -n "$docker_version"
apt-get install -y --no-install-recommends "docker-ce=$docker_version" "docker-ce-cli=$docker_version" containerd.io docker-buildx-plugin docker-compose-plugin
install -d -m 0700 /opt/agentharbor /opt/agentharbor/secrets /opt/agentharbor/backups /opt/agentharbor/releases
dpkg-query -W docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin > /opt/agentharbor/host-packages.txt
systemctl enable --now docker
docker version --format '{{.Server.Version}}'
docker compose version
