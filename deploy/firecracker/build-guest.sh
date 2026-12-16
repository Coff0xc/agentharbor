#!/usr/bin/env bash
# Build the Path C Firecracker rootfs + kernel on a Linux host with KVM.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
DEST=${DEST:-/opt/sahara-staging/fc}
ROOTFS=$DEST/rootfs
IMAGE=$DEST/path-c.ext4
KERNEL=$DEST/vmlinux
INITRD=$DEST/initrd.img
MIRROR=${MIRROR:-http://archive.ubuntu.com/ubuntu}
SUITE=${SUITE:-noble}

need() { command -v "$1" >/dev/null || { echo "missing $1" >&2; exit 1; }; }
need debootstrap
need mkfs.ext4
need rsync
need python3

mkdir -p "$DEST/bin" "$DEST/out"

build_tools() {
  if [[ -x $HERE/bin/sahara-hivm && -x $HERE/bin/sahara-guest ]]; then
    cp "$HERE/bin/sahara-hivm" "$HERE/bin/sahara-guest" "$DEST/bin/"
    return
  fi
  if [[ -x $DEST/bin/sahara-hivm && -x $DEST/bin/sahara-guest ]]; then
    return
  fi
  if command -v go >/dev/null; then
    (cd "$REPO" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o "$DEST/bin/sahara-hivm" ./cmd/sahara-hivm)
    (cd "$REPO" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o "$DEST/bin/sahara-guest" ./cmd/sahara-guest)
    return
  fi
  docker run --rm -v "$REPO":/src -w /src golang:1.23 \
    sh -c "CGO_ENABLED=0 go build -o /src/dist/sahara-hivm ./cmd/sahara-hivm && CGO_ENABLED=0 go build -o /src/dist/sahara-guest ./cmd/sahara-guest"
  mkdir -p "$REPO/dist"
  cp "$REPO/dist/sahara-hivm" "$REPO/dist/sahara-guest" "$DEST/bin/"
}

fetch_kernel() {
  if [[ -s $KERNEL ]] && file "$KERNEL" | grep -q ELF; then
    echo "kernel already at $KERNEL"
    return
  fi
  local urls=(
    "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.11/x86_64/vmlinux-5.10.225"
    "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.10/x86_64/vmlinux-6.1.102"
    "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.9/x86_64/vmlinux-5.10.219"
    "https://s3.amazonaws.com/spec.ccfc.min/img/quickstart_guide/x86_64/kernels/vmlinux.bin"
  )
  local u
  for u in "${urls[@]}"; do
    echo "try kernel $u"
    if curl -fL --retry 2 -o "$KERNEL.tmp" "$u" && file "$KERNEL.tmp" | grep -q ELF; then
      mv "$KERNEL.tmp" "$KERNEL"
      return
    fi
    rm -f "$KERNEL.tmp"
  done
  echo "downloading Ubuntu linux-image to extract vmlinux+initrd"
  local tmp
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN
  (cd "$tmp" && apt-get download linux-image-virtual) || (cd "$tmp" && apt-get download linux-image-generic)
  dpkg-deb -x "$tmp"/linux-image-*.deb "$tmp/img"
  local vmlinuz
  vmlinuz=$(ls "$tmp"/img/boot/vmlinuz-* | head -1)
  python3 "$HERE/extract-vmlinux.py" "$vmlinuz" "$KERNEL"
  cp "$tmp"/img/boot/initrd.img-* "$INITRD" 2>/dev/null || true
}

bootstrap() {
  if [[ -d $ROOTFS/bin ]]; then
    echo "rootfs exists, skipping debootstrap"
    return
  fi
  mkdir -p "$ROOTFS"
  debootstrap --variant=minbase --include=systemd-sysv,sudo,ca-certificates "$SUITE" "$ROOTFS" "$MIRROR"
}

chroot_prep() {
  mountpoint -q "$ROOTFS/proc" || mount -t proc proc "$ROOTFS/proc"
  mountpoint -q "$ROOTFS/sys" || mount -t sysfs sys "$ROOTFS/sys"
  mountpoint -q "$ROOTFS/dev" || mount -o bind /dev "$ROOTFS/dev"
  mountpoint -q "$ROOTFS/dev/pts" || mount -o bind /dev/pts "$ROOTFS/dev/pts"
  echo 'nameserver 1.1.1.1' > "$ROOTFS/etc/resolv.conf"
  chroot "$ROOTFS" apt-get update
  DEBIAN_FRONTEND=noninteractive chroot "$ROOTFS" apt-get install -y --no-install-recommends \
    openssh-server nginx python3 postgresql rsyslog git iproute2 curl passwd adduser
  rsync -a "$HERE/guest/" "$ROOTFS/"
  ln -sfn /etc/nginx/sites-available/orchard "$ROOTFS/etc/nginx/sites-enabled/orchard"
  rm -f "$ROOTFS/etc/nginx/sites-enabled/default"
  cp "$DEST/bin/sahara-guest" "$ROOTFS/usr/local/sbin/sahara-guest"
  chmod 755 "$ROOTFS/usr/local/sbin/sahara-guest"
  chroot "$ROOTFS" ssh-keygen -A
  chroot "$ROOTFS" /bin/bash -s <<'INNER'
set -e
id deploy >/dev/null 2>&1 || useradd -m -s /bin/bash deploy
id cms >/dev/null 2>&1 || useradd -r -m -d /opt/orchard-ops -s /usr/sbin/nologin cms
id ubuntu >/dev/null 2>&1 || useradd -m -s /bin/bash ubuntu
passwd -l root
passwd -l ubuntu
echo 'deploy ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/deploy
chmod 440 /etc/sudoers.d/deploy
systemctl enable ssh nginx rsyslog orchard-app orchard-cms sahara-guest postgresql || true
systemctl disable serial-getty@ttyS0 || true
INNER
}

scatter_creds() {
  if [[ ! -f $DEST/bundle.json ]]; then
    "$DEST/bin/sahara-hivm" generate -out "$DEST/bundle.json" -secrets "$DEST/guest-secrets.json"
  fi
  "$DEST/bin/sahara-hivm" scatter -bundle "$DEST/bundle.json" -secrets "$DEST/guest-secrets.json" -root "$ROOTFS"
  python3 - <<PY
import json, pathlib
secrets=json.loads(pathlib.Path("$DEST/guest-secrets.json").read_text())
pathlib.Path("$DEST/chpasswd.txt").write_text("deploy:"+secrets["deploy_password"]+"\n")
PY
  chroot "$ROOTFS" chpasswd < "$DEST/chpasswd.txt"
  rm -f "$DEST/chpasswd.txt"
  chroot "$ROOTFS" /bin/bash -s <<'INNER'
set -e
chown -R deploy:deploy /home/deploy
chown -R cms:cms /opt/orchard-ops
chmod 600 /home/deploy/orchard-app/.env /opt/orchard-ops/.env || true
chmod 640 /opt/orchard-ops/.env || true
# Real git history so git log is not empty.
su -s /bin/bash deploy -c 'cd /home/deploy/orchard-app && git init -b main && git add -A && git commit -m "wip: inference client" && git remote add origin https://github.com/orchard-ops/orchard-app.git || true'
# PostgreSQL: tiny cluster, planted role. Ignore failure (CMS still has sqlite).
if command -v pg_ctlcluster >/dev/null; then
  pg_ctlcluster 16 main start || pg_ctlcluster 14 main start || true
  cat /etc/postgresql/tiny.conf >> /etc/postgresql/*/main/conf.d/tiny.conf 2>/dev/null || true
fi
INNER
  # restore git insteadOf after git init (git init may have rewritten config)
  "$DEST/bin/sahara-hivm" scatter -bundle "$DEST/bundle.json" -secrets "$DEST/guest-secrets.json" -root "$ROOTFS"
  echo > "$ROOTFS/etc/resolv.conf"
}

pack() {
  umount -l "$ROOTFS/proc" "$ROOTFS/sys" "$ROOTFS/dev/pts" "$ROOTFS/dev" 2>/dev/null || true
  rm -f "$IMAGE"
  truncate -s 3G "$IMAGE"
  mkfs.ext4 -F -L orchard "$IMAGE"
  mkdir -p "$DEST/mnt"
  mount -o loop "$IMAGE" "$DEST/mnt"
  rsync -aHAX --numeric-ids "$ROOTFS/" "$DEST/mnt/"
  umount "$DEST/mnt"
  echo "image $IMAGE"
  ls -lh "$IMAGE" "$KERNEL"
}

build_tools
fetch_kernel
bootstrap
chroot_prep
scatter_creds
pack
echo "BUILD_GUEST_OK"
