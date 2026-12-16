#!/usr/bin/env bash
# Start the Path C Firecracker guest with tap + fail-closed egress.
set -euo pipefail

DEST=${DEST:-/opt/sahara-staging/fc}
MEM_MIB=${MEM_MIB:-384}
TAP=${TAP:-tap-sahara-hivm}
API_SOCK=${API_SOCK:-$DEST/firecracker.sock}
HERE=$(cd "$(dirname "$0")" && pwd)
FC=${FC:-$(ls "$DEST"/release-v*/firecracker-v*-x86_64 2>/dev/null | head -1)}
if [[ -z ${FC:-} || ! -x $FC ]]; then
  echo "firecracker binary not found under $DEST" >&2
  exit 1
fi
[[ -s $DEST/vmlinux ]] || { echo "missing kernel $DEST/vmlinux" >&2; exit 1; }
[[ -s $DEST/path-c.ext4 ]] || { echo "missing rootfs $DEST/path-c.ext4" >&2; exit 1; }

ip link show "$TAP" >/dev/null 2>&1 || ip tuntap add dev "$TAP" mode tap
ip addr show dev "$TAP" | grep -q 10.77.0.1 || ip addr add 10.77.0.1/24 dev "$TAP"
ip link set "$TAP" up
sysctl -w net.ipv4.ip_forward=1 >/dev/null
nft delete table inet sahara_hivm 2>/dev/null || true
nft -f "$HERE/nft-egress.nft"

BOOT_ARGS="console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw ip=10.77.0.2::10.77.0.1:255.255.255.0::eth0:off"
INITRD_JSON=""
if [[ -s $DEST/initrd.img ]]; then
  INITRD_JSON=$(printf ',\n    "initrd_path": "%s"' "$DEST/initrd.img")
fi

cat > "$DEST/vm.json" <<JSON
{
  "boot-source": {
    "kernel_image_path": "$DEST/vmlinux",
    "boot_args": "$BOOT_ARGS"$INITRD_JSON
  },
  "drives": [
    {
      "drive_id": "rootfs",
      "path_on_host": "$DEST/path-c.ext4",
      "is_root_device": true,
      "is_read_only": false
    }
  ],
  "machine-config": {
    "vcpu_count": 1,
    "mem_size_mib": $MEM_MIB,
    "smt": false
  },
  "network-interfaces": [
    {
      "iface_id": "eth0",
      "guest_mac": "06:00:ac:10:00:02",
      "host_dev_name": "$TAP"
    }
  ]
}
JSON

if [[ -f $DEST/guest-secrets.json ]]; then
  mkdir -p "$DEST/out"
  nohup "$DEST/bin/sahara-hivm" ingest -listen 10.77.0.1:19091 -secrets "$DEST/guest-secrets.json" -out "$DEST/out/guest-events.jsonl" \
    >"$DEST/out/ingest.log" 2>&1 &
  echo $! > "$DEST/ingest.pid"
fi

rm -f "$API_SOCK"
echo "starting $FC mem=${MEM_MIB}M"
exec "$FC" --api-sock "$API_SOCK" --config-file "$DEST/vm.json"
