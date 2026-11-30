#!/usr/bin/env bash
# Extract an uncompressed ELF vmlinux from a bzImage. Adapted from
# linux/scripts/extract-vmlinux (GPL-2.0).
set -euo pipefail
img=${1:?bzImage}
out=${2:?vmlinux}
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
check() { file -b "$1" | grep -q 'ELF.*executable'; }
try() {
  local pos
  pos=$(tr -c -d "$2" < "$img" | wc -c || true)
  : "$pos"
  for header in $(LC_ALL=C grep -abo $3 "$img" | cut -d: -f1); do
    dd if="$img" bs=1 skip="$header" 2>/dev/null | $1 > "$tmp" 2>/dev/null || true
    if check "$tmp"; then
      cp "$tmp" "$out"
      return 0
    fi
  done
  return 1
}
if check "$img"; then cp "$img" "$out"; exit 0; fi
try gunzip  "\037\213\010"  $'\037\213\010' ||
try unxz    "\3757zXZ\000" $'\3757zXZ\000' ||
try lzop    "\211LZO\000"  $'\211LZO\000' ||
try lz4     "\002!L\030"   $'\002!L\030' ||
try zstd    "(\265/\375"   $'(\265/\375' || {
  echo "cannot extract vmlinux from $img" >&2
  exit 1
}
