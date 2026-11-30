#!/usr/bin/env bash
# NEGATIVE TEST: control plane and admin ports must not be reachable from an
# untrusted host. Pass means every probe is refused.
set -euo pipefail
if [ -z "${PUBLIC_HOST:-}" ]; then
  echo "SKIP: PUBLIC_HOST not set; firewall negative is PENDING VPS"
  exit 77
fi
HOST=$PUBLIC_HOST
PORTS=${DENY_PORTS:-"9000 9082 9083 9090"}
fail=0
for port in $PORTS; do
  if timeout 5 bash -c "</dev/tcp/$HOST/$port" 2>/dev/null; then
    echo "FAIL: $HOST:$port reachable"
    fail=1
  else
    echo "PASS: $HOST:$port refused"
  fi
done
exit "$fail"
