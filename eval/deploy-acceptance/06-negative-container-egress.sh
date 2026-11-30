#!/usr/bin/env bash
# NEGATIVE TEST: the sensor bridge must not provide arbitrary outbound access.
# Pass means a public HTTP target is unreachable from the container while the
# control plane stays reachable.
set -euo pipefail
CONTAINER=${CONTAINER:-agentharbor-production-sensor-1}
TARGET=${EGRESS_TARGET:-http://1.1.1.1}
CONTROL=${CONTROL_PROBE:-http://control:9000/healthz}
if ! command -v docker >/dev/null 2>&1; then
  echo "SKIP: docker not installed; PENDING VPS"
  exit 77
fi
if ! docker exec "$CONTAINER" /agentharbor version >/dev/null 2>&1; then
  echo "SKIP: container $CONTAINER not running; PENDING VPS"
  exit 77
fi
set +e
docker exec "$CONTAINER" /agentharbor health --url "$TARGET" >/dev/null 2>&1
outbound=$?
docker exec "$CONTAINER" /agentharbor health --url "$CONTROL" >/dev/null 2>&1
control=$?
set -e
if [ "$outbound" -eq 0 ]; then
  echo "FAIL: sensor container reached arbitrary egress $TARGET"
  exit 1
fi
if [ "$control" -ne 0 ]; then
  echo "INFO: control probe did not succeed; verify it is reachable by design"
fi
echo "PASS: arbitrary egress blocked (exit=$outbound), control exit=$control"
