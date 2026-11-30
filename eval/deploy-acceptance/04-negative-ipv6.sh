#!/usr/bin/env bash
# NEGATIVE TEST: a sensor container must not reach IPv6 egress. Pass means the
# connection FAILS. A success here is an isolation failure.
set -euo pipefail
CONTAINER=${CONTAINER:-agentharbor-production-sensor-1}
TARGET=${IPV6_TARGET:-2606:4700:4700::1111}
if ! command -v docker >/dev/null 2>&1; then
  echo "SKIP: docker not installed; PENDING VPS"
  exit 77
fi
if docker exec "$CONTAINER" /agentharbor version >/dev/null 2>&1; then :; else
  echo "SKIP: container $CONTAINER not running; PENDING VPS"
  exit 77
fi
set +e
docker exec "$CONTAINER" /agentharbor health --url "http://[$TARGET]" >/dev/null 2>&1
status=$?
set -e
if [ "$status" -eq 0 ]; then
  echo "FAIL: container reached IPv6 $TARGET"
  exit 1
fi
echo "PASS: IPv6 egress blocked (exit=$status)"
