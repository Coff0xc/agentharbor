#!/usr/bin/env bash
# Runs every acceptance step that this machine can actually prove.
# Steps needing the VPS exit 77 and are listed as PENDING, never as passed.
set -uo pipefail
cd "$(dirname "$0")"
OUT=${OUT:-out}
export OUT
mkdir -p "$OUT"
summary="$OUT/local-summary.txt"
: > "$summary"

run() {
  local name=$1; shift
  echo "== $name =="
  set +e
  "$@" > "$OUT/$name.log" 2>&1
  local code=$?
  set -e
  echo "$name exit=$code" | tee -a "$summary"
  tail -5 "$OUT/$name.log"
  echo
  return 0
}

run preflight ./00-preflight.sh
run migrate ./02-migrate.sh
run build ./01-build.sh
run ipv6 ./04-negative-ipv6.sh
run firewall ./05-negative-firewall.sh
run container-egress ./06-negative-container-egress.sh
run openssh ./07-openssh-e2e.sh

echo "== summary =="
cat "$summary"
echo "77 = prerequisite missing (PENDING VPS); 1 = failed assertion; 0 = passed."
