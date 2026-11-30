#!/usr/bin/env bash
# Re-run the schema-8 -> current migration on synthetic production-shaped data
# and assert the invariants the upgrade depends on.
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT=${OUT:-deploy-acceptance-out}
mkdir -p "$OUT"
go run ./eval/migration-rehearsal > "$OUT/migration-rehearsal.json"

PYTHON=${PYTHON:-$(command -v python || command -v python3)}
: "${PYTHON:?python required}"
"$PYTHON" - "$OUT/migration-rehearsal.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
checks = {
    "schema_11": d["schema_version"] == 11,
    "legacy_delivery_unknown": d["legacy_delivery_state"] == "unknown",
    "legacy_correlation_empty": d["legacy_correlation_key"] == "" and d["legacy_key_scheme"] == "",
    "old_and_new_coexist": d["legacy_sessions_without_chain"] >= 1 and d["new_sessions_with_chain"] >= 1,
    "deployment_table_created": d["deployment_rows"] == 0,
}
for name, ok in checks.items():
    print(("PASS " if ok else "FAIL ") + name)
sys.exit(0 if all(checks.values()) else 1)
PY
