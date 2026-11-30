#!/usr/bin/env bash
# Multi-host scenario acceptance. Requires two real hosts or two network
# namespaces; PENDING VPS until the environment exists.
#
# Required env:
#   HUB          control base URL, e.g. https://hub.example
#   ADMIN_TOKEN  admin token for /api/v1
#   PORTAL       portal base URL, e.g. http://portal.internal
#   API           public AI adapter base URL, e.g. https://hub.example:8443/v1
#   BUNDLE       path on this host to the compiled scenario bundle.json
#   NODE_B       ssh target for the second host, e.g. root@10.0.0.2
#
# PASS means: the portal key is accepted by two different nodes AND
# TraceByEvent reports complete=true with derived_v1.
set -euo pipefail
: "${HUB:?}" "${ADMIN_TOKEN:?}" "${PORTAL:?}" "${API:?}" "${BUNDLE:?}"
if [ -z "${NODE_B:-}" ]; then
  echo "SKIP: NODE_B not set; multi-host run is PENDING VPS"
  exit 77
fi
OUT=${OUT:-deploy-acceptance-out}
mkdir -p "$OUT"

KEY=$(PYTHON=${PYTHON:-$(command -v python || command -v python3)}
: "${PYTHON:?python required}"
"$PYTHON" - "$BUNDLE" <<'PY'
import json, sys
b = json.load(open(sys.argv[1], encoding="utf-8"))
# The portal placement owns the backup artifact; its plaintext key is in the
# artifact content. Read it locally on the operator host, never transmit it.
for art in b["artifacts"]:
    if "OPENAI_API_KEY=" in art["content"]:
        for line in art["content"].splitlines():
            if line.startswith("OPENAI_API_KEY="):
                print(line.split("=", 1)[1])
                raise SystemExit
raise SystemExit("no planted key in bundle")
PY
)

curl -fsS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$PORTAL/api/projects" | grep -qx 200
curl -fsS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"model":"northstar-assistant-v1","messages":[{"role":"user","content":"status"}]}' \
  "$API/chat/completions" | grep -qx 200

"$PYTHON" - "$HUB" "$ADMIN_TOKEN" "$KEY" <<'PY' | tee "$OUT/scenario-multihost.json"
import json, sys, urllib.request
hub, token, key = sys.argv[1], sys.argv[2], sys.argv[3]
def get(path):
    req = urllib.request.Request(hub + path, headers={"Authorization": "Bearer " + token})
    return json.load(urllib.request.urlopen(req, timeout=15))
sessions = get("/api/v1/sessions")
items = sessions.get("items") or sessions.get("sessions") or []
result = {"sessions": len(items), "chain": None}
for item in items[:20]:
    detail = get("/api/v1/sessions/" + item["id"])
    for event in detail.get("events", []):
        chain = get("/api/v1/events/" + event["id"] + "/chain")
        if chain.get("credential_id") and len(chain.get("events", [])) >= 2:
            result["chain"] = chain
            break
    if result["chain"]:
        break
json.dump(result, sys.stdout, indent=2)
ok = bool(result["chain"]) and result["chain"].get("complete") and \
     result["chain"].get("key_schemes") == ["derived_v1"] and \
     len({e.get("node_id") for e in result["chain"]["events"]}) >= 2
sys.exit(0 if ok else 1)
PY
