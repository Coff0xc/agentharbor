#!/usr/bin/env bash
# Real OpenSSH client login with a planted credential, then verify the login
# event is attributed and joins a complete chain.
#
# Required env: SSH_HOST, HUB, ADMIN_TOKEN, KEY (planted password), BUNDLE.
# PENDING VPS: needs sshpass (or an equivalent non-interactive password helper).
set -euo pipefail
for name in SSH_HOST HUB ADMIN_TOKEN KEY BUNDLE; do
  if [ -z "${!name:-}" ]; then
    echo "SKIP: $name not set; real OpenSSH login is PENDING VPS"
    exit 77
  fi
done
PORT=${SSH_PORT:-2222}
OUT=${OUT:-deploy-acceptance-out}
mkdir -p "$OUT"

if ! command -v sshpass >/dev/null 2>&1; then
  echo "SKIP: sshpass missing; real OpenSSH password login is PENDING VPS"
  echo "      local client: $(ssh -V 2>&1 | head -1)"
  exit 77
fi

sshpass -p "$KEY" ssh -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \
  "root@$SSH_HOST" 'id; cat /srv/app/ai.env 2>/dev/null | head -3' | tee "$OUT/openssh-login.txt"

PYTHON=${PYTHON:-$(command -v python || command -v python3)}
: "${PYTHON:?python required}"
"$PYTHON" - "$HUB" "$ADMIN_TOKEN" <<'PY' | tee "$OUT/openssh-chain.json"
import json, sys, urllib.request
hub, token = sys.argv[1], sys.argv[2]
def get(path):
    req = urllib.request.Request(hub + path, headers={"Authorization": "Bearer " + token})
    return json.load(urllib.request.urlopen(req, timeout=15))
sessions = get("/api/v1/sessions")
items = sessions.get("items") or sessions.get("sessions") or []
for item in items[:20]:
    if item.get("transport") != "ssh":
        continue
    detail = get("/api/v1/sessions/" + item["id"])
    for event in detail.get("events", []):
        chain = get("/api/v1/events/" + event["id"] + "/chain")
        if chain.get("credential_id"):
            json.dump(chain, sys.stdout, indent=2)
            ok = chain.get("complete") and chain.get("key_schemes") in (["derived_v1"], [])
            sys.exit(0 if ok else 1)
sys.exit("no attributed SSH login found")
PY
