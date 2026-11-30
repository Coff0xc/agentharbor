# Operator cookbook

How to run AgentHarbor on **your** machines. Replace `HUB_HOST` with a hostname
you administer. This file never names a live deployment.

## 0. Prove it on the build machine

```bash
go test ./...
go run ./eval/scenario-01
go run ./eval/credential-chain-demo
```

Narrower checks:

```bash
go test ./internal/terminal -run TestSSHLoginWritesPlanted -v
go test ./internal/publicai -run TestOfficialSDKCompatibility -v
```

The public-AI SDK test skips if the official `openai` packages are not installed. A skip is not a pass.

## 1. Follow one planted credential

Local process demo (synthetic IDs, not production traffic):

```bash
go run ./eval/credential-chain-demo
```

On a deployed hub, open an SSH tunnel to the **loopback** admin port, then:

```bash
ssh -N -L 9000:127.0.0.1:9000 admin@HUB_HOST
TOKEN=$(grep ^TRAP_ADMIN_TOKEN= /path/to/hub.env | cut -d= -f2)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9000/api/v1/sessions
curl -s -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:9000/api/v1/events/<event_id>/chain
```

How to read a chain:

- `key_schemes=["derived_v1"]` and `complete=true`: the cluster correlation key was used.
- `per_node_fallback`: only that node is trustworthy; the response includes a warning.
- `credential_id` / `placement_id`: which planted secret was used.

Workbench: `http://127.0.0.1:9000/` after the tunnel. Use `TRAP_ADMIN_TOKEN`. Do not store the token in the browser.

## 2. Exercise HTTP, SSH and AI with the same planted key

Keep planted keys in a mode-600 file. Do not print them into shell history.

1. Read the key from the scenario bundle **on the node you operate** (not from git).
2. Tunnel only the decoy ports you need (HTTP, AI, SSH). Prefer binding decoys on loopback in staging.
3. SSH to the decoy port with that password; fetch a scenario file.
4. Reuse the same bearer against the portal and `/v1/chat/completions`.
5. Look up `/chain` and confirm one `credential_id` across protocols.

## 3. Production shape (generic)

| Role | Typical bind |
| --- | --- |
| Host SSH | `:22` — never the decoy |
| HTTP decoy | public `:80` |
| SSH decoy | public `:2222` |
| Admin workbench | `127.0.0.1:9000` via tunnel, or the separate HTTPS access gateway |
| AI adapter | loopback upstream; optional public TLS path on the access gateway |

Do not publish `9000`, ingest admin APIs, or metrics without authentication.

## 4. Common operations

```bash
docker compose --env-file hub.env -f deploy/compose.hub.yaml ps
docker logs <control-container> --tail 50
docker exec <control-container> /agentharbor version
OUT=eval/deploy-acceptance/out ./eval/deploy-acceptance/02-migrate.sh
```

Full standalone install: [deploy/standalone.md](../deploy/standalone.md).
Schema 8 → 11 notes: [upgrade-2.9.md](upgrade-2.9.md).

## 5. New scenario (short)

```bash
go run ./cmd/agentharbor scenario generate --spec spec.json --output out/
# Copy out/bundle.json onto each node; set TRAP_SCENARIO_BUNDLE
# Register the node at the hub; keep TRAP_CORRELATION_KEY identical across the cluster
```

## 6. Do not

- Commit `bundle.json` (it contains plaintext planted keys) or paste it into chat.
- Expose admin / AI-upstream loopback ports on the public Internet.
- Call `suspected_agent` a confirmed AI.
- Call `delivery_written` “the client read the body.”
