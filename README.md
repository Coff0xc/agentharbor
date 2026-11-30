# AgentHarbor

[![CI](https://github.com/Coff0xc/agentharbor/actions/workflows/verify.yaml/badge.svg)](https://github.com/Coff0xc/agentharbor/actions/workflows/verify.yaml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.27-00ADD8.svg)](go.mod)
[![Version](https://img.shields.io/badge/version-2.10.1-informational.svg)](CHANGELOG.md)

**中文说明：[README_ZH.md](README_ZH.md)**

Stateful HTTP, SSH and optional MCP / OpenAI-compatible decoys with encrypted evidence, planted-credential correlation, and a hub-and-node control plane.

Current release **2.10.1** (schema 11). The runtime is a single Go binary in a distroless image. Python 1.2 under `src/` is a **migration oracle**, not the running product.

> Deploy only on hosts you own or have written authorization to instrument. Read [LEGAL.md](LEGAL.md) and [SECURITY.md](SECURITY.md). A hit on a synthetic model API is **not** proof that the visitor is an AI.

## What it does

| Surface | Behavior |
| --- | --- |
| HTTP decoy | Scenario files, discovery chain, optional MCP tools on `/mcp` |
| SSH decoy | `golang.org/x/crypto/ssh`, in-memory POSIX-ish shell, planted credentials, command-level replay |
| Public AI adapter | OpenAI-compatible `/v1/chat/completions` with hashed keys, budget, no prompt body in evidence |
| Hub | SQLite WAL, signed investigation packs, source allowlists, ATT&CK-style labels |
| Nodes | Independent tokens, encrypted outbox, correlation key for cross-node chains |

One hub manages up to 20 Linux nodes. Compose files bind the admin port to loopback. Egress must be restricted on the **host** (nftables); Compose is not a firewall.

```mermaid
flowchart LR
    visitor[Visitor] --> decoy[HTTP / SSH / AI]
    decoy -->|TLS + node token + sealed evidence| hub[Control hub]
    decoy --> outbox[SQLite outbox]
    admin[Operator tunnel / admin HTTPS] -->|Bearer| ui[Workbench]
    ui --> hub
    hub --> db[(SQLite WAL)]
```

## Quick start (developer)

```bash
git clone https://github.com/Coff0xc/agentharbor.git
cd agentharbor
go test ./...
go run ./eval/scenario-01
go run ./eval/credential-chain-demo
```

Build a local image:

```bash
docker build -t agentharbor:2.10.1 .
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work \
  agentharbor:2.10.1 init --output hub.env
chmod 600 hub.env
```

`init` writes secrets to `hub.env` and does **not** print them. Never commit that file.

## Deploy

Dedicated Linux VM. Do not co-host with business data.

- Single public host: [deploy/standalone.md](deploy/standalone.md)
- Hub and nodes split: compose files under `deploy/`
- Optional browser admin HTTPS: [deploy/admin-https.md](deploy/admin-https.md)
- Operator cookbook (no hostnames): [docs/usage.md](docs/usage.md)
- Backup and restore: [docs/backup-recovery-v2.4.md](docs/backup-recovery-v2.4.md)

Hub ingest is HTTPS on 9443. Admin stays on `127.0.0.1:9000` unless you add the separate access gateway. SSH decoy defaults to **2222** so it does not steal the host's management SSH.

Set the same `TRAP_CORRELATION_KEY` on every node of a cluster if you want cross-node credential chains. New nodes can receive a hub-derived value; existing nodes must be updated by hand. See [docs/upgrade-2.9.md](docs/upgrade-2.9.md).

## Evidence and labels

- Events are UUID-deduplicated. Evidence is Fernet-sealed; the hub wraps node keys with the audit key.
- Investigation packs are HMAC-signed, paginated (200 events), and contain decrypted summaries plus unvalidated IOC strings.
- `suspected_agent` means a session followed planted receipts / tool-shaped input. It is **not** a confirmed model, person, or vendor.
- `delivery_written` is not “the client read the body.”

```bash
./agentharbor verify-report investigation.json
```

Run verification on the hub (or a copy of its audit key). Do not give the audit key to a third party.

## Repository layout

```
cmd/agentharbor    # control, sensor, terminal, access, CLI
cmd/ah-gateway     # extra gateway binary
internal/          # product code (not an import API)
deploy/            # compose, nftables, provision
docs/              # architecture, protocols, upgrades
eval/              # synthetic scenarios and deploy-acceptance harness
src/ tests/        # Python 1.2 oracle
third_party/       # Go dependency license texts
```

Raw production evidence packs, vendor source mirrors, and operator host files are **not** in this tree. See [docs/evidence/README.md](docs/evidence/README.md).

## Documentation

| Doc | Topic |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | Trust boundaries |
| [docs/product-capabilities.md](docs/product-capabilities.md) | What is implemented vs claimed |
| [docs/usage.md](docs/usage.md) | Day-to-day operator flow |
| [docs/mcp.md](docs/mcp.md) | Optional MCP entry |
| [docs/public-ai-adapter.md](docs/public-ai-adapter.md) | OpenAI-compatible adapter |
| [docs/scenario-compiler.md](docs/scenario-compiler.md) | Scenario bundles |
| [docs/metrics.md](docs/metrics.md) | `/metrics` and chain fields |
| [docs/third-party.md](docs/third-party.md) | Licenses |
| [CHANGELOG.md](CHANGELOG.md) | Releases |

## Development checks

```bash
make ci
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

Python oracle (optional):

```bash
uv sync --locked --extra dev
uv run --locked --extra dev ruff check src tests
uv run --locked --extra dev mypy src/agentharbor
uv run --locked --extra dev pytest
```

`RUN_CONTAINER_TESTS=1` starts a temporary Linux hub and two nodes. Failure logs land in gitignored `artifacts/`. Do not commit them.

## License

[AGPL-3.0](LICENSE). Contributions are under AGPL-3.0. If you run a modified version as a network service, you must offer complete corresponding source. See [NOTICE](NOTICE) for third-party notices, [CONTRIBUTING.md](CONTRIBUTING.md) for patches, and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
