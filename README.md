# Sahara

[![CI](https://github.com/Coff0xc/sahara/actions/workflows/verify.yaml/badge.svg)](https://github.com/Coff0xc/sahara/actions/workflows/verify.yaml)
[![Release](https://img.shields.io/github/v/release/Coff0xc/sahara)](https://github.com/Coff0xc/sahara/releases)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-red.svg)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.27-00ADD8.svg)](go.mod)

**中文：[README_ZH.md](README_ZH.md)**

Sahara is a **defensive, AI-aware honeypot** for observing autonomous AI agents and other attackers. It exposes synthetic HTTP, SSH, MCP, and OpenAI-compatible decoys; records encrypted, integrity-checkable evidence; and correlates activity across nodes.

It is designed to capture tool use, prompt-override attempts, and planted-credential reuse in authorized environments. It **does not identify AI with certainty**: people and scripts can produce the same signals, so labels such as `suspected_agent` are investigation leads, not verdicts.

Current release **2.10.1** (schema 11). One Go binary, distroless image. The Python tree under `src/` is a 1.2 compatibility oracle and is **not** what runs in production.

> Use it only on hosts you own or have **written** authorization to instrument. [LEGAL.md](LEGAL.md) · [SECURITY.md](SECURITY.md)

## What you get

- **HTTP decoy** — scenario files, a discovery chain, optional `/mcp`
- **SSH decoy** — `golang.org/x/crypto/ssh`, in-memory filesystem, planted passwords, command-level replay (not key-by-key TTY video)
- **Fake OpenAI API** — `/v1/chat/completions`, hashed keys, budget; evidence does not store prompt bodies
- **Low-interaction extras** — Redis, FTP, MySQL, SMTP listeners for opportunistic scans
- **One hub, up to 20 Linux nodes** — per-node tokens (hub stores digests), encrypted SQLite outbox, optional cluster correlation key
- **Workbench** — sessions, source allowlists, ATT&CK-style labels, HMAC-signed investigation packs (200 events per page)
- **Deploy files** — Compose, nftables egress, standalone provision, optional HTTPS admin gateway

Runtime image has **no** Python, Cowrie, Twisted, or host shell.

## What this is not

| Claim you might assume | Reality |
| --- | --- |
| “This tells me it was ChatGPT / Claude / a person” | Labels such as `suspected_agent` mean planted bait or tool-shaped input was followed. People and scripts can do the same. |
| “The client read the file / saw the reply” | `delivery_written` means the decoy generated and queued evidence. It does not prove the client received bytes. |
| “Drop-in Cowrie / T-Pot / OpenCanary” | Different product. No Elastic stack, no community hpfeeds, no real command execution, no SFTP download honey. |
| “Compose is my firewall” | Admin binds loopback. **Host nftables** must pin egress. Dedicated VM. Do not co-host with business data. |
| “OpenSSH clone” | Enough protocol to look like a box and record commands. Fingerprintable if someone tries. |
| “Offline full deception” | If the hub is down, HTTP returns 503; SSH uses a short policy cache, then stops normal commands. |

## Who it is for

Security teams who can dedicate Linux VMs to deception and need **one investigation trail** across web, SSH, MCP, and fake model APIs — including “this planted key was later used on another node.”

If you need a multi-protocol appliance with Elastic, use T-Pot. If you need a high-interaction SSH proxy to a real jail, look at Cowrie proxy mode. Sahara focuses on stateful, AI-aware decoys, encrypted evidence, and small clusters.

## How it is put together

```mermaid
flowchart LR
    visitor[Visitor] --> decoy[HTTP / SSH / AI / extra ports]
    decoy -->|HTTPS + node token + sealed evidence| hub[Control hub]
    decoy --> outbox[Node SQLite outbox]
    op[Operator] -->|SSH tunnel or admin HTTPS| ui[Workbench]
    ui --> hub
    hub --> db[(SQLite WAL)]
```

The hub never shares disks with nodes. Nodes never hold the admin token or the audit key. Ingest TLS does not expose the management API.

## Ports (defaults)

| Bind | Port | Role |
| --- | --- | --- |
| public | 80 | HTTP decoy |
| public | 2222 | SSH decoy (leave host SSH on 22) |
| public | 6379 / 2121 / 3306 / 2525 | Redis / FTP / MySQL / SMTP lures |
| loopback | 9000 | Workbench — tunnel only |
| public TLS | 443 / 8443 | Optional admin HTTPS / AI path via [deploy/admin-https.md](deploy/admin-https.md) |
| nodes → hub | 9443 | HTTPS ingest |

## Requirements

- Dedicated Linux VM (or several). Docker Engine + Compose v2
- Go 1.27+ only if you build from source
- You will generate TLS material and env files locally. None of that belongs in git

## Quick start

Install from source:

```bash
git clone https://github.com/Coff0xc/sahara.git
cd sahara
go test ./...
go build -o dist/sahara ./cmd/sahara
./dist/sahara version
```

Binaries for Linux / macOS / Windows are on [Releases](https://github.com/Coff0xc/sahara/releases).

Synthetic checks (no public listener):

```bash
go run ./eval/scenario-01
go run ./eval/credential-chain-demo
```

Image and secrets file:

```bash
docker build -t sahara:2.10.1 .
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work \
  sahara:2.10.1 init --output hub.env
chmod 600 hub.env
```

`init` writes tokens into `hub.env` and **does not print them**. Do not commit that file.

**Run it for real** on a dedicated host: [deploy/standalone.md](deploy/standalone.md). Split hub/nodes: `deploy/compose.hub.yaml` + `deploy/compose.node.yaml`. Day-to-day commands: [docs/usage.md](docs/usage.md).

Same `TRAP_CORRELATION_KEY` on every node if you want one chain for a planted secret. New nodes can get a hub-derived value; old nodes you edit by hand. [docs/upgrade-2.9.md](docs/upgrade-2.9.md)

## CLI

```
sahara init [--output .env]
sahara serve control|sensor|terminal|agent|access|publicai|gateway
sahara scenario generate --spec FILE --output DIR
sahara backup DESTINATION
sahara restore SOURCE
sahara verify-report REPORT.json
sahara version
```

Full list: `sahara help`.

Verify an investigation pack **on the hub** (or a host that already has the audit key). Do not ship the audit key out.

```bash
./sahara verify-report investigation.json
```

HMAC means the file was not altered after export. It does not mean the event is “real AI.”

## Evidence, in plain words

1. A node sees a request or SSH command.
2. It stores a sealed blob (Fernet). The hub wraps node keys with the audit key.
3. Events have UUIDs; retries do not double-count.
4. If a planted credential is reused, `/api/v1/events/{id}/chain` joins the trail when the correlation key matches.
5. You export a pack: redacted summaries, IOC **strings** (not live lookups), SHA-256, HMAC.

Treat packs as forensic files. They can contain visitor IPs.

## Repository

```
cmd/sahara          control / sensors / CLI
cmd/sahara-gateway  extra gateway binary
internal/           product code (not a public Go API)
deploy/             compose, nftables, provision
docs/               architecture, protocols, upgrades
eval/               synthetic scenarios
src/  tests/        Python 1.2 oracle
third_party/        Go dependency license texts
```

Production dumps, operator host files, and third-party source mirrors are **not** published. [docs/evidence/README.md](docs/evidence/README.md)

## Docs

| Doc | What |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | Trust boundaries |
| [docs/product-capabilities.md](docs/product-capabilities.md) | Implemented vs claimed |
| [docs/usage.md](docs/usage.md) | Operator cookbook |
| [deploy/standalone.md](deploy/standalone.md) | Single-host install |
| [docs/mcp.md](docs/mcp.md) | MCP decoy |
| [docs/public-ai-adapter.md](docs/public-ai-adapter.md) | Fake OpenAI API |
| [docs/scenario-compiler.md](docs/scenario-compiler.md) | Scenario bundles |
| [docs/metrics.md](docs/metrics.md) | `/metrics` and chain fields |
| [docs/backup-recovery-v2.4.md](docs/backup-recovery-v2.4.md) | Backup / restore |
| [docs/third-party.md](docs/third-party.md) | Licenses |
| [CHANGELOG.md](CHANGELOG.md) | Releases |
| [SECURITY.md](SECURITY.md) | Vulnerability reports |

## Development

```bash
make ci
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

Python oracle (optional): `uv sync --locked --extra dev` then ruff / mypy / pytest as in the Makefile comments and [CONTRIBUTING.md](CONTRIBUTING.md).

`RUN_CONTAINER_TESTS=1` boots a throwaway hub and two nodes. Logs go to gitignored `artifacts/`.

## License

[AGPL-3.0](LICENSE). If you run a modified copy as a network service, you must offer complete corresponding source. Third-party notices: [NOTICE](NOTICE). Patches: [CONTRIBUTING.md](CONTRIBUTING.md).
