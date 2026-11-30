# Security Policy

## Supported versions

| Version | Status |
| ------- | ------ |
| 2.10.x  | Supported |
| < 2.10  | Unsupported for security fixes (retrieve from git history if you must) |

The supported product is the Go control plane, sensors, gateway, and deploy files in this repository. The Python tree under `src/` is a **1.2 migration oracle**, not a supported runtime.

## Reporting a vulnerability in AgentHarbor

**Do not open a public GitHub issue for security vulnerabilities.**

Report privately:

- GitHub Security Advisories: <https://github.com/Coff0xc/agentharbor/security/advisories/new>
- Maintainer: [@Coff0xc](https://github.com/Coff0xc)

Include:

- description and impact;
- steps to reproduce;
- affected version / commit;
- suggested fix if you have one.

Do **not** attach live visitor traffic, customer investigation packs, production tokens, TLS keys, or host inventories.

### Response timeline

- Acknowledgment: within 48 hours
- Initial assessment: within 7 days
- Fix for a critical issue in a supported version: within 30 days when feasible

## Scope

This policy covers AgentHarbor itself: `cmd/`, `internal/`, `deploy/`, container image, management UI, ingest TLS, evidence crypto, and CI.

It does **not** cover:

- visitor malware captured by a decoy;
- vulnerabilities in services an operator impersonates;
- operator misconfiguration (public admin port, reused tokens, missing egress firewall);
- third-party modules listed in `go.mod` / `third_party/` (report those upstream).

## Product security notes (operators)

- Management (`9000`) binds loopback in the published compose files. Do not publish it.
- Node ingest uses HTTPS and per-node tokens; the hub stores token **digests**.
- Evidence is Fernet-encrypted with keys wrapped by the hub audit key. Losing the audit key loses readable history.
- `agentharbor init` writes secrets to a file; it does not print them. Mode `600`.
- Decoy processes must not share a filesystem with business data. Compose is not a substitute for a dedicated VM and host nftables egress.
- Investigation packs contain decrypted summaries and IOC strings. HMAC proves the file was not modified after export, not that the event was “real AI” or that a person is identified.
- Do not commit `hub.env`, `node.env`, `*.pem`, scenario bundles with live planted keys, or database volumes.

If you believe a public issue or commit already leaked a secret, rotate that secret first, then tell us.
