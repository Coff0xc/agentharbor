# Changelog

All notable changes to Sahara are documented here.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Version numbers are the `control.Version` string in `internal/control/server.go`.

## [Unreleased]

### Added

- Opt-in `ops-portal` multi-step web decoy chain (`internal/narrative`, `docs/narrative-chains.md`) with management console hot-toggle (global & per-node `narrative_profile` policy, plus `TRAP_NARRATIVE_PROFILE` fallback), source-map discovery, role-header gating, password body redaction, and scenario-bound `publicai` / SSH handoff.
- `TRAP_PUBLICAI_LATENCY_MS` (`0..15000`) and scenario-contextual synthetic responses in `internal/publicai`.

### Changed

- Relicensed the public tree from MIT to **AGPL-3.0**.
- Renamed the project to **Sahara** across the Go module, Python package, CLI, images, environment variables, metrics, wire headers, and deployment paths. Existing investigation packs, AI journals, and live deployments require migration.
- Clarified Sahara's positioning as an AI-aware defensive honeypot; behavioral signals are investigation leads, not proof of AI identity.

### Fixed

- Backfill session `correlation_key` / `key_scheme` in `internal/engine` when a planted credential is disclosed or presented later in an existing session.

### Security

- Upgraded the Go toolchain to 1.27.5 and `golang.org/x/net` to v0.64.0 to address Go standard-library advisories and GO-2026-7051.

## [2.10.1] - 2026-11-30

First public source release.

### Added

- Public GitHub layout: AGPL-3.0 license, legal/security policy, CI, issue/PR templates, Dependabot, release workflow, secret scan.
- Credential correlation across HTTP/SSH/AI (`/api/v1/events/{id}/chain`, `TRAP_CORRELATION_KEY`, schema 11).
- Public OpenAI-compatible adapter (`internal/publicai`, optional `public-ai` profile).
- Scenario compiler and eval harness (`eval/scenario-01`, `eval/credential-chain-demo`, deploy-acceptance scripts).
- Additional gateway / lure-protocol packages used by the 2.9–2.10 work.

### Changed

- Runtime version string set to `2.10.1`. Default compose image tag `sahara:2.10.1`.
- Operator docs rewritten without deployment hostnames or addresses.

### Security

- Production evidence packs, vendor source mirrors, SQLite outbox samples, and operator access notes are excluded from the public tree.

## [2.7.0] - 2026-11-30

HTTP/SSH protocol contract, planted-credential evidence, and exec session mode.

## [2.6.0] - 2026-11-30

Protocol contract, POSIX-ish shell, planted SSH credentials.

## [2.5.0] - 2026-11-29

HTTP pause/offline passive evidence, evidence key history (schema 8), SSH terminal mode, scenario credential status. See `docs/release-v2.5.md`.

## [2.4.1] - 2026-11-28

Collection reliability, evidence integrity, dead-code removal.

## [2.4.0] - 2026-11-28

Versioned scenarios, isolated production operations, standalone compose and host egress. See `docs/release-v2.4.md`.

## [2.3.0]

Imported Go 2.x baseline (HTTP/SSH/MCP hub and nodes, Python 1.2 retained as oracle).
