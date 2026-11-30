# Contributing to AgentHarbor

Thank you for your interest.

## License and legal

By contributing you agree that your contribution is licensed under the [GNU Affero General Public License v3.0](LICENSE). Combined or modified versions that users interact with over a network must offer complete corresponding source. Unauthorized use against systems you do not have written authorization to instrument remains illegal.

Read [LEGAL.md](LEGAL.md) and [SECURITY.md](SECURITY.md) before you send a patch.

- Do not contribute visitor traffic, investigation packs, credentials, or host lists from a real deployment.
- Do not add modules whose only purpose is to attack a named third-party production service.
- Do not file public issues that include live 0-days against third-party products; use their disclosure channel.
- Vulnerabilities **in AgentHarbor** go through [SECURITY.md](SECURITY.md), not a public issue.
- Do not reintroduce Cowrie, Twisted, JA4+, or other components with non-BSD/MIT/Apache runtime licenses without an explicit license review in `docs/third-party.md`.

## Development

Requires Go (see `go.mod`) and, for the 1.2 oracle, Python 3.12+ with `uv`.

```bash
gofmt -w cmd internal eval
go test ./...
go test -race ./...
go vet ./...
go mod tidy -diff
```

Optional:

```bash
uv sync --locked --extra dev
uv run --locked --extra dev ruff check src tests
uv run --locked --extra dev mypy src/agentharbor
uv run --locked --extra dev pytest
```

Container and browser tests are documented in the README. They start disposable Linux compose projects; they do not deploy a public honeypot.

## Patch rules

- Keep secrets out of the tree: no `*.env`, PEM, SQLite volumes, or production IPs.
- Prefer tests that use RFC 5737 documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and synthetic tokens.
- User-facing changes update [CHANGELOG.md](CHANGELOG.md).
- `gofmt` clean; new Go packages stay under `internal/` unless there is a reason to export them.
- Do not expand the public management API without an authentication check and a test.

## Pull requests

Use the PR template. One concern per PR when you can. CI (`.github/workflows/verify.yaml`) must be green.
