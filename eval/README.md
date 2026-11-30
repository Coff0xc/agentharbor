# Eval harness (synthetic)

All data here is **synthetic**. It is not public traffic, not a production
reading, and not evidence of effectiveness against a real attacker.

## Commands

| Command | Notes |
| --- | --- |
| `go test ./...` | Package tests |
| `go test -race ./internal/store ./internal/terminal -run 'TestConcurrentCredential\|TestConcurrentCredentialLogins'` | Concurrent chain and login |
| `go run ./eval/credential-chain-demo` | Prints a synthetic chain JSON to stdout |
| `go run ./eval/scenario-01` | Three-role compile + adversarial checks |

Do not commit command output that contains generated keys. Write it under `eval/**/out/` (gitignored) if you need to keep a local copy.

## Credential-closure tests

| Scenario | Test |
| --- | --- |
| Normal login attributes planted ids | `TestCredentialClosure` |
| Unknown / expired / revoked password stays unattributed | same table tests |
| Cross-node / cross-protocol join | `TestTraceByEventJoinsCrossProtocolChain`, `TestCredentialRefJoinsHTTPAndSSHNodes` |
| Concurrent logins stay distinct | `TestConcurrentCredentialLoginsStayDistinct` |
| Real SSH client records credential id | `TestSSHLoginWritesPlantedCredentialAndCorrelation` |

## Boundaries

- The chain is only as good as `TRAP_CORRELATION_KEY`. Rotating it breaks old chains (see `docs/metrics.md`).
- Deployments created before schema 11 fall back to the per-node privacy key and will not link across nodes.
- OpenAI SDK compatibility: `go test ./internal/publicai -run TestOfficialSDKCompatibility` needs the official Python `openai` package and Node `openai` module (`PUBLICAI_NODE_MODULES=...`). A skip is not a pass.

Deploy-acceptance scripts under `eval/deploy-acceptance/` talk to **your** hosts via environment variables (`HUB`, `NODE_B`, …). They default to skip (exit 77) when Docker / a second host is absent.
