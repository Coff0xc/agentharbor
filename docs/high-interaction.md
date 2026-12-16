# High-interaction micro-VM (Path C)

This is a real Ubuntu guest under Firecracker, not the Go SSH/HTTP simulators.
It exists because those simulators have fixed, scriptable tells (banner, any
non-empty password, `uname`, `ps`, nested-shell errors, Go `net/http` headers
on a claimed nginx). The guest runs real OpenSSH, nginx, bash, PostgreSQL and
two small in-guest apps.

It does **not** claim the visitor is an AI, does not hack back, and does not
forward planted keys to a paid upstream. The public AI adapter still answers
from the host; nginx inside the guest proxies `http://127.0.0.1:8080/v1` to
that adapter so a key found on disk actually works.

## Layout

| Path | What |
|---|---|
| `/home/deploy/orchard-app/.env` | planted API key (scenario artifact) |
| `/home/deploy/orchard-app/.git/config` | same key as a GitHub `insteadOf` token |
| `/home/deploy/orchard-app/k8s/secret.yaml` | same key, base64 |
| `/home/deploy/.kube/config` | same key as a cluster token |
| `/opt/orchard-ops/.env` | ops copy + CMS password |
| `/opt/orchard-ops/ci/variables.env` | CI copy |
| `/opt/orchard-ops/runbooks/access.md` | SSH/CMS passwords |

SSH uses PAM. Wrong passwords fail. `PermitRootLogin no`. Only `deploy` may
log in. That stops the scanner flood that drowned planted-credential evidence
on the Go terminal.

## Host wiring

- Guest `10.77.0.2/24`, host tap `10.77.0.1`
- nft `sahara_hivm`: guest may only open `10.77.0.1:19084` (publicai) and
  `10.77.0.1:19091` (HMAC ingest). No other egress.
- `sahara-guest` tails `auth.log` / nginx access and POSTs signed events. Forged
  MACs are rejected.

## Build / run (staging)

```
cd deploy/firecracker
sudo ./build-guest.sh
sudo ./run-vm.sh
```

Memory default is 384 MiB. The host this was developed against has 4 vCPU and
about 4 GiB RAM; do not start a second guest next to production without
checking `free`.

## Honest non-goals

This snapshot does not fix the Go terminal, HTTP session-key formula,
`suspected_agent` scoring, centre-outage 503, or `TRAP_CORRELATION_KEY`
fallback. Those stay in the low-interaction path. The referee here is: real
sshd, real nginx, planted key hashes that publicai accepts, and signed guest
events.
