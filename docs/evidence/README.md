# Evidence packs are not in the public tree

This directory exists so documentation links have a landing page.

The public repository does **not** ship:

- production or staging host dumps (listeners, nftables, compose ps);
- SQLite outbox / control databases;
- TLS material or env files;
- cloned third-party honeypot source (Cowrie, T-Pot, Canarytokens, …);
- fingerprint corpora copied from other projects.

Those materials stay on the operator workstation (gitignored) or in a private archive. Historical acceptance write-ups under `docs/acceptance-*.md` describe what was checked; they are not a substitute for the withheld packs.

If you are evaluating AgentHarbor, reproduce checks with `go test ./...`, `eval/`, and a dedicated lab host. Do not request production evidence in a public issue.
