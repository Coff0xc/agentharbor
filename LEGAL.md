# Legal Risk and Acceptable Use

**This document is part of AgentHarbor. Using, copying, building, deploying, or distributing the Software constitutes acceptance of [LICENSE](LICENSE) and of this notice.**

The copyright holder is **Coff0xc**.

This notice is a **worldwide** risk disclosure. It is not legal advice. It does not grant extra rights. It does not make any use lawful in any country. If LICENSE and this notice conflict on copyright, LICENSE controls. **No choice-of-law clause limits which criminal, regulatory, or tort law applies to your conduct.**

The Software is licensed under the **GNU Affero General Public License v3.0**. If you modify AgentHarbor and let others interact with it over a network, you must offer them complete corresponding source under AGPL-3.0. That obligation is in addition to this acceptable-use notice.

---

## 1. Nature of the Software

AgentHarbor is a **deception / honeypot platform**. It presents synthetic HTTP, SSH, MCP and OpenAI-compatible surfaces, records visitor interaction, encrypts evidence, and helps an operator investigate activity on systems **the operator is authorized to instrument**.

It is dual-use. The same code can be deployed as a defensive sensor or misused against systems you do not control. **Unauthorized access, unauthorized recording, and unauthorized credential capture remain illegal.**

## 2. Authorized use only

You may deploy AgentHarbor only on hosts, networks, domains, certificates, and identities that you own or for which you have **written authorization**.

You must **not**:

- point decoy listeners at addresses, domains, or accounts you do not control;
- harvest credentials, sessions, or traffic from third-party production services;
- present AgentHarbor as a way to attack, dox, or unmask a person, organization, or model vendor;
- treat `suspected_agent`, ATT&CK labels, or investigation packs as legal proof of identity, attribution, or AI origin.

Planted credentials, scenario files, and synthetic API keys exist to **detect use of bait**. They are not licenses to replay those secrets against real providers.

## 3. Operator duties

The operator is responsible for:

- isolation (dedicated hosts, egress firewall, no shared business data);
- lawful intercept and data-protection rules that apply to visitor IP addresses and payloads;
- retention, export, and disclosure of evidence;
- keeping management ports, tokens, TLS keys, and audit keys off the public Internet;
- telling collaborators that decoy content is synthetic and may include planted secrets.

Logs and evidence can contain visitor IP addresses, commands, and fragments of input. Treat investigation packs as **forensic material**, not chat paste.

## 4. No warranty, no detection guarantee

LICENSE disclaims warranty. In addition:

- a request hitting a synthetic model API does **not** prove the visitor is an AI;
- protocol coverage is not a byte-for-byte clone of OpenSSH, nginx, or a real model vendor;
- offline or firewalled nodes do not provide a full interactive deception;
- scores, labels, and webhooks can be wrong, delayed, or incomplete.

## 5. Third-party code

Runtime Go dependencies and the retained Python 1.2 oracle have their own licenses. See [NOTICE](NOTICE), [docs/third-party.md](docs/third-party.md) and `third_party/`. Historical Cowrie/JA4 components were removed from the runtime; do not reintroduce them without a separate license review.

Research notes in this repository discuss other honeypot projects. **Discussion is not a license to copy their code, data, or prompts.**

## 6. Export and sanctions

Security tooling can be subject to export, sanctions, and computer-crime law in the country of the operator, the host, the visitor, and any network in between. You must comply. The authors do not obtain licenses for you.
