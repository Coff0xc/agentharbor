# AgentHarbor

[![CI](https://github.com/Coff0xc/agentharbor/actions/workflows/verify.yaml/badge.svg)](https://github.com/Coff0xc/agentharbor/actions/workflows/verify.yaml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.27-00ADD8.svg)](go.mod)
[![Version](https://img.shields.io/badge/version-2.10.1-informational.svg)](CHANGELOG.md)

**English: [README.md](README.md)**

面向 HTTP、SSH 以及可选 MCP / OpenAI 兼容入口的有状态诱捕系统：加密证据、种植凭据关联、单中心多节点。

当前版本 **2.10.1**（schema 11）。运行镜像是单 Go 二进制 + distroless。`src/` 下的 Python 1.2 只作迁移对照，不进入运行镜像。

> 只允许部署在你拥有或已取得书面授权的主机上。请先读 [LEGAL.md](LEGAL.md) 与 [SECURITY.md](SECURITY.md)。命中合成模型 API **不能**证明来访者是 AI。

## 能力

| 入口 | 行为 |
| --- | --- |
| HTTP 诱饵 | 场景文件、发现链，可选 `/mcp` |
| SSH 诱饵 | `golang.org/x/crypto/ssh`、内存文件系统、种植凭据、命令级回放 |
| 公开 AI 适配器 | OpenAI 兼容 `/v1/chat/completions`，哈希凭据、预算；证据不含消息正文 |
| 中心 | SQLite WAL、签名调查包、来源白名单、行为标签 |
| 节点 | 独立令牌、加密 outbox、跨节点关联键 |

一个中心最多 20 台 Linux 节点。管理端口默认只绑回环。出站限制必须做在**宿主** nftables 上，Compose 不是防火墙。

## 开发者最短路径

```bash
git clone https://github.com/Coff0xc/agentharbor.git
cd agentharbor
go test ./...
go run ./eval/scenario-01
go run ./eval/credential-chain-demo
```

```bash
docker build -t agentharbor:2.10.1 .
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work \
  agentharbor:2.10.1 init --output hub.env
chmod 600 hub.env
```

`init` 把密钥写进文件，不打印到终端。不要提交 `hub.env`。

## 部署

使用专用 Linux VM，不要和业务资产共机。

- 公网单机：[deploy/standalone.md](deploy/standalone.md)
- 中心与节点分离：`deploy/` 下的 compose
- 可选浏览器 HTTPS 管理入口：[deploy/admin-https.md](deploy/admin-https.md)
- 操作手册（不含真实主机）：[docs/usage.md](docs/usage.md)
- 备份恢复：[docs/backup-recovery-v2.4.md](docs/backup-recovery-v2.4.md)

中心采集口是 HTTPS 9443。管理台保持 `127.0.0.1:9000`，除非另加访问门禁。SSH 诱饵默认 **2222**，不要占用宿主管理 SSH。

需要跨节点凭据链时，同一集群所有节点使用相同的 `TRAP_CORRELATION_KEY`。新注册节点可由中心派生；已有节点需手工写入。见 [docs/upgrade-2.9.md](docs/upgrade-2.9.md)。

## 证据与标签

- 事件用 UUID 去重；证据 Fernet 加密，节点密钥由中心审计密钥包装。
- 调查包 HMAC 签名，每页最多 200 条，含脱敏摘要和未验证 IOC。
- `suspected_agent` 表示跟随了会话专属回执或工具形态输入，**不是**确认的模型、人员或供应商。
- `delivery_written` 不等于“客户端已读到正文”。

```bash
./agentharbor verify-report investigation.json
```

在中心（或持有审计密钥的受控副本）上校验。不要把审计密钥交给第三方。

生产证据包、第三方源码镜像和运维主机文件**不在**本公开树。见 [docs/evidence/README.md](docs/evidence/README.md)。

## 许可

[AGPL-3.0](LICENSE)。贡献同样按 AGPL-3.0。若以网络服务方式运行修改版，必须提供完整对应源码。第三方声明见 [NOTICE](NOTICE) 与 [docs/third-party.md](docs/third-party.md)。
