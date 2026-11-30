# AgentHarbor

[![CI](https://github.com/Coff0xc/agentharbor/actions/workflows/verify.yaml/badge.svg)](https://github.com/Coff0xc/agentharbor/actions/workflows/verify.yaml)
[![Release](https://img.shields.io/github/v/release/Coff0xc/agentharbor)](https://github.com/Coff0xc/agentharbor/releases)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-red.svg)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.27-00ADD8.svg)](go.mod)

**English: [README.md](README.md)**

AgentHarbor 是一个**蜜罐**。它对外装成一套小业务：网站、SSH 机器、可选 MCP 工具、以及假的 OpenAI 兼容 API。来访者去摸，你拿到加密证据，可以导出、可以校验。

它**不是** AI 鉴定器。有人打了 `/v1/chat/completions`，只说明有东西对诱饵发了 HTTP，不能说明那是 ChatGPT。

当前版本 **2.10.1**（schema 11）。一个 Go 二进制，distroless 镜像。`src/` 里的 Python 1.2 只作迁移对照，**不是**线上运行时。

> 只许部署在你拥有、或已有**书面授权**的主机上。[LEGAL.md](LEGAL.md) · [SECURITY.md](SECURITY.md)

## 你实际拿到什么

- **HTTP 诱饵**：场景文件、发现链，可选 `/mcp`
- **SSH 诱饵**：`golang.org/x/crypto/ssh`、内存文件系统、种植密码、命令级回放（不是逐键 TTY 录像）
- **假 OpenAI API**：`/v1/chat/completions`，哈希凭据、预算；证据不存 prompt 正文
- **低交互端口**：Redis / FTP / MySQL / SMTP，接扫段流量
- **一个中心，最多 20 台 Linux 节点**：每节点独立令牌（中心只存摘要）、加密 SQLite outbox、可选集群关联键
- **工作台**：会话、来源白名单、ATT&CK 风格标签、HMAC 签名调查包（每页 200 条）
- **部署文件**：Compose、nftables 出站、单机 provision、可选 HTTPS 管理入口

运行镜像里**没有** Python、Cowrie、Twisted、宿主 shell。

## 它不是什么

| 容易误会的说法 | 实际情况 |
| --- | --- |
| “这能判断是 ChatGPT / Claude / 某个人” | `suspected_agent` 只表示跟上了种植诱饵或工具形态输入。人和脚本同样能做到。 |
| “对方已经读到文件 / 看到回复” | `delivery_written` 表示诱饵生成并入队了证据，不证明客户端收到字节。 |
| “Cowrie / T-Pot / OpenCanary 换皮” | 不是同一类产品。没有 Elastic、没有社区 hpfeeds、不在宿主执行命令、没有 SFTP 下载蜜罐。 |
| “Compose 就是防火墙” | 管理口绑回环。出站必须靠**宿主 nftables**。专用虚拟机，禁止和业务共机。 |
| “完整 OpenSSH” | 协议够用来装成一台机器并记命令。认真做指纹就能看出来。 |
| “断线还能完整诱捕” | 中心挂了 HTTP 回 503；SSH 策略缓存很短，超时后停止正常命令。 |

## 给谁用

能拿出专用 Linux 机器做诱捕、希望 Web / SSH / 假模型 API **共用一条调查链**的人——包括“这把种植密钥后来在另一台节点上又出现了”。

要带 Elastic 的全家桶用 T-Pot。要把 SSH 代理进真实 jail 用 Cowrie proxy。AgentHarbor 走中间：有状态诱饵、加密证据、小集群。

## 结构

```mermaid
flowchart LR
    visitor[来访] --> decoy[HTTP / SSH / AI / 其它端口]
    decoy -->|HTTPS + 节点令牌 + 密封证据| hub[中心]
    decoy --> outbox[节点 SQLite outbox]
    op[运维] -->|SSH 隧道或管理 HTTPS| ui[工作台]
    ui --> hub
    hub --> db[(SQLite WAL)]
```

中心和节点不共享磁盘。节点没有管理员令牌、也没有审计密钥。采集 TLS 不开放管理 API。

## 默认端口

| 绑定 | 端口 | 用途 |
| --- | --- | --- |
| 公网 | 80 | HTTP 诱饵 |
| 公网 | 2222 | SSH 诱饵（宿主管理 SSH 留在 22） |
| 公网 | 6379 / 2121 / 3306 / 2525 | Redis / FTP / MySQL / SMTP |
| 回环 | 9000 | 工作台，只走隧道 |
| 公网 TLS | 443 / 8443 | 可选管理 HTTPS / AI 入口，见 [deploy/admin-https.md](deploy/admin-https.md) |
| 节点 → 中心 | 9443 | HTTPS 采集 |

## 环境

- 专用 Linux 虚拟机（或若干台）。Docker Engine + Compose v2
- 从源码编译才需要 Go 1.27+
- TLS 和 env 在本机生成，不要进 git

## 最短路径

```bash
git clone https://github.com/Coff0xc/agentharbor.git
cd agentharbor
go test ./...
go build -o dist/agentharbor ./cmd/agentharbor
./dist/agentharbor version
```

Linux / macOS / Windows 预编译包在 [Releases](https://github.com/Coff0xc/agentharbor/releases)。

不对外监听的合成检查：

```bash
go run ./eval/scenario-01
go run ./eval/credential-chain-demo
```

镜像和密钥文件：

```bash
docker build -t agentharbor:2.10.1 .
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work \
  agentharbor:2.10.1 init --output hub.env
chmod 600 hub.env
```

`init` 把令牌写进 `hub.env`，**不打印**。不要提交这个文件。

**真正跑起来**：专用机器看 [deploy/standalone.md](deploy/standalone.md)。中心/节点分离用 `deploy/compose.hub.yaml` 和 `deploy/compose.node.yaml`。日常命令：[docs/usage.md](docs/usage.md)。

要跨节点串种植凭据，所有节点用同一条 `TRAP_CORRELATION_KEY`。新节点可由中心派生；旧节点手工改。[docs/upgrade-2.9.md](docs/upgrade-2.9.md)

## 命令

```
agentharbor init [--output .env]
agentharbor serve control|sensor|terminal|agent|access|publicai|gateway
agentharbor scenario generate --spec FILE --output DIR
agentharbor backup DESTINATION
agentharbor restore SOURCE
agentharbor verify-report REPORT.json
agentharbor version
```

完整列表：`agentharbor help`。

调查包在**中心**（或已有审计密钥的机器）上校验。不要把审计密钥寄出去。

```bash
./agentharbor verify-report investigation.json
```

HMAC 只说明导出后没被改。不说明“这是真 AI”。

## 证据在干什么（直说）

1. 节点看到一次 HTTP 或 SSH 命令。
2. 写成 Fernet 密文。节点密钥由中心审计密钥包装。
3. 事件带 UUID，重试不会重复计数。
4. 种植凭据被再次使用时，关联键一致则 `/api/v1/events/{id}/chain` 能串起来。
5. 导出调查包：脱敏摘要、IOC **字符串**（不会真去解析 DNS）、SHA-256、HMAC。

调查包按取证材料保管，里面可能有来源 IP。

## 目录

```
cmd/agentharbor     中心 / 探针 / CLI
cmd/ah-gateway      额外网关
internal/           产品代码（不是对外 Go API）
deploy/             compose、nftables、provision
docs/               架构、协议、升级
eval/               合成场景
src/  tests/        Python 1.2 对照
third_party/        Go 依赖许可文本
```

生产证据包、运维主机文件、第三方源码镜像**不在**公开树。[docs/evidence/README.md](docs/evidence/README.md)

## 文档

| 文档 | 内容 |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | 信任边界 |
| [docs/product-capabilities.md](docs/product-capabilities.md) | 做了什么、没做什么 |
| [docs/usage.md](docs/usage.md) | 操作手册 |
| [deploy/standalone.md](deploy/standalone.md) | 单机安装 |
| [docs/mcp.md](docs/mcp.md) | MCP 诱饵 |
| [docs/public-ai-adapter.md](docs/public-ai-adapter.md) | 假 OpenAI API |
| [docs/scenario-compiler.md](docs/scenario-compiler.md) | 场景包 |
| [docs/metrics.md](docs/metrics.md) | `/metrics` 与关联链 |
| [docs/backup-recovery-v2.4.md](docs/backup-recovery-v2.4.md) | 备份恢复 |
| [docs/third-party.md](docs/third-party.md) | 许可 |
| [CHANGELOG.md](CHANGELOG.md) | 版本 |
| [SECURITY.md](SECURITY.md) | 漏洞报告 |

## 开发

```bash
make ci
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

Python 对照见 [CONTRIBUTING.md](CONTRIBUTING.md)。`RUN_CONTAINER_TESTS=1` 会拉起一次性中心和两个节点，日志在被 gitignore 的 `artifacts/`。

## 许可

[AGPL-3.0](LICENSE)。以网络服务方式运行修改版，必须提供完整对应源码。第三方声明：[NOTICE](NOTICE)。贡献：[CONTRIBUTING.md](CONTRIBUTING.md)。
