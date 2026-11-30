# Go 2.0 重构与迁移

中心、节点与 CLI 已迁移到 Go 1.27.4；运行镜像使用无 shell 的非 root 基础镜像。`src/agentharbor` 保留 Python 1.2 兼容基准，不进入运行镜像。选择 Go 是为了统一中心与节点实现和交付方式；未以未测量的性能提升作为迁移依据。

| 切片 | 实现 | 验证入口 |
| --- | --- | --- |
| 协议与证据 | HTTP/MCP、SSH、Fernet v1/v2、Python 规范 JSON/HMAC、稳定节点场景 | `internal/canonical`、`internal/evidence`、`internal/fernet`、`tests/test_go_migration.py` |
| 数据与生命周期 | schema 2 → 7、节点凭据与证据密钥轮换、持久队列、审计、保留期、备份恢复 | `internal/store`、`internal/nodes`、`internal/delivery`、`internal/backup` |
| 中心与管理台 | `/api/v1` 与 `/internal/v1`，安全总览、部署节点、来源调查、降噪白名单、调查包、SSH 回放、封禁解除 | `internal/control`、`tests/test_deployment.py`、`tests/test_ui.py` |
| SSH 节点 | `golang.org/x/crypto/ssh`，自有内存文件树与命令解释，不调用宿主 shell | `internal/terminal`，真实 SSH 容器与迁移回归 |
| 内部 Agent | 默认回环网关、已注册节点身份、基线、有限状态诱饵和加密取证 | `internal/agentgateway`、`internal/agentstate`、`internal/insider`、`internal/control/agents_test.go` |
| 诱饵运营 | HTTP/内部 Agent 诱饵创建、轮换、撤销与删除；命中核查 | `internal/control/operations_test.go` |
| 通知 | 持久投递队列、独立审批令牌、目标地址限制、退避与死信、重放审批和撤回 | `internal/notify`；不默认配置外送目标 |
| 交付 | Go CLI、只读非 root 容器、Linux/macOS amd64/arm64 构建、CI 验证 | `cmd/agentharbor`、`Dockerfile`、`.github/workflows/verify.yaml` |

## 接口调用方与兼容结论

现有调用方为管理台、HTTP/SSH/MCP 节点、CLI、外部只读 API 消费者和 Python 1.2 测试基准。已有 API 路径、节点令牌、会话归属、事件去重、取证密文、调查包和审计链保持兼容。概览继续返回 `counters`、`states`、`protocols`、`timeline`、`sensors`；`classifications` 是追加字段。MCP 无参数工具继续允许省略 `arguments`，同会话收据可成功回传，跨会话收据拒绝。

CLI 由 `python -m agentharbor` 改为 `/agentharbor`，Compose 的命令和健康检查已同步。原 Python 安装与 wheel 保留为回退制品，不以 Go 命令替换旧 wheel 的入口。新增运营和内部 Agent 接口是追加能力；独立审批令牌不是通用租户或 RBAC。

2.1 的来源读取和白名单接口为追加能力；列表 API 的 `source_filter` 默认仍为 `all`，管理台默认隐藏已核实来源。白名单只改变列表显示，缺少来源绑定的留存事件继续可见；新增规则表保持 schema 7，可回退到原 2.0.1 镜像，原版本会重新显示全部来源。接口、容量和回退范围见[来源调查与处置](source-investigation.md)。会话维护流程仅在命中采样的交互验证模式中启用，回执完成态兼容说明见 [MCP 入口](mcp.md)，论文方法与工程对应见[研究对照](research-2026-11-25.md)。

数据库升级是不可直接降级的格式变化：Go 首次打开将 schema 升至 7，Python 1.2 主动拒绝该格式。迁移回归使用 Python 创建的 schema 2、旧节点令牌、Fernet v1/v2 证据、旧调查包与审计链；验证 Go 读取及签名、Go SSH 节点补传 Python 队列至 Python 中心，以及恢复升级前备份后 Python 中心可用。

## 发布、灰度和回退

1. 使用原中心执行一致备份，另存原环境文件、审计密钥、节点环境和 SSH host key；记录旧镜像 digest。备份必须位于独立受控位置。
2. 先在单个节点运行 Go HTTP/SSH 探针，沿用该节点身份和独立数据卷，确认旧中心接收、队列清空和取证可解密。保留旧镜像。
3. 停止旧中心写入，保存最终备份，再启动 Go 中心。确认 `/readyz`、审计链、旧会话取证、签名和在线心跳。
4. 逐台升级其余节点。MCP 与内部 Agent 网关分别启用；后者仅绑定回环，不在公网暴露。
5. 节点回退使用旧镜像和原节点配置；中心回退必须停止 Go 写入，独立保存升级后数据，然后恢复升级前数据库、原密钥与 Python 1.2 镜像。不能把 schema 7 文件直接交给旧中心。

当前验证范围和实际结果见 [验收记录](verification.md)。已实现的语言迁移不等于完成 HA、多租户、任意协议和完整 Bash 仿真。
