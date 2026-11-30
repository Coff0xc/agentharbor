# 2.5.0 调研、强化与生产验收

2026-11-29（America/Los_Angeles）完成 3 组并行研究/实现、交叉复审、本地验证、Linux 制品测试、候选迁移验证和公网单机升级。运行代码提交 `3b70ec4`，生产目录 `/opt/agentharbor/releases/2.5.0-3b70ec4`；当前 CLI 实测 `agentharbor 2.5.0`，7 个容器均 healthy。

功能与缺口见 [综合评估](research-v2.5/assessment.md)、[21 项能力矩阵](research-v2.5/function-coverage.md)，具体变更见 [发布说明](release-v2.5.md)。本轮没有把检测器未命中当作不可识别证明，也没有把自测流量当作 AI 攻击样本。

## 固定制品与研究范围

- 源码包包含 282 个 Git 跟踪文件、583437 字节，SHA-256 `36c97bbc2cd1b77adaccd8664c3fd6bd23c0406462fdebca5e15dac102d1f5cd`。不包含 `.local`、密钥、数据库和 `docs/evidence` 原文附件。
- 生产应用镜像固定为 `sha256:db58f221e06d72f08a5437e6c0799b7547623b8d1b3c542824b785f8a1fa5437`。control、sensor、terminal、aidecoy 和外层访问门禁使用该 ID；两个既有代理镜像沿用。
- 两组外部研究覆盖 21 个不同 GitHub 仓库；本机取得 123 份固定提交原文、6 份官方文本并核对哈希。许可和本机缓存边界见 [证据说明](evidence/research-v2.5/README.md)。未运行外部检测脚本、未扫描第三方、未安装压测全部产品。
- 研究给出的具体机制已转为本仓库独立实现：被动留证、有界历史 keyring、PTY/HEAD 一致性、凭据状态与部署确认分层。没有将第三方探测签名合入运行代码。

## 实际验证

| 范围 | 结果与证据 |
|---|---|
| Go 本地 | 完整 `go test -race ./...`、vet、Staticcheck、deadcode、模块与格式检查通过；govulncheck 未发现已知可达漏洞。`-coverpkg=./...` 跨包语句覆盖率 74.2%，不是分支或端到端覆盖率。见 [验证清单](evidence/research-v2.5/local-validation.json)。 |
| Python 与运维 | 锁定 Python 兼容基线：102 项 pytest 通过、16 项跳过（2 个 Docker、14 个浏览器），Ruff/mypy 通过；27 项运维脚本、12 项隔离门禁自测、9 项健康自测、5 项 Node UI 回归通过。依赖保留一条 Starlette/httpx 弃用提示。 |
| Linux 实际制品 | 在云端 build 镜像中禁网络运行全包 `go test ./...` 通过，再构建最终镜像；平台/条件用例按条件跳过，包括 Windows 专用及未配置旧二进制的降级用例。后者在本地另行实际验证，见下一行；[Linux 日志](evidence/research-v2.5/acceptance/linux-tests.txt)。 |
| 旧版本拒绝降级 | 从 `bc43441` 构建真实 schema 7 程序，`TestSourceRulesLegacyReleaseRefusesKeyringSchema` 实际运行通过，未跳过。 |
| 候选迁移 | 对已校验旧版备份，在独立私有目录使用候选镜像 restore 7→8、verify-audit、双 outbox 配置 keyring 校验、AI 全量解密及 scenario 校验。旧表计数不变，只新增空历史 key 表，原备份与输入哈希不变；[迁移记录](evidence/research-v2.5/acceptance/migration-check.json)。 |
| 数据与配置保留 | 继续使用原数据卷；hub/node/AI/access 配置、场景、发布映射、SSH host key 的前后哈希一致。中心/AI 库 quick_check 为 ok，检查表计数未下降；[升级前](evidence/research-v2.5/acceptance/before-public.json)、[升级后](evidence/research-v2.5/acceptance/after-public.json)。 |
| 生产隔离 | 78 项通过：运行身份、只读、资源限制、两桥网络、DNS、IPv4/IPv6/元数据/宿主/跨桥出口；[隔离记录](evidence/research-v2.5/acceptance/isolation.json)。 |
| 公网协议 | 首页、受管诱饵和 404 的 HEAD/GET 状态、类型、长度匹配且 HEAD 无正文；真实 SSH PTY 尺寸调整、CRLF 和 Persona 端口通过；[协议记录](evidence/research-v2.5/acceptance/protocol-smoke.json)。 |
| 诱饵路径与存储 | SSH/Web 取得各自配置和独立 key，models、JSON、SSE、未知 key 401 共 10 步通过；4 个推理响应全部找到持久化事件。journal 从 29 增到 35，新增 6 条是本轮自测流量；[场景](evidence/research-v2.5/acceptance/scenario.json)、[关联](evidence/research-v2.5/acceptance/event-correlation.json)。 |
| 管理 UI | 实际无头 Edge 验证系统 TLS、外层登录、内层令牌、AI 面板、授权证据读取、代理后真实客户端、切换/退出清除及无 JS 错误；并目视核对新增凭据/投放状态。截图只留私有目录；[结果](evidence/research-v2.5/acceptance/management.json)。 |
| 健康 | 七容器、磁盘、备份新鲜度、journal 容量、443/8443 TLS 均通过；两投放凭据有效覆盖。见 [上线前覆盖检查](evidence/research-v2.5/acceptance/readiness.json)、[上线后健康](evidence/research-v2.5/acceptance/health.json)。 |

## 备份、恢复和回退边界

升级前备份 `20261129T110503Z-7e1abfe3` 已用旧镜像完成独立恢复验证，归档复制至本机并核对 SHA-256。之后才执行候选镜像的独立迁移检查，最后按中心先于节点的顺序发布。见 [升级前检查点](evidence/research-v2.5/acceptance/pre-checkpoint.json)、[恢复结果](evidence/research-v2.5/acceptance/pre-restore.json)。

升级后备份 `20261129T112817Z-064f050f` 使用 2.5.0 镜像完成独立恢复，包含四库、配置、场景、密钥及 SSH host key。备份包和应用镜像已复制至本机 `.local/production`；两份归档、manifest、51 个备份文件全部哈希匹配。见 [升级后检查点](evidence/research-v2.5/acceptance/post-checkpoint.json)、[恢复结果](evidence/research-v2.5/acceptance/post-restore.json)、[本机留存校验](evidence/research-v2.5/acceptance/offhost-verification.json)。

真实备份的两个 outbox 均为空，报告准确保留 `key_pairing: not_tested`。候选检查仍校验配置 key 属于节点 keyring，但不能因此宣称读取过实际旧队列密文；非空旧 key 队列、历史证据、坏 keyring、跨节点及事件绑定由合成回归测试验证。没有在生产轮换 key 做试验，也未声称全面解密了真实中心的全部历史证据。

schema 8 不能直接切换旧镜像读取。回退必须先保留升级后状态，再在独立目录/卷恢复升级前备份与对应镜像。provision 中断可能留下混合镜像；标准备份器要求四服务运行且镜像一致，不能假设它能直接备份该中间状态。此次部署完整成功，没有触发这一路径；完整灾难接管和镜像重新加载仍未演练。

## 剩余工作

管理 SSH 22、SSH 蜜罐 2222、HTTP 80、管理 HTTPS 443、AI API 8443。原凭据、场景、每日备份和健康任务继续使用。本轮没有重启宿主、执行长时间容量压力实验、完整双节点 Docker/浏览器矩阵或远端 GitHub Actions；实际单机验收不替代这些测试。

下一轮优先建设可验证归档与容量迁移、完整离线交互、场景 desired/applied 生命周期，再做可信自测与通知聚合、普通服务对照和人类/脚本/扫描器/已知 Agent 盲测。当前仍是有界业务仿真蜜罐，没有已校准的 AI 身份判定准确率。
