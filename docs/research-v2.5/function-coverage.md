# 功能、部署与验证覆盖审计

审计日期：2026-11-29。代码基线：`652d7b8`。本文记录该基线，后续修复须另列验收结果，不能倒推本文发现已在生产环境解决。

范围：`internal/control`、`app`、`sensor`、`delivery`、`store`、`backup`、`nodes`、`agentgateway` 与 `deploy`；为核实证据读取及 SSH 暂停行为，交叉阅读 `investigation`、`terminal`、`decoyjournal`。没有连接云端或更改生产配置。部署状态依据仓库保存的 [v2.4.1 验收](../acceptance-v2.4.1.md) 和 [验收证据目录](../evidence/quality-v2.4.1/)，属于保存时状态，不是本次实时检查。

## 核心结论

项目已经有可运行的 HTTP/SSH 蜜罐、集中管理界面、持久投递、加密证据、AI 接口诱饵、场景生成、隔离部署和备份恢复流程。不能将它描述为只有原型，也不能称为已经全面覆盖生产要求。当前最应优先补齐的三个断点是：

1. **HTTP 采集依赖中心策略新鲜度**：冷启动或策略超过 30 秒未刷新时，先返回 503，未记录这次 HTTP 访问。持久 outbox 保护的是已经接纳的事件。
2. **保留期删除没有可验证归档前置条件**：中心已有按龄清理，但日备份与删除独立；AI 诱饵日志达到固定上限后停止接收，没有容量迁移及归档清理闭环。
3. **证据密钥轮换覆盖当前密钥**：历史密文和旧队列不能用轮换后的当前密钥打开。轮换 API/UI 已存在，这是明确提示过的功能限制，不能表述为“未实现轮换”。

## 功能矩阵

表中的“已验收”只指仓库存档；测试名称是可追溯的覆盖入口，并不表示覆盖了该能力的所有条件。

| 能力 | 已有实现与入口 | 保存的实际部署状态 | 验证与尚未覆盖的边界 |
|---|---|---|---|
| HTTP 采集与响应 | [http.go:47](../../internal/sensor/http.go#L47)，控制端 [ingest.go:26](../../internal/control/ingest.go#L26)；节点管理及策略 UI/API | standalone sensor 已启用，经过真实入口访问 | `sensor_test.go` 覆盖请求边界、暂停、阻断、限速；`tests/test_deployment.py:498` 仅短暂停中心，未覆盖超过 30 秒或离线冷启动 |
| SSH 交互和连接生命周期 | `serve terminal`；[terminal/server.go:176](../../internal/terminal/server.go#L176) 记录连接，暂停检查在其后；独立 lifecycle 表、容量与读取 API | terminal 已启用，虚拟场景、生命周期已验收 | `runtime_integration_test.go`、`ssh_lifecycle_test.go`；不采集按键和密码，不声称客户端已收到全部输出 |
| MCP 接口 | sensor 有 MCP 会话及收据实现，`sensor_test.go:303` 覆盖会话和跨会话收据 | 节点模板默认关闭；没有保存的生产启用证据 | 不应将“源码支持”计为“已在公网运行” |
| 本地 Agent 网关 | [gateway.go:259](../../internal/agentgateway/gateway.go#L259) 限 loopback，记录资源操作；Agent UI、基线与证据 API | `compose.node.yaml` 的 `internal-agent` profile 可选；standalone 生产关闭 | `gateway_test.go` 覆盖 loopback、离线固定响应、恢复和死信；不是公网任意 Agent 的通用探测器 |
| AI API 诱饵 | `serve aidecoy`，兼容接口、独立 key、模型列表、非流式/流式响应和 journal；[aidecoy.go:15](../../internal/control/aidecoy.go#L15) 只提供查看及授权证据读取 | standalone 已启用；保存的场景自测覆盖两个 key、models/chat/SSE、未知 key 拒绝 | 29 条测试事件与 10 项场景步骤通过不等于识别精度；UI 列表取最近 100 条且没有分页，分类是 `unassessed` |
| 一致业务场景 | `scenario generate`/`scenario-verify`，角色隔离、虚拟路径冲突检查和构建产物；[app/aidecoy.go:28](../../internal/app/aidecoy.go#L28) | provisioning 首次生成场景，包含 SSH 到 AI 的线索 | `aidecoy_test.go` 覆盖无效 spec、角色隔离和冲突；没有“AI 推荐 2–4 个蜜罐→图形规划→发布→节点确认”的产品流程 |
| 受管诱饵生命周期 | [operations.go:12](../../internal/control/operations.go#L12)：创建、轮换、撤销、删除、发布 CAS、命中分类；UI `app.js:859` | 已有管理流程；界面可选 agent/http | `operations_test.go`、`decoy_publications_test.go` 覆盖 CAS、幂等和首个响应；SSH 场景 bundle 是另一条 CLI 发布路径 |
| 节点身份和凭据 | [registry.go:129](../../internal/nodes/registry.go#L129) 创建独立节点；token 轮换/撤销、身份绑定、env 下载；节点 UI/API | HTTP/SSH 节点已启用；生成配置在 provisioning 中覆盖部分默认值 | `registry_test.go` 覆盖 token、容量和版本冲突；token 立即作废，不具备双 token 交接窗口 |
| 证据密钥轮换 | [registry.go:280](../../internal/nodes/registry.go#L280) 与节点 UI `app.js:427` | 有可操作入口；未见历史 keyring | 现有测试明确期望旧密钥密文不能由新密钥打开；历史读取与旧队列在轮换后受影响，详见 P1-3 |
| 全局/节点策略 | [server.go:228](../../internal/control/server.go#L228)、节点 override/reset、版本检查 | 已启用 | `registry_test.go:214`、sensor 策略测试；缓存只在内存，未实现签名配置快照的离线恢复 |
| 阻断与来源过滤 | containment API、source-rules API、过滤列表/报告；已观测会话创建规则 | 已有 UI；默认同步周期约 5 秒 | `source_rules_test.go`、`runtime_integration_test.go:241`；UI 已说明没有节点执行确认；来源过滤隐藏展示而非删除证据 |
| 持久投递和背压 | [runtime.go:356](../../internal/sensor/runtime.go#L356) 先 Put；ordinary/lifecycle 两条独立容量队列，4:1 调度、批量和时间预算；400/409/422 保留延后，429/503 持久退避 | sensor、terminal 有持久卷，生产 spool 20000 | `replay_test.go`、`outbox_test.go`、`retry_test.go` 覆盖重启、排队、公平性和损坏记录；未实现坏记录的管理端修复/导出流程 |
| Agent 投递 | [agent_outbox.go:67](../../internal/delivery/agent_outbox.go#L67) 持久化结构化 action；拒绝转死信 | 当前生产未启用，不能借 sensor 的结果声称已验证 | `gateway_test.go:200/221/261`；批次首个损坏 JSON 可阻断整批；无持久退避计划、死信容量/清理入口 |
| 证据保密与绑定 | HTTP/SSH 在节点加密，中心验证事件、节点、协议和指纹绑定；Agent 在中心 [agents.go:82](../../internal/control/agents.go#L82) 加密 | 当前部署已使用 | `ssh_lifecycle_test.go`、`agents_test.go`、证据包测试；Agent 本地 outbox 是受文件权限保护的明文结构化 action，不能称全部本地队列均加密 |
| 调查、回放与报告 | sessions、analysis、identity、evidence、report、activity-groups、events export；[server.go:217](../../internal/control/server.go#L217) | UI 和真实浏览器验收已有 | 来源身份和回放测试；回放是记录的命令与服务端输出，不是终端录屏或交付确认；activity 默认 24 小时；事件导出最多 10000 条且为元数据 |
| 审计链 | HMAC 审计、`verify-audit`、报告验证；[store.go:766](../../internal/store/store.go#L766) | 已启用并纳入备份恢复 | 审计篡改测试通过；没有独立外部检查点，不能单靠同一数据库及密钥证明尾部未被删减或旧备份未被替换 |
| 通知与审批 | connector CRUD、批准/撤销、投递重放、撤回及独立审批人；`operations.go:20` | 功能存在；当前公网隔离阻断新出站，没有新外部通知连接的验收 | 连接器测试证明实现，不代表当前拓扑能发外部 webhook；如需启用，应使用专用受限发送器 |
| 健康、容量和指标 | `/healthz`、`/readyz`、认证 metrics、各队列计数、中心容量和终端指标；[health.go:32](../../internal/control/health.go#L32) | 5 分钟健康脚本、journal 80% 阈值、备份新鲜度、TLS 检查 | ready 仅数据库和磁盘门槛，不等于还能接纳事件；场景/key 到期、所有入口拒收数与逐节点配置版本未形成监控 |
| 保留与 AI journal 容量 | [store.go:795](../../internal/store/store.go#L795) 定期按龄删除；默认保留 7 天；AI journal 固定 100000 且满后拒绝新事件 | 已设置中心普通/SSH 各 500000 上限；AI 80% 告警 | 有 retention 和容量测试；没有经验证归档后删除的联动，没有 AI journal 在线扩容或归档分段 |
| 备份与恢复 | CLI `backup/restore/ai-backup/ai-verify/outbox-verify/scenario-verify`；[backup/restore.go:77](../../internal/backup/restore.go#L77) 校验 schema、空目标和审计 | 每日四库备份，已有异机留存 51 文件及恢复校验证据 | SQLite WAL 快照、清单、错误 key 和 schema 迁移测试；保存的恢复样本两队列均为空、加密待投递 0，`key_pairing:not_tested`；没有生产切换演练 |
| 部署与隔离 | standalone control/sensor/terminal/aidecoy、入口代理、host firewall/nft、持久卷；另有 hub/node 拓扑 | 保存证据七服务健康、78 项隔离检查 | standalone 使用共享 bridge，不能称逐服务微隔离；当前备份发现四库，不包含未启用的可选 Agent state/outbox |

## 可复现缺口和最小改进

### P1-1：暂停/过期策略仍丢失 HTTP 访问观测

- 代码：[runtime.go:35](../../internal/sensor/runtime.go#L35) 30 秒策略新鲜度；初始 paused；[http.go:47](../../internal/sensor/http.go#L47) 在 Capture/Put 之前返回 503。
- 复现：节点正常同步后停止控制中心，等待超过 30 秒，访问 HTTP，再恢复中心；该请求不在普通 outbox 中，也不能在中心补送。冷启动时中心不可达同样发生。
- UI [index.html:99](../../internal/control/web/index.html#L99) 宣称“端点返回暂时不可用，保留访问观测”，与 HTTP 行为不符。SSH connected/closed 在暂停拒绝前后仍记录，不能把该发现概括成所有入口完全停止采集。
- 最小改进：把被动访问记账与交互授权分离。暂停/策略过期仍记录有界、加密、可重放的访问观测；交互响应继续按明确模式限制。离线策略恢复另设版本、有效期和安全默认值。
- 验收：超过 30 秒中心故障、离线冷启动、显式暂停、队列满、重启与恢复各做一次；核对请求、唯一事件、队列和最终存储，不只看返回码。

### P1-2：保留期清理缺少可验证归档闭环

- 代码：[server.go:335](../../internal/control/server.go#L335) 每分钟维护；[store.go:795](../../internal/store/store.go#L795) 删除过期普通、Agent、SSH 事件，记录删除计数。日备份不参与该事务条件。
- 复现：插入超过 retention 的事件，未创建备份或归档直接调用 Prune，事件被删除。AI journal 使用相同固定容量重新打开，改容量会失败，满后不能继续写入。
- 最小改进：明确“允许按保留期删除”与“必须归档后删除”两种策略。后者使用分段归档、校验清单、落盘确认后清理；先提供容量预测与停止接纳告警，不通过静默覆盖旧证据解决容量。
- 验收：归档失败不删除、重试幂等、断电恢复、归档恢复后记录/密钥可配对；涵盖中心和 AI journal，分别测满载行为。

### P1-3：证据密钥轮换不能兼顾历史读取和旧队列

- 代码：[registry.go:311](../../internal/nodes/registry.go#L311) 直接覆盖当前 wrapped key；普通调查 [investigation.go:398](../../internal/investigation/investigation.go#L398)、SSH [ssh_lifecycle.go:51](../../internal/control/ssh_lifecycle.go#L51)、Agent [agents.go:294](../../internal/control/agents.go#L294) 均用当前 key。
- 复现：写入加密事件并保留一个旧 key outbox 项；调用 evidence-key rotation 后读取旧事件或发送该 outbox 项。旧密文打不开，旧投递被 `invalid_evidence` 拒绝后反复保留延后。
- UI 的实际提醒是“既有密文不会用新密钥改写，轮换前请确认已完成取证留存”，不是“清空队列”。因此这是公开限制，仍需从产品生命周期上修复。
- 最小改进：仅持久化加密 wrapped 历史 key，增加有界 keyring；当前 key 用于新加密，历史 key 用于旧队列验证与历史证据读取。达到上限应拒绝轮换并说明原因，不得自动淘汰仍有证据依赖的 key。明确旧 schema 迁移与备份恢复兼容。
- 验收：HTTP、SSH command、SSH lifecycle、Agent 均覆盖轮换前读取、轮换后旧队列、跨节点拒绝、重启、并发版本冲突、keyring 上限、旧 schema 恢复和带历史 key 的备份恢复。

### P2：运维与产品化边界

| 问题 | 具体边界 | 最小改进和验收 |
|---|---|---|
| Agent 坏记录阻断批次 | [agent_outbox.go:102](../../internal/delivery/agent_outbox.go#L102) 解码失败退出整批；Reject 写死信但没有容量/清理 | 隔离单条损坏项、保留原始可审计错误，继续后续项；持久化退避；受限死信管理。验证重启后继续、公平性和上限 |
| 场景发布生命周期不完整 | [provision-production.py:96](../../deploy/provision-production.py#L96) 只在文件不存在时生成，90 天到期；publication 也仅缺失时协调 | 增加到期检查、revision、重新生成/发布与节点确认；首先用 CLI 完成可验证流程，再接 UI |
| 健康可能绿灯但拒收 | `/readyz` 不检查证据容量；AI health 有 80% 阈值，但全部拒收路径没有持久计数 | 区分存活、可接纳、积压、到期、备份状态；满中心、满 spool、到期 key 做故障注入 |
| 备份包边界 | 当前四库拓扑适用；整包含密钥，依赖 0700/0600；没有自动异机留存和生产接管 | 先输出显式拓扑清单与未覆盖项；包级加密/受控异机留存；带非空队列和历史 key 做恢复，单独演练服务切换 |
| AI 识别缺少对照评测 | 现有 overview 直写 `unassessed`，正常测试命中不能给 AI/人类精度 | 保持“观察到接口使用/探针命中”与“AI 归因”分离；建立人类、脚本、扫描器、已知 Agent 对照及未知类 |
| 统一编排尚缺产品流程 | 管理诱饵和 scenario CLI 均存在，但没有完整业务图、2–4 蜜罐推荐、跨节点 revision rollout 和路径验收 | 以现有 spec 和 CLI 为基础做最小业务图/校验结果，不先重写采集内核 |

## 本次实际运行的验证

执行：

```text
go test -cover ./internal/control ./internal/app ./internal/sensor ./internal/delivery ./internal/store ./internal/backup ./internal/nodes ./internal/agentgateway
```

全部通过。各包自己的测试二进制所得 statement coverage：

| 包 | 覆盖率 |
|---|---:|
| control | 55.7% |
| app | 56.5% |
| sensor | 77.0% |
| delivery | 49.1% |
| store | 45.4% |
| backup | 61.7% |
| nodes | 69.3% |
| agentgateway | 63.1% |

这不是跨包聚合覆盖率、分支覆盖率或端到端证明。此次没有重跑公网、Docker、多浏览器全矩阵或压力测试。已有 v2.4.1 记录的 `102 passed / 16 skipped` 包含 2 个 Docker 和 14 个浏览器跳过项；另有真实单机 Edge 验收，不能用后者替代前者的完整矩阵。

下一轮最小验收应优先证明上述三个 P1 故障闭环，再做稳定性和识别效果实验。各项结论应保留样本数量、故障时间、恢复步骤、证据路径与未测条件，避免把“有代码”“测试通过”“保存过生产验收”写成同一种状态。
