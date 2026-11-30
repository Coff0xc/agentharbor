# 资源隔离、运行状态与活动聚合实现复核（2026-11-25）

本次修改将普通交互和 SSH 连接阶段的持久交付分开调度，为中心增加节点间容量隔离，并在分配内存前限制虚拟 Shell 的变量展开。管理台增加实际生效策略、集成运行状态和近 24 小时活动聚合，避免把中心默认配置、已注册能力或连接阶段数量当成节点已生效策略、实际调用或命令交互数。

本文记录当前源码、机制来源、兼容边界和已完成的局部检查。它不改变已保存的节点覆盖策略，也不会配置模型、接入 Agent、建立外送连接器或开启诱饵发现；这些能力仍由各自配置和实际观测决定。原有发现链、连接阶段及返回结果的使用说明见[功能说明](capture-completion.md)，终端语义见[终端范围](terminal.md)。

## 问题与实际实现

| 问题 | 合入的机制与源码位置 | 仍需保留的边界 |
| --- | --- | --- |
| 连接阶段积压占满普通交互的队列，单个失败记录阻塞后续交付。 | [outbox](../internal/delivery/outbox.go) 保留原 `id`、`payload`、`created`，追加通道和延期元数据。普通交互与连接阶段各有 `TRAP_SPOOL_LIMIT` 条容量；[节点运行时](../internal/sensor/runtime.go) 按 4:1 分配重放机会，每轮最多 50 次尝试，经过 1 秒后不再启动新请求。新观测先持久化，再等待可取消的交付所有权。 | 总容量上限变为配置值的两倍，应按两个通道估算磁盘。1 秒限制请求启动，在途请求仍受原 HTTP 超时约束。队列和磁盘均有限，不能承诺无限留存。 |
| 明确拒绝的旧记录持续占住队头；同步与当前交互竞争时可能丢失已完成回复。 | 中心返回 400、409、422，或本地记录、需修复的旧密文无法解析时，[重放](../internal/sensor/runtime.go) 将原记录延期 1 分钟，保留 UUID、原 payload 和密文。401、403、429、503 保持在本通道队头，其他通道继续。等待回复在入队前登记，持久删除成功后通知等待方，交付所有权取得后再次检查已完成回复。 | 延期记录没有被修复或丢弃，会继续消耗所属通道容量。格式正确但错误的证据密钥可能表现为密文无法解析；延期不等于自动完成密钥恢复。 |
| 补传失败扩大退避，影响策略和来源处置刷新。 | [Synchronize](../internal/sensor/runtime.go) 先发送心跳、校验策略与处置，再补传证据。控制刷新成功而证据失败时，后台循环保持 5 秒同步间隔，继续返回和记录交付错误。 | 网络失败、凭据失效或策略响应无效仍可触发退避；策略缓存超过既有 30 秒时限仍暂停正常命令。单个在途请求仍可延后下一轮。 |
| 内部 Agent 动作队列被拒绝时，心跳被动作重放阻塞。 | [Agent 网关](../internal/agentgateway/gateway.go) 先发送心跳，成功立即更新最近同步时间，再重放动作。503 等可重试失败继续返回错误并保留队列；本轮心跳成功时，后台循环保持 5 秒间隔。清队后补发待发送量变化的心跳。 | 待发送量非零仍使本地健康状态降级，不能用成功心跳掩盖交付失败。前置心跳失败时仍停止该轮重放。Agent 动作保留自己的单队列，400/409/422 仍按原契约转入 deadletter，未增加双通道或单记录延期；在途请求沿用 `LLMTimeout + 4s` 的客户端超时。 |
| 无认证连接持续产生阶段记录，自检连接也形成采集噪声。 | [连接准入](../internal/terminal/server.go) 在生成 `connected` 前，按来源每分钟最多接纳 `TRAP_REQUESTS_PER_MINUTE` 个连接的阶段记录；已接纳连接保留后续阶段。[terminal-health](../internal/app/run.go) 默认读取新鲜的交付与监听快照，显式 `--check-banner` 才连接访客端口。 | 阶段限流只停止该连接的阶段采集，原暂停、封禁、认证与连接上限检查仍执行。主动 banner 诊断和其他 loopback 连接仍按普通访客采集。 |
| 同一代理出口后的多个节点共用中心限流预算，某节点可耗尽连接阶段容量。 | [中心限流](../internal/control/server.go) 在鉴权前按 TCP 对端和路径提供整个节点群的入口预算，鉴权后按节点和路径分配预算，不信任转发 IP。每节点阶段上限为 `min(MaxEvents, max(MaxEvents / max(MaxNodes, 1), 3))`，与全局阶段上限在[同一写事务](../internal/store/ssh_lifecycle.go)检查；相同 UUID、相同内容的重试在容量检查前返回成功。 | 入口预算按 TCP 对端共享，单个出口仍有总限额；边缘 Nginx 原有限流继续生效。节点份额由配置的 `MaxNodes` 决定，只有一个活跃节点时也可能先达到自身份额。到容量上限返回 503 和 `Retry-After: 60`，不删除既存记录。 |
| 原始命令有输入上限，但变量可以跨语句累积，再在单条命令中大量展开。 | Go [Shell](../internal/terminal/shell.go) 和 Python [兼容实现](../src/agentharbor/shell.py) 在追加片段前检查 UTF-8 字节预算：单词元展开最多 8192 字节，一次 `Execute` 累计最多 65536 字节，含实际执行的组合语句、管道和重定向路径。环境变量单值最多 4096 字节，键和值合计最多 16384 字节，保留原 32 键上限；CWD 最多 256 字节。命令引发的环境写入共用检查，`cd` 拒绝时同时保留原 CWD 和 `PWD`。 | 展开超限返回状态 2，环境或 CWD 状态更新超限返回状态 1；拒绝的赋值保留旧值，之前已完成的语句保留原顺序语义。Python 原本不支持裸赋值，继续返回 127。该实现仍是受限仿真 Shell。 |
| 文本字段分别受限，但 JSON 转义后仍可能超出加密证据信封。 | [证据封装](../internal/evidence/evidence.go) 按序列化后的 JSON 字节控制明文不超过 10687 字节，使 Fernet 封装保持在既有 14336 字节上限内。必要时逐步裁剪最大的显示文本，在摘要附加 ` [capture text clipped]`，裁剪 stdout/stderr 时设置 `output_truncated`；复制调用方的终端对象后再处理。 | UUID、节点、协议、原输入散列、证据版本和时间等绑定字段不变。裁剪后的显示文本不能恢复原文；此裁剪不等于原命令被拒绝，不伪设 `input_rejected`。 |
| 总览只展示中心默认配置，难以判断节点覆盖、模型、Agent 和通知的真实状态。 | [runtime_status](../internal/control/runtime_status.go) 与[节点列表](../internal/nodes/registry.go) 返回节点生效策略及其来源，区分 HTTP/SSH 在线、可选 Agent 心跳、允许范围、动作、待发送量、有效 HTTP 诱饵及发现开关、连接器审批与投递。[总览](../internal/control/admin.go) 保留 `model.enabled`，增加同一配置判定的 `configured` 和进程累计成功、失败、跳过计数。 | 在线节点要求 HTTP 与 SSH 均在 90 秒内心跳，吊销节点不计在线或参与有效策略汇总。模型“已配置”不证明调用成功，Agent 心跳不证明有动作，公开发现路径不证明客户端读取，连接器存在不证明已投递。 |
| 分散记录难以看出同来源的重复访问和完全相同命令，连接阶段又容易被混入交互量。 | 新增管理员 [activity-groups 接口](../internal/control/activity.go)，在[同一读取事务](../internal/store/activity.go)分别返回来源组和重复命令组。普通事件计交互，连接阶段只贡献连接数；来源规则在分页前应用。命令指纹仅在中心验证证据的事件、节点和协议绑定后，从原输入散列派生带域分隔的 HMAC，再写入独立 `event_commands` 索引。 | 窗口按中心入库时间计算，旧命令不回填。来源组不代表同一操作者，完全相同输入不代表语义相同或 AI 身份。接口不返回原始 IP、命令、未经 HMAC 处理的输入散列或密文。 |

交付诊断继续沿用现有错误返回、日志和健康输出。[节点健康](../internal/sensor/runtime.go) 新增两个通道、延期条数、延期次数合计和状态码分布；状态码 0 表示本地记录或密文无法解析。[SSH 阶段计数](../internal/sensor/ssh_lifecycle.go) 区分准入受限与持久化失败。[中心指标](../internal/control/health.go) 保留限流计数并增加 `agentharbor_ssh_lifecycle_capacity_refusals_total`。新增日志和统计不包含来源地址、命令或凭据。

## 活动聚合的口径

`GET /api/v1/activity-groups` 仅接受管理员身份。它支持 `node_id`、`source_filter=exclude|all|only`、`limit=1..200` 和 `offset=0..10000`；省略时分别使用全部节点、`exclude`、20 和 0。这个新接口的默认来源过滤不改变原会话、告警接口省略过滤参数时的既有行为。响应包含 `window_start`、`server_time` 和分页参数，供页面说明本次窗口。

近 24 小时指 `events.created` 和 `ssh_lifecycle.created` 的中心入库时间。离线队列今天补传昨天的观测时，记录计入今天的窗口；该统计不能解释为攻击在今天首次发生。它只覆盖当前保留的记录，删除或保留期清理后会相应减少。

命令组按“来源 HMAC、命令 HMAC”聚合，次数大于 1 才返回。命令 HMAC 使用原输入的 SHA-256，匹配字节完全相同的输入，不做大小写、空白或参数规范化。中心只为升级后成功入库、通过证据校验的 SSH 命令建立索引；**旧命令不解密回填**。同一窗口内，旧事件仍可计入来源交互数，但不能补算其命令数或不同命令数。关闭正文记录的 SSH 命令仍可使用原输入散列建立新索引，无需重新保存原文。

`Observation.CommandRef` 标记为 `json:"-"`，不能由节点通过 JSON 提交，也不参与原观测的规范化重试指纹。[入库链路](../internal/control/ingest.go)派生指纹后，由[事件引擎](../internal/engine/engine.go)传入[存储事务](../internal/store/store.go)；索引以事件 ID 为外键，事件清理时级联删除。派生索引不替换或改写加密证据。

## 外部机制来源

本轮只将以下公开机制用于设计核对，使用项目既有队列、模型、限流和持久化代码独立实现；没有复制这些项目的代码、模板或静态资源，也没有引入其运行依赖。源码对照不代表运行过上游产品或完成上游与本项目的效果比较。

| 固定来源 | 对照的机制与本项目取舍 | 许可依据 |
| --- | --- | --- |
| OpenTelemetry Collector `v0.144.0`，`97f66a943c8a531254984272e399d3a7a5a64b1b`：[重试实现](https://github.com/open-telemetry/opentelemetry-collector/blob/97f66a943c8a531254984272e399d3a7a5a64b1b/exporter/exporterhelper/internal/retry_sender.go)、[exporter helper 说明](https://github.com/open-telemetry/opentelemetry-collector/blob/97f66a943c8a531254984272e399d3a7a5a64b1b/exporter/exporterhelper/README.md)。 | 对照请求 deadline、context 取消、单次请求超时、队列消费者与等待行为。本项目采用可取消的交付所有权、有界重放和独立通道；继续使用原 HTTP 客户端超时，不把 1 秒调度预算解释为所有请求必须 1 秒完成。 | [Apache-2.0](https://github.com/open-telemetry/opentelemetry-collector/blob/97f66a943c8a531254984272e399d3a7a5a64b1b/LICENSE)。 |
| Canarytokens `61f3e0c7790f08f1be09a947cb0d68e6152cde6a`：[命中历史](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/canarytokens/canarydrop.py#L283)。 | 被忽略来源仍可加入命中历史，通知资格另行判断。本项目继续保留全部已接纳证据，来源白名单只影响现有列表与新聚合的显示；没有借此新增通知聚合或改变通知资格。 | [GPLv3，附自定义澄清与例外条款](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/LICENSE)，正文另列专有产品集成的许可路径，不能简称为普通 GPLv3。 |
| OpenCanary `ece4a855587de1127d76b0d6188916908361b7cd`：[输出过滤](https://github.com/thinkst/opencanary/blob/ece4a855587de1127d76b0d6188916908361b7cd/opencanary/logger.py#L163)。 | 其忽略条件在日志输出前过滤。该行为与本项目“保留证据、按显示规则筛选”不同，因此没有移植为采集丢弃条件。 | [BSD-3-Clause](https://github.com/thinkst/opencanary/blob/ece4a855587de1127d76b0d6188916908361b7cd/LICENSE)。 |

## 调用方、兼容与回退

| 契约 | 已核对调用方 | 兼容结论与回退影响 |
| --- | --- | --- |
| outbox 表及调度 | HTTP/SSH `Runtime.Deliver`、后台同步、关停补传、健康命令、队列测试。内部 Agent 使用独立 [AgentOutbox](../internal/delivery/agent_outbox.go)，不参与此表迁移。 | 只追加列与索引，原 payload、UUID、入队时间保持。能识别生命周期观测的旧探针仍可读取记录，但会恢复单 FIFO、原总容量和旧重试行为，可能重新出现阻塞。回退时保留数据卷，配套回退探针和健康命令。 |
| `/internal/v1/heartbeat` | HTTP/SSH 节点、内部 Agent 网关、中心、测试。 | `pending` 允许上限由 100000 提高到 200000，以覆盖双通道总容量；字段形状不变。先升级中心再升级节点，旧中心可能拒绝超过其原上限的心跳。 |
| Shell / exec 回显 | Go `connectionState.execute`、Python `terminal_boot.py`、SSH 客户端、证据采集与回放、两种实现的 Shell 测试。 | 普通命令保留现有结果，新增的有限资源拒绝是可观察行为；没有持久化 Shell 状态迁移。回退节点恢复原限制，已经保存的证据保留生成时结果。 |
| 加密证据和调查导出 | 节点 capture、中心 `evidence.Open`、管理员取证接口、调查报告、`verify-report` 和测试。 | 保留 v1/v2、14336 字节密文上限、原字段、输入散列和签名格式。只缩短超出序列化预算的显示文本；旧读取方仍按原证据格式读取。 |
| `/api/v1/overview` 和节点列表 | 管理台、管理客户端、测试。 | 追加 `runtime_status`、`model.configured`、`model.skipped` 及节点策略来源和生效策略；原 `model.enabled` 保留。严格拒绝未知响应字段的外部客户端需先适配。节点使用的 `/internal/v1/policy` 响应形状保持。 |
| 活动聚合与派生索引 | 管理台新活动面板、管理员调查客户端、控制层与存储测试。 | 新接口、新可选表，中心继续使用 schema 7；原会话、告警、证据和命令计数含义不变。旧中心可忽略派生表；回退后新面板及聚合接口不可用，原证据仍在。重新升级只继续索引新入库命令，仍不回填旧命令。 |

发布时先保存中心数据库、配置、节点队列、SSH host key 和旧镜像 digest，再升级中心与一个节点，核对控制刷新、队列、真实 SSH 和调查页面后扩展。对于不识别生命周期字段的旧探针，仍必须先停止接入、完成补传并确认队列为 0，才能回退；无法排空时保留能识别这些观测的中心和探针。不要用旧快照覆盖升级后新增证据。完整版本迁移步骤沿用[连接记录说明](capture-completion.md#发布与回退)。

## 证据密钥与导出边界

本次没有实现多证据密钥共存或历史密文重加密。[证据密钥轮换](../internal/nodes/registry.go)只替换节点当前的单个封装密钥并递增版本；中心随后只用新密钥校验和解密。轮换前需停止该节点的新接入、排空待发队列，并完成必要的取证导出；需要长期保留旧密文时，应按现有取证权限保管旧密钥和对应快照。否则旧密钥生成的待发记录可能持续被拒绝或延期，已入库旧密文也不能用新密钥读取。队列延期机制保留证据，但不能替代轮换迁移。

[调查导出](../internal/investigation/investigation.go)继续使用 `agentharbor-investigation-v1`、SHA-256 和中心审计密钥的域分隔 HMAC。`verify-report` 需要**导出时原中心的审计密钥**；保管和恢复审计密钥是导出可验证性的运维前提，密钥不应作为普通报告附件分发。校验只证明导出后未被修改，不证明节点观测真实或来访者的 AI 身份。

导出包含敏感来源及受限脱敏内容；输入散列不能还原原文，SSH 证据不含登录凭据、逐键编辑或客户端收包确认，HTTP 正文不保存。IOC 仍是离线提取的未核实候选，没有 DNS 解析。`through` 只固定事件序号上限，各页摘要反映各次读取时状态；留存清理后缺失事件会明确计数，不补造记录。

## 已完成的局部检查

检查命令取自仓库 [CI](../.github/workflows/verify.yaml) 的对应工具和测试入口。以下仅记录本轮已实际完成的检查，不沿用此前版本的测试或生产验收数量。

| 范围 | 实际命令与结果 |
| --- | --- |
| Go Shell 资源预算 | `go test ./internal/terminal -run 'TestShell(Environment\|Expansion\|CD)' -count=1`：新增回归先在原实现失败，修复后通过。`go test ./internal/terminal -count=1` 和 `go vet ./internal/terminal` 通过。测试只使用有界扩展输入，没有通过耗尽内存复现。 |
| Python 兼容实现 | `uv run --locked --extra dev pytest tests/test_shell.py`：33 项通过，有一条既存 Starlette TestClient 弃用提示。`uv run --locked --extra dev ruff check src/agentharbor/shell.py tests/test_shell.py` 通过；`uv run --locked --extra dev mypy src/agentharbor` 通过，检查 20 个源文件。 |
| 中心、存储与证据 | `go test ./internal/control ./internal/store ./internal/evidence ./internal/engine ./internal/model -count=1`：五个包全部通过。覆盖活动分组与来源规则、24 小时入库窗口、管理员权限和参数、节点隔离及容量重试、JSON 转义后的证据边界等对应回归。 |
| Agent 心跳与动作 | `go test ./internal/agentgateway -count=1` 和 `go vet ./internal/agentgateway` 通过。在 Dockerfile 固定的 Go 1.27.4 Linux 工具容器中执行 `go test -race -count=1 ./internal/agentgateway` 通过。回归覆盖先发心跳、动作 503 保留队列并健康降级、恢复后上报待发送量 0、前置心跳失败早退、动作失败后保持 5 秒同步间隔。 |
| 记录拒绝与后续交付 | `go test ./internal/sensor -run TestPayloadRejectionsAreRetainedWithoutBlockingFollowingEvidence -count=20` 通过。409 用例在固定原记录的前序入队时间后验证延期保留与后续交付，避免依赖同时间戳 UUID 的排序。 |
| 修改一致性 | Shell 受影响文件格式检查和 `git diff --check` 通过；独立源码复核未发现这些实现的剩余阻断问题。 |

本节只记录上述局部检查。完整 CI、全库 Linux race、容器、浏览器和部署的实际结果统一见[验收记录](verification.md)。未进行多主机容量或诱捕效果测量，本记录不声明吞吐提升或识别率收益。
