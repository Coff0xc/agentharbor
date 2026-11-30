# 指标字典（阶段 0 交付）

生成日期：2026-11-30。依据：本轮阅读并修改的 Go 源码与 `go test ./...`（go1.27.4 windows/amd64，退出码 0）。
本文件只描述**代码现在怎么写、分母是什么**。任何生产读数必须另行标注时间与来源；本文件不提供生产数字。

## 1. 诱饵命中（`internal/store/decoys.go`）

| 字段 | 真实含义 | 分母 | 不能拿来做结论 |
|---|---|---|---|
| `hits` | `/lures/<id>` 被访问的次数，含旧代、撤销后、删除后 | 无分母，是计数 | 不等于被读取，不等于有人看过正文 |
| `resolved_hits` | 命中时内容成功生成并返回 200 的次数 | `hits` 的子集 | **不证明送达**；现在另有 `delivery_state` |
| `metadata_hits` | HEAD 请求命中的次数 | `hits` 的子集 | 不证明读到正文 |
| `unavailable_hits` | 命中但诱饵不可用 | `hits` 的子集 | — |
| `suppressed_hits` | 命中但策略暂停，返回 503 | `hits` 的子集 | — |
| `unknown_outcome_hits` | 命中但无 outcome 记录（含历史数据） | `hits` 的子集 | 不能当作失败 |
| `delivery_generated` | 内容已生成（`delivery_state=generated`） | 有 outcome 的命中 | 生成≠写入网卡 |
| `delivery_written` | 传感器写响应字节无错误（`write_succeeded`） | 有 outcome 的命中 | **写入成功≠客户端读取**；控制面不可达时回执会丢 |
| `discovery_links` | 生成的发现链引用数 | 计数 | 不等于被点击 |
| `benign_hits` / `malicious_hits` / `unknown_hits` | 人工分类结果 | 全部 `hits` | 未分类占多数时不能算比例 |
| `classified_hits` | `benign_hits + malicious_hits` | — | — |
| `normal_touch_ratio` | `benign_hits / classified_hits` | **只**在已人工分类的命中间 | **不是** false-positive rate；FP/(FP+TN) 需要同来源的“未命中访问”做分母，本库不保留 |

`normal_touch_ratio` 原名 `false_positive_rate`，2026-11-30 改名。改名原因：旧名会被读成“全部访问里的误报率”，但代码分母只有已分类命中。

### 真正的 FP/(FP+TN) 需要什么

1. 同一时间窗内所有访问（含未命中诱饵的访问）作为总体；
2. 对总体抽样并人工判定“正常/恶意”；
3. FP = 正常访问被判为命中事件的那部分。

第 1 步当前无法从 `decoys` 表得到，因为未命中访问只存在于 `events`，且没有与诱饵命中做同一总体抽样。因此现阶段只能报 `normal_touch_ratio`，不能报误报率。

## 2. 送达状态机（`decoy_hit_outcomes.delivery_state`）

| 状态 | 写入者 | 含义 |
|---|---|---|
| `generated` | 中心引擎（`engine.go`） | 内容生成成功 |
| `write_attempted` | 预留，当前无写入者 | 写入开始 |
| `write_succeeded` | 节点（`/internal/v1/delivery`） | 节点写完响应字节且无错误 |
| `unknown` | 默认 / 旧数据 | 无法证明 |

单向：只允许 `generated → write_attempted → write_succeeded`，不允许回退或重复计数。节点只能上报自己节点名下命中的事件。回执是尽力而为：控制面不可用时丢失，不影响响应。

## 3. 会话与关联（`sessions`）

| 字段 | 含义 | 边界 |
|---|---|---|
| `session_key` | 节点计算的会话键 | 见下 |
| `correlation_key` | 主关联键：`HMAC(TRAP_CORRELATION_KEY, "credential:<id>")` 前 32 位 | 为空表示没有 token 链；不会用 IP 伪造 |
| `peer_ref` | 来源 IP 的 HMAC | 辅助信号 |
| `steps` / `score` | 会话内事件数 / 规则分 | 分不是校准概率 |
| `unattributed_login` 信号 | 登录成功但未匹配任何种植凭据 | 不是“陌生人”身份，只表示没有 token 归因 |

HTTP 采集点：`internal/sensor/http.go`。命中种植凭据时写 `correlation_key`；否则留空。
SSH：`internal/terminal/session.go` 登录成功且命中种植凭据时写同一键。
Lure（Redis/FTP/SMTP）：`internal/lureproto/server.go` 命中时写同一键。

### 关联键的密钥来源（阶段 1 补）

- 密钥是 `TRAP_CORRELATION_KEY`，由中心在注册节点时写入 `node.env`，值来自中心 wrapping 密钥的派生（`HMAC(wrapping, "correlation-v1")`），因此**跨节点一致、重启稳定**。
- 节点侧若未配置，退回 per-node `TRAP_PRIVACY_KEY`：单节点可用，**多节点会断链**，这是兼容旧配置的降级路径，不是推荐配置。
- `key_scheme=per_node_fallback` 的链不保证跨节点：事件里会显式记录该值，`/chain` 会返回 `complete=false` 与 warning。
- **轮换边界**：更换中心 wrapping 密钥（或手工改 `TRAP_CORRELATION_KEY`）后，新事件与旧 `correlation_key` 不再相等，**旧链会断开**，历史事件仍按原键可查，但不会自动并入新链。轮换需要显式迁移或接受断链。

**已知边界**：NAT 后的多个操作者共享 `peer_ref`；同一 Agent 的多个工具可能拆到不同 `session_key`。`correlation_key` 只能解决“同一 token 的跨请求关联”，不能解决“同一人”的识别。

## 4. 队列与节点（`delivery.QueueStats`、sensor health）

| 指标 | 含义 | 不能拿来做结论 |
|---|---|---|
| `ordinary` / `lifecycle` | 两个 lane 的待发数 | 不等于未采集 |
| `deferred` / `deferred_by_status` | 被拒 payload/背压的记录数 | 400/409/422 是 payload 问题，429/503 是背压 |
| `retry_attempts` | 重试次数合计 | — |
| `lane_retries` | 当前阻塞 lane 的 head 状态 | — |
| `HTTPPassiveQueued` | 离线被动留证入队数 | — |
| `HTTPPassiveQueueFull` | 入队失败（容量满） | — |
| `inflight` / `connections` | 活动请求/连接 | 秒级快照，不是累计人数 |

## 5. 不能用于结论的指标（汇总）

- `resolved_hits`、`delivery_written`：不证明客户端读取或理解。
- `normal_touch_ratio`：不是误报率。
- `score`：固定权重和，不是概率。
- `coverage`、`hits` 增长：不能推断“诱捕效果提升”，除非有同窗口对照。
- 任何“AI 占比”：当前无对照评测集，未测。

## 6. 回溯查询

`GET /api/v1/events/{event_id}/chain`（管理员）与 `store.TraceByEvent` 返回：根事件、`correlation_key`、`credential_id/placement_id`、按 `created` 排序的全部同键事件、涉及的协议集合，以及固定的边界说明。没有键的事件只返回自身，不会借用别人的链。

演示数据：`eval/credential-chain-demo.json`（合成数据，非公网实测），命令 `go run ./eval/credential-chain-demo`。
