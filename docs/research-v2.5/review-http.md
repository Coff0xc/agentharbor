# HTTP passive / HEAD 独立复审

审查日期：2026-11-29。基线：`652d7b8934f887d93e763e8a264f0f10e17c2712` 加本轮共享工作树改动。先只读检查，再经主代理授权修复 HEAD 挑战记账；没有远程扫描或部署。复现使用真实本机 HTTP 服务、合成请求和临时 Go overlay，未改动既有测试以制造结果。

当前结论：下面两个复现均已在本地修复，并通过引擎和 HTTP 传感器完整 race 回归。保留修复前的现象，便于核对发现与修改依据。没有新增 schema，也没有逐请求扫描整个会话历史。

## 已复现并修复的问题

### P2：HEAD 未展示挑战，但写入 challenge_issued

- 初始位置：`internal/engine/engine.go:176-178`、`internal/sensor/http.go:147-151`。
- 条件：新会话、adaptive 策略、挑战开启、抽样 100%，只向 Persona 的 SupportPath 发 HEAD。
- 实际：HTTP 200、网络正文 0 字节；数据库 `sessions.signals` 却为 `["challenge_issued","sensitive_path"]`。
- 原因：生成 GET 对应表示与保存“已发出挑战”共用一个 `challenge` 条件；只排除 Passive，没有排除 HEAD 和 Respond=false。此问题在基线已存在，本轮 HEAD 元数据改动未覆盖。
- 影响：会话记录包含未展示的主动挑战，后续维护阶段可能显示 awaiting_receipt。不能把这一记录当成客户端已看到挑战的证据。
- 修复方向：分离响应表示和持久事实。HEAD 可以生成 GET 对应内容以计算元数据，但不能推进挑战状态；随后正常 GET 仍应发出挑战。Respond=false 不发出挑战，普通 MCP initialize/ping/list/notification 继续正常返回。
- 已实现：`renderSession` 使用独立 signal 副本生成 GET 对应表示，HEAD 不把 `challenge_issued` 写回会话；普通 Respond=false 不生成挑战。真实 HTTP 测试验证 HEAD 无正文、下一次状态仍只是 `diagnostics_requested`、随后 GET 正常发出挑战且正文长度与先前 HEAD 元数据相同。HTTP 和 SSH 引擎路径均覆盖。

复现摘要：

```text
=== RUN TestReviewHTTPHeadDoesNotIssueUnsentChallenge
HEAD transmitted no challenge body but marked challenge_issued:
status=200 body_bytes=0 session_signals=["challenge_issued","sensitive_path"]
--- FAIL
```

### P2：被动请求在恢复后提前推进业务引导文案

- 位置：`internal/engine/engine.go` 的 `session.Targets` 累积与 `responseFor` 的 maintenance 阶段选择。
- 复现：同一来源和 UA，在 paused 节点 GET `/config.json` 得到 503；同步中心并补交；恢复后 GET `/api/status`。
- 实际：返回 `maintenance.stage="configuration_reviewed"`，虽然配置正文从未在该流程发送。仅被动请求 projects/debug 也会进入对应的目标集合。
- 边界：受管诱饵的 suppressed/resolved/metadata/publication 统计没有因此增加成功数；问题是业务响应对历史进度的表述。原始请求目标应继续保留为审计事实，不能简单删除事件来修复文案。
- 已实现：阶段分别改名为 `catalog_requested`、`configuration_requested`、`diagnostics_requested`，明确来自访问尝试。HEAD 和 Passive 的原始请求目标仍保留。历史缓存响应不重写，MCP 工具映射同时兼容新旧名称。实际投放与读取结论仍需独立证据。

```text
=== RUN TestReviewHTTPPassiveRequestDoesNotAdvanceSuccessfulWorkflow
config was 503 but successful workflow advanced:
{"environment":"staging","maintenance":{"next":"<support-path>","stage":"configuration_reviewed"},"status":"ok"}
--- FAIL
```

## 已核对通过的边界

| 检查项 | 证据与结论 |
|---|---|
| 模型校验 | Passive=true 只允许 HTTP 且 Respond=false；SSH、SSHLifecycle 与主动响应组合被拒绝。 |
| 旧 canonical 兼容 | `passive,omitempty` 在 false 时不出现；旧 JSON 解码并重新 canonical 后字节相同，现有测试通过。 |
| 被动补交与幂等重放 | 保留 Passive/Respond/原密文；不补造挑战、不返回受管诱饵正文；现有错误响应被污染为旧成功正文时，重试仍强制 503。重复事件不重复增加事件、命中和投放记录。 |
| MCP 普通 Respond=false | 独立 overlay 验证 initialize/ping/tools/list 分别 200，notifications/initialized 为 202；四条事件保留且没有 challenge_issued。没有被误当作被动 503。 |
| HTTP / MCP 共享准入 | 同一来源四次合法 MCP 请求用完限额后，切到 paused HTTP 的第五次请求为 429；没有额外入队。 |
| 队列与失败计数 | 被动采集不等待 replay operation、不请求中心；阻断、大小、编码、并发、限流先拒绝；捕获失败独立计数；队列满不覆盖旧记录，queue_failures/queue_full 增加并在本机 health 可见。 |
| HEAD 与诱饵统计 | 普通 HTTP 及 SSH 虚拟 HEAD 计 metadata；配置 HEAD 不计 publication；被动 GET/HEAD 计 suppressed；重放不重复。 |
| HEAD 实际网络行为 | 现有真实 HTTP 测试通过普通、配置、404、Unicode 长正文诱饵的状态/类型/字节长度匹配与无正文；paused 错误响应也无网络正文。 |

已运行：

```text
go test ./internal/model ./internal/engine ./internal/sensor -run 'Test(Passive|HTTPPassive|HTTPHead|MCP|Managed)' -count=1 -timeout=60s
ok internal/model
ok internal/engine
ok internal/sensor
```

独立临时 overlay 的普通 MCP 与跨 HTTP 路径准入测试通过；两个修复前的失败复现如上。新增永久回归位于 `internal/engine/head_challenge_test.go` 与 `internal/sensor/head_challenge_test.go`，包括 HEAD→状态→GET、Respond=false、被动请求命名、普通 MCP、共享限流与历史阶段映射。

修复后运行：

```text
go test -race ./internal/engine ./internal/sensor -count=1 -timeout=90s
ok internal/engine 5.471s
ok internal/sensor 13.023s
git diff --check
# passed
```

全库测试由主代理执行，本报告不替其声称通过。

## 限制

Passive 请求仍受准入与容量边界约束，不能声称所有访问都无损记录；新增计数是进程计数，重启清零，磁盘队列另行持久化。已生成响应不等于客户端完整读取，HEAD 的修复只能排除明确未发送正文的情形。原始目标记录、返回表示、响应尝试和实际使用需要保持不同语义。
