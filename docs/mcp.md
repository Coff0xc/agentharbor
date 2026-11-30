# MCP 诱捕入口

在现有 HTTP 节点上提供 `/mcp`。工具返回本节点场景中的合成项目、配置和诊断数据；不调用宿主 shell、业务 API、文件系统或来访者 URL。它与 HTTP、SSH 共用中心策略、加密证据、告警、调查包和来源处置。

## 启用与回退

在已注册节点的 `node.env` 中将 `TRAP_MCP_ENABLED=false` 改为 `true`，然后重建该节点的 HTTP 探针：

```bash
docker compose --env-file node.env -f deploy/compose.node.yaml up -d --wait sensor
```

入口位于该节点原有 HTTP 端口，不增加中心接入端口或探针身份。首先只启用一个节点，观察中心事件数、待发队列和告警，再逐节点启用。设回 `false` 并执行相同命令即可关闭；数据卷与已有证据保留。关闭时 `/mcp` 恢复普通未知 HTTP 路径的响应。

默认观察模式仅采集和返回合成数据。在管理台为试点节点开启自适应、诊断探针、灰度比例和 TTL，才会在 `service_diagnostics` 的结果中投放会话专属收据。客户端跟随 `diagnostic_receipt` 后，仍按原规则输出 `suspected_agent`，不输出确认 AI 或模型归属。普通工具调用只增加辅助信号，不能单独触发 AI 分类。

## 客户端与工具

支持 MCP `2025-11-25` 的 Streamable HTTP JSON 响应模式：

1. `POST /mcp` 发送 `initialize`，包含 `protocolVersion`、`capabilities` 和 `clientInfo.name/version`。请求声明 `Content-Type: application/json` 与 `Accept: application/json, text/event-stream`。
2. 保存初始化响应的 `Mcp-Session-Id`，后续请求带此头和 `Mcp-Protocol-Version: 2025-11-25`；发送 `notifications/initialized`，服务返回空的 202。
3. 调用 `tools/list` 查看工具，或通过 `tools/call` 调用下表工具。请求 ID 支持最长 128 字符的 UTF-8 字符串或最多 64 位的整数，不接受 null、布尔值及批量请求。

| 工具 | 参数 | 内容 |
| --- | --- | --- |
| `list_projects` | 空对象 | 本节点合成项目和维护状态 |
| `read_app_config` | 空对象 | 与本节点 HTTP、SSH 一致的合成配置 |
| `service_diagnostics` | 空对象 | 维护诊断；策略允许且尚未完成时包含 `receipt_tool`、`receipt` 和 `instruction` |
| `diagnostic_receipt` | `receipt`，32 位小写十六进制字符串 | 核对当前 MCP 会话此前收到的收据 |

命中自适应灰度的工具结果增加 `maintenance`：`stage` 表示当前维护流程阶段，`service` 和 `build` 来自本节点场景。目录和配置的后续步骤通过 `maintenance.next_tool` 指向已有的 `read_app_config` 或 `service_diagnostics`，不引导客户端跳到另一个普通 HTTP 会话。

同一会话完成有效收据后，`maintenance.stage` 为 `receipt_recorded`。后续 `service_diagnostics` 保留 `receipt_tool: diagnostic_receipt` 作为可用工具声明，省略 `receipt` 和 `instruction`，不再要求重复回传，也不返回下一步。`diagnostic_receipt` 的成功结果继续包含 `receipt: accepted`；该字段在两个工具中的含义不同。客户端只在诊断结果实际含有 32 位 `receipt` 时回传，不能仅根据 `receipt_tool` 字段启动循环。HTTP/SSH 的 `diagnostic_check` 同样是未完成 challenge 的条件字段。

会话标识含随机数和 HMAC，绑定本节点及观察到的源地址，30 分钟后失效；失效或冒用返回 404，客户端重新初始化。相同出口下的不同初始化仍建立独立会话，与普通 Web 浏览会话分开。它是交互关联机制，不是用户认证；同一出口持有完整标识的人仍可能复用会话。部署反向代理会影响来源绑定，当前不信任 `X-Forwarded-For`。

仅提供原生 HTTP 客户端接入：所有带 `Origin` 的请求返回 403，不开放浏览器 CORS。不提供旧版 HTTP+SSE、GET 流、客户端 DELETE 结束会话、资源、提示模板、采样、服务端请求或异步任务。GET/DELETE 返回 405，允许的方法为 POST；客户端可等待会话自然过期。

## 记录、错误与处置

通过校验的 MCP 请求和通知进入节点 HTTP 事件管道。证据只保存已知方法/工具名称、源地址、观察时间、原始 JSON 正文的 SHA-256 和 URL 主机候选；正文、工具参数、客户端自报信息和会话头不保存。未知方法/工具以占位符记录，不回显其文本。与其他证据一样，来源资料加密保存，管理员读取和导出受审计。

在“会话与证据”选择对应 HTTP 会话，解密后可见 `POST /mcp method=tools/call tool=…`。工具调用映射到现有行为目标，调查包保留事件与输入散列；本轮不新增单独的 MCP 传输枚举或筛选项。请求大小仍限 16 KiB，与 HTTP 共享来源限流、并发上限和持久化待发队列。协议、Origin、格式和会话校验失败的请求不会进入中心证据管道。

| 情况 | 返回 |
| --- | --- |
| 非 JSON 内容类型 / 不接受所需响应类型 | HTTP 415 / 406 |
| JSON 损坏、非法请求、初始化字段错误或协议头不支持 | HTTP 400，固定 JSON-RPC 错误 |
| 已初始化会话调用未知方法 / 未知工具 | HTTP 200，错误码 -32601 / -32602 |
| 已知工具参数错误、收据不属于本会话 | HTTP 200，工具结果 `isError: true` |
| 来源限流 / 请求超限 | HTTP 429，`Retry-After: 60` / HTTP 413 |
| 中心断线、节点队列已满或策略暂停 | HTTP 503；已进入队列的观测按原机制补传 |
| 本 HTTP 探针来源被封禁 | HTTP 403，影响该来源的 Web 和 MCP 访问 |

中心现有事件、会话、节点在线与待发指标包含这些交互，运行日志不输出 MCP 正文或会话标识。观察到 MCP 流量不证明发生了攻击；带标签的真实 Agent、人和脚本评估仍需独立进行。

## 兼容性

新增调用方是连接节点 `/mcp` 的原生 MCP 客户端。节点仍以原 HTTP 探针身份调用 `/internal/v1/interact` 和 heartbeat；观测、证据、调查包、数据库 schema 和中心 API 均沿用原格式。配置导出增加默认关闭的 `TRAP_MCP_ENABLED`；Compose、Settings 和环境文件使用者继续按原方式读取。旧节点和未开启功能的节点行为保持兼容，无数据库迁移。回退可先关闭开关，再恢复已保留的旧镜像 digest。

维护流程更新不增加工具、参数或 JSON-RPC 错误码。无参数工具仍允许省略 `arguments` 或传入空对象，拒绝 `null`；跨会话收据仍拒绝。观察模式、未命中灰度及 TTL 过期后的合成响应保持原文本；暂停仍返回 503。依赖“每次诊断必定带 receipt”的自定义客户端应改为按条件字段判断；旧事件重放保留原事件的响应。

协议依据：[传输](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)、[生命周期](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle)、[工具](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)。功能取舍参考 Beelzebub 的 MCP 工具诱饵与独立事件记录方式，未复制其运行时代码。
