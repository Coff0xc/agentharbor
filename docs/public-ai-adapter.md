# 公开 AI 诱饵适配器（阶段 2）

生成日期：2026-11-30。代码：`internal/publicai`。测试：`go test ./internal/publicai`（go1.27.4 windows/amd64，退出码 0）。

## 红线（不可配置）

1. **不转发**：适配器没有上游 URL、没有 API key、没有模型客户端。合成响应是唯一代码路径。删除或修改此行为属于改产品边界，不是调参。
2. **不碰旧网关**：`internal/agentgateway` 仍只接受 loopback；公开入口是独立进程 `serve publicai`。
3. **不落内容**：只保留协议路径、认证类别、模型名、消息数量、token 估算、credential/placement、关联键。消息正文与工具参数不写入摘要或证据。
4. 未识别 key 返回合成响应但仍记录 `unknown_key`，不做“错误密钥就拒绝”的显式告警，避免帮助探测者区分实现。

## 端点与响应形态

| 端点 | 方法 | 行为 |
|---|---|---|
| `/v1/models` | GET | 返回配置的单一模型；每 IP 每分钟独立限额 |
| `/v1/chat/completions` | POST | 合成补全；`stream=true` 返回 SSE chunk 与 `[DONE]` |
| `/v1/responses` | POST | 合成 `response` 对象，结构与 OpenAI Responses 基础字段一致 |

响应元数据：`id` 前缀为 `chatcmpl-` / `resp_`，`created` 为当前时间，`model` 为场景模型名，`usage` 的 prompt/completion/total 三个数自洽。答案从固定语义池按请求哈希选择，同一请求稳定，不包含 system 文本、密钥或内部标识。

## 预算（默认值，可配置）

| 维度 | 默认 | 超限行为 |
|---|---|---|
| 单 key 每日调用 | 2000 | 429 `insufficient_quota` + `Retry-After: 3600` |
| 单 key 每日 token | 2,000,000 | 同上 |
| 单 IP 每日调用 | 5000 | 同上 |
| 单 IP 每日 token | 5,000,000 | 同上 |
| 单 IP 每分钟请求 | 120 | 429 `rate_limit_exceeded` |
| `/v1/models` 每 IP 每分钟 | 20 | 429，并记录 `model_enumeration` 事件 |
| 并发 | 32 | 429 `rate_limit_exceeded` |
| 请求体 | 512 KiB | 413 `invalid_request_error` |

预算在进程内按 UTC 日切分；重启后重置。这是**防滥用**，不是计费。

## 攻击者视角的探测成本

以下为代码可推出的结论，不是公网实测：

- 探测“是否蜜罐”最便宜的方式是看响应头与错误体。适配器不发送 `Server` 以外的内部标识，错误体只用 OpenAI 风格四字段。
- 枚举 key 空间需要真实请求；每次尝试都会进入证据链，且 `/v1/models` 有独立低限额，批量枚举会在 20 次/分钟处被 429 并留下 `model_enumeration` 事件。
- 超长上下文在 512 KiB 处被拒，且只记录 `body_too_large`，不保存内容；攻击者不能靠“塞大 payload 看回显”提取系统信息。
- 注入 prompt 的响应与普通请求同池，不含 system 文本；但“响应不泄漏”只证明适配器没有回显，不证明攻击者相信这是真实模型。
- 若攻击者把 key 拿到官方域名（`api.openai.com`）使用，本产品**看不到**——这是已知盲区，不是待办。

## 未测

- 与真实 OpenAI 客户端的兼容矩阵（仅测试了本仓库的 HTTP 断言）。
- 真实公网流量下的误报、滥用率与预算分布。
- 响应延迟分布是否足以通过行为指纹；目前没有延迟合成，只有请求处理时间。
