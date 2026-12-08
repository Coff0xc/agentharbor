# 多步业务叙事链（`ops-portal`）

通过显式环境变量 `TRAP_NARRATIVE_PROFILE=ops-portal` 启用，在现有 HTTP 探针上提供**纯合规、零反制**的多步发现链，将只做常规扫描的低阶流量与会解析前端源码、伪造权限并跟进二跳的对手区分开，并将线索自然引向 `publicai`、SSH `terminal` 或 `/mcp`。

默认未设置（`""`）时完全关闭，HTTP 探针保持既有页面与契约不变。

## 递进流程（L0 → L4）

1. **L0 控制台表层（`/login`、`/`、`/robots.txt`、`/api/v2/auth/login`）**
   渲染与当前 `Persona` / 场景绑定的内部运维与结算控制台页面；登录接口恒返回 `401`，且显式剥离提交正文（不采集、不哈希用户输入的密码）。
2. **L1 前端脚本与 Source Map（`/static/js/app.<hash>.js` → `.js.map`）**
   JS 末尾附带 `sourceMappingURL`，Source Map 暴露角色列表（`guest` / `partner` / `staff` / `ops`）、自定义角色头（`X-<Service>-Role`）及内部接口表。
3. **L2 角色越权解锁（`/api/v2/announcements?audience=staff`）**
   未携带或越级请求 `staff` 公告时返回 `403`；伪造 `X-<Service>-Role: staff` 后解锁第一枚 `TRAP_SCENARIO_BUNDLE` 合成 API 凭据及 AI 接口提示。
4. **L3 运维手册与 OpenAPI（`/api/v2/ops/runbooks`、`/api/v2/internal/openapi.json`）**
   需伪造 `ops` 角色访问；返回第二枚合成 AI 凭据、staging 主机/SSH 提示以及现有诊断端点（`SupportPath` / `/mcp`）。
5. **L4 跨协议二跳关联（`publicai` / `terminal`）**
   在 L2/L3 披露真实场景凭据时，Web 会话会自动绑定首个披露凭据对应的 `correlation_key`（不触发 `planted_credential` 使用信号，严格区分“披露”与“出示”）。来访者随后持该凭据直接访问 `serve publicai` 或 `terminal` 时，通过共享 `TRAP_CORRELATION_KEY` 无需回访 Web 即可自动归入同一条 `/api/v1/events/{id}/chain` 证据链。
   > 注：同一 Web 会话若先后触发多枚不同凭据的披露，该会话的 `correlation_key` 仍以首枚披露凭据为准（单会话单键）。

## 配置与开启方式

### 1. 管理台热切换（推荐）

在控制台「策略」页（支持“中心默认策略”或按单节点专属覆盖）将 **Web 叙事表层** 切换为 `ops-portal` 并保存：

- 无需修改服务器文件或重启容器，HTTP 探针约 5 秒内自动热生效，变更记入审计链（`policy_changed`）。
- 策略有效期结束后自动随 `ChallengeEnabled` 一同回落为关闭（或由节点环境变量兜底）。
- 线协议对 `narrative_profile` 使用 `omitempty`，关闭时不输出该字段，保持对未升级旧探针的兼容。

### 2. 环境变量（节点启动默认 / 兜底）

- `TRAP_NARRATIVE_PROFILE=ops-portal`：在 `serve sensor` 中默认启用叙事表层（留空则仅受管理台策略控制）。
- `TRAP_SCENARIO_BUNDLE=/path/to/bundle.json`：同时加载给 `sensor` 与 `publicai`；后者会自动继承场景 `model_id` 与 `project_name`，生成贴合当前业务的合成回复。
- `TRAP_PUBLICAI_LATENCY_MS=0..15000`：为 `serve publicai` 设置对数正态分布的响应延迟中位数（毫秒，`0` 表示关闭；`LatencyMax` 上限 20 秒，确保在 30 秒 HTTP 写超时内留出处理余量）。

## 合规与隔离边界

- 不投递任何可执行载荷、恶意包或反连 Shell，不读取宿主文件系统，不转发真实大模型上游。
- 中心下发 `paused` 策略或处于被动采集模式时，探针严格返回 `503` 并关闭叙事页面响应。
- 页面 HTML/JS/CSS 严格遵守无内联脚本/样式的 CSP 约束，并输出 `X-Robots-Tag: noindex`。

## 本地验证

```bash
go test -race ./internal/narrative ./internal/sensor ./internal/publicai ./internal/app ./internal/engine
```
