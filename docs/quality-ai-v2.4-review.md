# AI 诱饵与证据链质量复核

基线：`255f146`。范围：`internal/aidecoy`、`internal/scenario`、`internal/decoyjournal`、`internal/control/aidecoy.go` 和 `internal/control/web/aidecoy.js`。这是本地代码审查与回归记录，不表示本轮修改已发布，也不评价真实攻击识别精度。

## 已复现并修复

| 问题 | 修前复现结果 | 修复与边界 |
|---|---|---|
| Unicode 字段别名绕过重复 JSON 检查 | 有效合成凭据提交同时含 `"stream":false` 与 `"ſtream":true` 的请求，原逻辑返回 HTTP 200 SSE；`strings.ToLower` 没有把 long s 与普通 s 视为同名，而 Go 结构体 JSON 解码会这样处理 | 使用 Unicode SimpleFold 等价类检查字段重名，与 Go 解码的字段匹配规则一致；long s 和 Kelvin sign 回归均拒绝。此问题影响解析一致性，没有证明它可绕过凭据认证 |
| 损坏的旧证据在幂等重试时被确认成功 | 先保存事件，再仅改坏 `sealed` 或 `placement_id`，保持 `content_sha256` 原值；重试同一事件原本仍返回 nil | 同一事务中确认 hash 后，再复用完整解密与索引绑定检查；旧证据损坏返回 `ErrIntegrity`，不将重试误报为已可靠保存。正常幂等重试仍可在容量已满时成功 |
| AI 管理页残留旧证据及后台迟到响应 | 已展示一条证据后刷新失败、下一次读取失败、触发 `visibilitychange` 或 `pagehide`，旧 IP/摘录仍留在 DOM；4 个本地状态测试修前全部失败 | 发起刷新或证据读取时立即清空；页面隐藏、离页与退出时使请求代次失效；迟到结果还需通过当前 token、工作区与页面可见性检查，避免重新展示旧证据 |

证据库问题的前提是保留数据已被破坏或修改，不是公网请求可直接更新 SQLite。修复维持故障时拒绝成功的语义，不自动修复或覆盖损坏证据。UI 修改管理端证据生命周期，没有改变管理认证、审计流程或证据 API。

## 重复逻辑清理

- `NewRegistry` 继续首先调用 `GatewayConfig.Validate`，删除其后重复的数量、绑定、hash/ID 唯一性和撤销时间判断，以及仅供这些重复判断使用的 placement map。
- `RenderBackup` 继续首先调用 `Bundle.Validate`，删除其后重复的数量、投放唯一性、路径和凭据格式判断，以及重复的 seen map。
- `decoyjournal` 复用本轮统一的 `sqliteutil.DSN` 构造受转义的 SQLite 文件 URI，保留原来的只读模式、busy timeout、FULL 同步和 WAL 行为。
- 保留 `Registry.Revoke`、`Registry.Snapshot` 和 `RecorderFunc`：它们承担凭据生命周期和可替换记录器接口，不因主程序调用图暂未覆盖就视为废代码。
- 没有修改公共格式、数据库 schema、API 路由、响应文本、默认资源限制或公开产品能力。

## 验证结果

以下命令实际在本地完成：

```text
go test ./internal/scenario ./internal/aidecoy ./internal/decoyjournal -count=1
go test -race ./internal/scenario ./internal/aidecoy ./internal/decoyjournal ./internal/control -run 'Test.*' -count=1
go vet ./internal/scenario ./internal/aidecoy ./internal/decoyjournal ./internal/control
node --test scripts/test-aidecoy-ui.cjs
```

全部通过。两项 Go 缺陷和四项 UI 状态回归均先观察到旧代码失败，再确认修复后通过。Node 测试使用真实 `aidecoy.js` 配合最小 DOM 驱动、可控异步请求与事件，不依赖服务器或真实凭据；它验证证据状态转换，不能替代真实浏览器渲染、布局或部署验收。

未在本轮连接远端、部署、开启模型上游、修改现场配置或提交 Git。`internal/control/aidecoy.go` 的管理员 POST、成功审计后才能披露证据、概览剔除 IP/UA/摘录等既有边界已复核，其已有控制端回归通过。
