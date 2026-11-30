# 2.4.1 代码质量审计与修复

本轮以 255f146 为基线，针对公网采集可靠性、证据完整性、服务启停、发布脚本和废代码进行定向审计。不是全系统形式化验证，也没有以代码行数减少作为质量指标。发布后的实际验收另见 `acceptance-v2.4.1.md`。

## 已复现并修复

| 问题 | 修复及可复核证据 |
|---|---|
| SQLite URI 直接拼接文件路径，目录中 `%2F`、`#` 被解释为 URI，导致打开失败或建立错误数据库 | `sqliteutil.DSN` 统一转义绝对路径，覆盖中心库、两个队列、Agent 状态库、AI 账本及恢复工具。10 个真实数据库路径子例验证持久化、重开和配置；原实现四个队列路径子例失败。数据库 schema 不变。 |
| 中心返回 429/503 后正文悬挂，客户端仍等待读完，耗尽落盘退避的 context | 状态和 Retry-After 已收到即返回，不读取无用错误正文。两个流式慢错误体用例和实际退避持久化回归通过；错误连接可能无法复用。 |
| `stream` 与 Unicode 别名 `ſtream` 绕过重复 JSON 字段检查 | 使用与 Go JSON 字段匹配一致的 Unicode simple folding。真实 API 回归从接受 SSE 变为拒绝重复字段。 |
| AI 证据同 ID 重试只检查摘要，即使已存密文或索引损坏也返回成功 | 返回幂等成功前重新解密并核对索引；密文损坏、投放索引改变的回归均拒绝。 |
| 管理页刷新或下一条证据读取失败时保留上一条明文，隐藏页面的迟到响应还能回填 | 操作前清除；隐藏、离开和退出时失效请求代次。4 项 Node DOM 回归覆盖刷新失败、切换失败、隐藏和迟到响应。 |
| 并发 SSH Serve 可以启动两个 accept loop；启动与 Shutdown 的 WaitGroup 注册未串行化 | 在同一把锁内完成监听、服务状态和 acceptWG 注册。原测试复现两个接收循环，修复后并发启动及关闭竞态测试通过。 |
| TLS 凭据初始化失败后监听端口未关闭 | HTTP 生命周期显式释放 listener；原实测同端口无法重绑，修复后通过。 |
| 发布包按工作目录遍历，未跟踪配置/临时文件可能被上传 | Git 跟踪允许列表、敏感文件模式拒绝、链接/重解析点拒绝、排他输出、归档实际字节哈希。发布前必须提交新增源码。规则不是通用秘密扫描器。 |

另将 SSH runtime 后台同步推迟到 host key 初始化成功之后；部署脚本 root 检查改为显式条件，避免 Python 优化运行关闭 assert。SSH Accept 重试明确处理超时及文件描述符耗尽，移除已弃用的 Temporary 调用。

## 废代码与重复实现

`deadcode -test ./...` 和全库引用核查共同确认后，删除 11 个无用函数或单次包装：`Gateway.logStart`、`Engine.UpdateReply`、`fernet.MustKey`、`Investigation.Alerts`、四个 Store 辅助入口、`sensor.decodeReply`、`sensor.controlClient`、`Server.closeConnection`。保留现有数据库字段和迁移逻辑。

删除两个未用 SSH 错误、`netConn` 接口、execute 的无效 pty 参数和只运行一次的读行循环；合并完全相同的请求拒绝分支。移除场景验证后的重复验证与临时映射，复用统一 SQLite URI 工具；资源验证去掉无效值拷贝赋值，预编译固定正则。

Python `src/`、兼容测试及锁文件仍有 CI 和迁移用途。Cowrie 历史锁文件保留为核查材料，不进入当前 Go 运行时。具体依据见 [源码维护范围](source-maintenance.md)。`Registry.Revoke`、`Snapshot` 和测试适配器仍有使用，未按单个命令入口分析误删。

## 已执行的本地验证

- `go test ./...`、`go test -race ./...`、`go vet ./...` 全部通过。
- Staticcheck v0.8.2 与 `deadcode -test ./...`（x/tools v0.53.0）无输出；`gofmt`、`go mod tidy -diff`、`git diff --check` 通过。
- govulncheck v1.10.0 未发现已知可达漏洞；这不等于不存在未知漏洞。
- 25 项 scripts 单测、12 项部署自测、9 项运行健康检查自测、4 项 Node UI 回归通过；运维脚本 Ruff F 和 Python 编译检查通过。
- 通过 uv 0.12.5 按 uv.lock 在 `.local/python-baseline` 建立隔离环境；Python Ruff、mypy（20 文件）通过，pytest 为 102 通过、16 跳过。跳过的是 2 个 Docker 测试和 14 个浏览器测试；Go/Python 真实迁移兼容用例通过。Starlette/httpx 有一条依赖弃用警告，未改锁文件。
- 独立审阅覆盖 SSH/HTTP 生命周期及发布打包改动，未发现可确认的新缺陷。

CI 增加固定版本 Staticcheck、运维 Ruff F 检查及 Node 管理页回归；原有 Python 兼容测试继续保留。当前 `2.4.1` 默认镜像标签与 CLI 版本同步。

## 边界

没有进行持续高并发容量测试、操作系统故障注入或真实文件描述符耗尽实验；没有证明完全离线可无限采集，也没有评估 AI 识别准确率。本轮性能优化仅为删除重复工作，没有基准测试，因此不报告吞吐或延迟提升百分比。后续容量、离线采集与对照实验仍按 [迭代计划](next-iterations.md) 推进。
