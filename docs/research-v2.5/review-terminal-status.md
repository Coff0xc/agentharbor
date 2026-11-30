# 第二轮审阅：虚拟终端与场景状态

日期：2026-11-29。审阅对象为本轮工作区中的 PTY/通道处理及场景状态改动，未连接生产环境。先独立只读审阅；发现关闭通道仍执行后续命令后，按主代理指派实施最小修复。

## 发现和处置

### P2：关闭 SSH 通道未取消运行中的虚拟请求

原改动在 `internal/terminal/session.go` 的 `handleChannel` 中等待 worker 结束，但 worker 用的是整个服务的 `state.ctx`。客户端关闭单个通道不会取消这个上下文。`Shell.Execute` 的命令组和管道也没有取消检查。

**实际复现**：通过临时 Go overlay 增加独立真实 SSH 客户端测试，不修改原测试文件。执行三个串联的 `curl http://localhost/config.json`，合成控制端分别延迟 5 秒。在首次请求开始时调用客户端 `session.Close()`；第二次请求仍在关闭后 **5.002 秒**启动，第三次仍在 **10.005 秒**启动。取消整个服务上下文后可结束，未发现永久 worker 泄漏。问题是关闭通道后的额外执行和资源占用，不能把它描述成永不终止的死锁。

**最小修复**：[session.go:199](../../internal/terminal/session.go#L199) 为每个 SSH session channel 创建独立 context；通道结束时先 cancel，再关闭和 join worker。shell 与 exec 都使用该 context；[shell.go:429](../../internal/terminal/shell.go#L429) 在进入执行、命令组和管道执行前检查取消，返回 130，避免执行下一条虚拟请求或文件修改。取消单个通道不关闭同一连接上的其他通道。

**证据保持**：实际命令的执行/请求受通道取消约束；命令结束记录使用服务 context 加原有 5 秒上限，按已有机制先写 outbox 再尝试投递。因此客户端关闭不抹掉已发送命令的原输入和取消状态。已经排队的首次请求仍可能由持久队列补送，这与继续执行第二条命令不同。

**新增回归**：[pty_test.go:354](../../internal/terminal/pty_test.go#L354) 的 `TestSSHClosedChannelCancelsFetchAndKeepsSiblingAndEvidence` 对 exec 和交互 shell 使用真实客户端，检查请求取消、没有后续 status fetch、没有后续虚拟文件写入、兄弟通道仍能执行，以及加密记录保留原命令和退出状态 130；`TestShellCancellationStopsGroupsAndPipelines` 检查命令组、管道及进入时已取消的 context。

### P3：管理端未配置不代表服务未部署

原界面在 `TRAP_AIDECOY_DATABASE` 未配置时显示“尚未部署 AI API 诱饵”。该分支只证明控制端未配置记录来源，无法证明独立网关是否运行。已向主代理提出，界面措辞由主代理修改。此问题不是状态计算或网关鉴权错误。

## 终端边界检查

| 检查点 | 结论与范围 |
|---|---|
| 并发 | PTY term/modes 在启动前固定，尺寸使用 `atomic.Uint32`；启动后拒绝重新分配 PTY。每通道 Shell/Env 独立，同一连接的 VirtualTree 由既有 `commandMu` 串行操作。定向 race 测试不是所有调度的证明。 |
| 通道请求 | shell/exec 在 worker 中运行，主循环可以继续处理 resize、拒绝重复启动与非法 subsystem。未新增网络转发、宿主 PTY 或进程启动。 |
| 半关闭 | 客户端输入 EOF 后保留已有完整/残余输入的处理；已有真实客户端 half-close 测试通过。不将输入 EOF 等同于通道完全关闭。 |
| 取消 | 服务取消和通道关闭会终止该通道请求；Ctrl-C 本轮仅清除正在输入的命令并恢复提示符，不承诺中断已开始执行的命令或提供异步作业控制。 |
| 锁等待 | 沿用 `commandMu`，等待其他通道已运行命令的 worker 不会被 mutex 本身立即唤醒。获得锁后 Shell 立即检查 context，停止后续修改；没有改成取消感知的调度器。兄弟通道请求受 HTTP 超时等原有上限约束，不能声称所有关闭动作都在固定毫秒内完成。 |
| 证据收尾 | 通道取消后仍可能等待最多 5 秒的记录尝试；outbox 的 SQLite 等待和整个服务关闭仍受原有上下文/存储语义约束。没有将网络响应完成当成客户端已收到输出。 |
| 有界输入 | 每行最多 1024 字节，擦除/忽略字符的工作量也限制为 `InputBytes*8`，无效 UTF-8 被拒绝；请求大小、终端尺寸、每连接通道数和命令数均有限制。 |
| 有界输出 | shell 输出在原有 2048 字节限制之后，PTY 的 LF→CRLF 转换最多按字符数线性扩大；不分配宿主终端，不引入无界文件或环境变量容器。 |
| 协议形态 | 默认回显、CR、erase、kill、EOF、resize、非 PTY 双输出流已有覆盖。它仍是有限虚拟终端，不是完整 Linux termios、全屏程序或 POSIX shell。 |
| 命令隔离 | 新改动只调整虚拟终端行处理、上下文和 persona 端口显示；Shell 仍操作合成 VirtualTree，curl 仍只映射到受控中心请求。没有发现向宿主命令执行扩大权限的路径。 |

## 场景状态是否被误报为生效

总体分层正确：

- `internal/scenario/status.go` 对经过验证的 `GatewayConfig` 计算到期、撤销、7 天预警及每个投放位置的 active 数，标记 `source=configuration`。边界与鉴权一致：到期瞬间不可用；存在撤销时间即撤销。
- `internal/aidecoy/registry.go:Status` 从网关当前认证 registry 的 snapshot 计算，标记 `source=running_registry`，包含进程内撤销状态。spec 创建时复制且之后不变，credential snapshot 在读锁下复制。
- `internal/app/aidecoy.go` 的健康端点使用该运行中 registry；journal 满或存在无 active 凭据的投放位置时返回 503。它只表明本进程可接纳程度，不能证明外部 TLS、路由或诱饵路径已经正确部署。
- `internal/control/aidecoy.go` 读取配置文件并明确返回 `deployment_confirmation=unknown`，没有声称正在运行的网关已经加载该版本。
- `internal/control/web/aidecoy.js` 说明“依据配置文件计算”，并要求确认网关版本和实际路径。配置文件与进程启动时读取的配置可能不同，不能根据相同 active 数反推同一版本。

未发现新状态代码把配置计数直接变成“已生效”结论。现阶段没有节点版本 ACK 或外部路径确认；运行中健康状态也未提供独立的配置摘要比对，这些是产品边界，不应补写成已完成的部署确认能力。

## 验证记录

独立审阅时已运行并通过：

```text
go test ./internal/terminal -run 'PTY|SSUsesPersonaPorts' -count=1
go test -race ./internal/terminal -run 'PTY|SSUsesPersonaPorts' -count=1
go test ./internal/scenario ./internal/aidecoy ./internal/app ./internal/control -run 'Status|ConfigurationWarnings|CredentialHealth' -count=1
```

最后一条中 app 显示 `[no tests to run]`，因此不能据此声称 app 健康处理器已做端到端覆盖。scenario、registry 和 control 的定向状态测试通过；健康处理器的成功、部分过期及全满分支本次为代码审阅。

关闭通道复现使用临时 overlay，确认复现后增加正式回归。修复后以下命令均通过：

```text
go test ./internal/terminal -run 'PTY|SSUsesPersonaPorts|ClosedChannel|ShellCancellation' -count=1
go test -race ./internal/terminal -run 'ClosedChannel|ShellCancellation' -count=3
go test ./internal/terminal -count=1
git diff --check
```

没有发现新的高优先级宿主执行或网络转发缺口；本轮未进行生产流量压测、真实 OpenSSH/其他客户端全矩阵或服务切换演练。
