# 开源蜜罐诱饵对照与后续验收（2026-11-25）

SSH 长列表一致性切片已在本地修复，并通过终端包测试、静态检查和 Linux race 检测。修复前，`ls -l` 把目录显示为普通文件、把非空文件显示为 0 字节，直接列出文件时还会丢失长格式；本次用回归先复现这三项问题，再修正共同的格式化路径。发布集成与部署验收不在本次记录范围。开源项目的协议数量或 LLM 接入数量不能证明本项目的诱捕效果更好，后续比较需要固定任务、样本和预算。

开源对照只检查官方仓库的固定提交、README、许可和选定实现，没有运行上游产品。当前项目的判断来自 Go 实现及本地测试；除切片 1 的明确结果外，后续验收项仍为计划。论文对应的方法与实验边界见[研究对照](research-2026-11-25.md)，来源展示、白名单和封禁的当前行为见[来源调查说明](source-investigation.md)。

## 固定来源与许可

| 项目 | 检查的提交 | 官方依据与使用边界 |
| --- | --- | --- |
| Cowrie | `3d732c3423685f46e1d06e840d1a8a0dcc7c8cde`，2026-11-24 | [README](https://github.com/cowrie/cowrie/blob/3d732c3423685f46e1d06e840d1a8a0dcc7c8cde/README.rst)、[虚拟文件系统](https://github.com/cowrie/cowrie/blob/3d732c3423685f46e1d06e840d1a8a0dcc7c8cde/src/cowrie/shell/fs.py)、[许可](https://github.com/cowrie/cowrie/blob/3d732c3423685f46e1d06e840d1a8a0dcc7c8cde/LICENSE.rst)。许可正文为 BSD-3-Clause；GitHub 的 `OTHER` 元数据不能替代正文。 |
| OpenCanary | `ece4a855587de1127d76b0d6188916908361b7cd`，2026-11-23 | [README](https://github.com/thinkst/opencanary/blob/ece4a855587de1127d76b0d6188916908361b7cd/README.md)、[配置](https://github.com/thinkst/opencanary/blob/ece4a855587de1127d76b0d6188916908361b7cd/opencanary/data/settings.json)、[日志过滤](https://github.com/thinkst/opencanary/blob/ece4a855587de1127d76b0d6188916908361b7cd/opencanary/logger.py)、[许可](https://github.com/thinkst/opencanary/blob/ece4a855587de1127d76b0d6188916908361b7cd/LICENSE)。BSD-3-Clause。 |
| Canarytokens | `61f3e0c7790f08f1be09a947cb0d68e6152cde6a`，2026-11-19 | [README](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/README.md)、[命中历史](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/canarytokens/canarydrop.py)、[Token 定义](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/canarytokens/tokens.py)、[许可](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/LICENSE)。GPLv3 附带自定义澄清与例外条款，不能简称为普通 GPLv3；正文说明专有产品集成可另行取得许可。本项目仅独立实现机制，不复制其代码、模板或静态资源。 |

## 同一口径的能力对照

| 维度 | 上游可核查的做法 | AgentHarbor 当前实现 | 具体差距 |
| --- | --- | --- | --- |
| SSH 文件可信度 | Cowrie 的虚拟文件节点携带类型、uid/gid、大小、模式和时间；支持 `stat/lstat`，文件内容与元数据由虚拟文件系统管理。 | `internal/terminal/shell.go` 使用每连接独立的 `VirtualTree`，支持读取、受限写入、追加、目录操作、`find`、`grep` 和管道；同连接的通道共用树。切片 1 已在本地统一长格式、文件字节数与目录类型。 | 尚无完整 `stat` 或独立的所有者、权限和时间模型；虚拟目录大小仍为 0，时间仍为原固定值。 |
| 诱饵的业务语境 | OpenCanary 可分别配置服务启用、端口、banner 和 HTTP skin；其主要使用场景是非公网网络的入侵后检测。 | HTTP、SSH、MCP 共用节点 Persona；新的维护流程从目录、配置、诊断回执走到完成态。 | 可管理诱饵仍是静态正文与随机定位路径，没有由管理员配置的文件名、落点和发现链。 |
| Token 生命周期 | Canarytokens 按 Token 记录命中历史与协议细节，可使用带语境的 URL 路径。其忽略来源机制可把命中标为 `IGNORED_IP`，仍加入历史。 | `internal/store/decoys.go` 已有创建、轮换、撤销、删除、版本冲突处理、历史命中和人工处置。随机定位路径为 `/lures/` 加 32 位十六进制标识；正文最多 8192 字节，仅支持纯文本或 JSON，传输为 HTTP 或内部 Agent。 | 不应再做一套重复的 Token CRUD；应在现有生命周期上增加可控的发现位置，并检验旧代、过期和跨节点访问。 |
| 降噪与通知 | OpenCanary 的 IP／日志类型忽略发生在日志输出前；Canarytokens README 说明默认对同一来源每分钟最多通知一次，活动继续记录，并限制连续失败的 Webhook。 | 新的来源白名单仅改变列表显示，保留采集、告警和通知。通知队列按事件 ID 去重，支持投递重试与审批。 | 显示白名单与通知节流是不同契约；当前通知入队没有同来源时间窗口聚合。需要另设明确的聚合策略，避免静默改变现有白名单语义。 |
| 生成式交互与隔离 | Cowrie 提供仿真 shell、真实系统代理和实验性 LLM 后端，部署模式的隔离边界不同。 | 本项目使用受限仿真命令，不启动宿主 shell、不代理到真实系统；模型仅参与受限文本生成。 | 增强效果应先来自状态和语义一致性。实验性 LLM、代理和新增协议都需要独立的隔离与效果验收。 |

OpenCanary 的部分模块会记录提交的认证字段，本项目保持不记录登录凭据的现有约定。Canarytokens 的 AWS key 发行依赖外部 AWS 基础设施，其 README 说明相关基础设施已迁入私有仓库，未设置服务端点或认证信息时禁用创建；不把它写成可直接复用的本地能力。

## 按独立发布切片推进

| 顺序与范围 | 复用位置 | 验收条件 |
| --- | --- | --- |
| 1. SSH 长列表一致性（本地验证通过） | 复用 `VirtualTree.Files`、`VirtualTree.Dirs`、现有 `Shell.ls`、输出上限与权限检查。 | 直接文件和目录内文件的长格式一致；目录类型正确；文件大小等于当前虚拟内容的 UTF-8 字节数；写入及追加后同步更新。普通 `ls`、排序、权限、退出码、连接隔离和输出截断保留。发布验收另行执行。 |
| 2. 从业务线索发现可管理诱饵 | 复用 `decoys`、`decoy_locators`、命中历史和 Persona；先增加一个可关闭的发现位置。 | 固定场景可以从配置或文档发现当前代诱饵；轮换后线索只指向新代；撤销、删除或其他节点的定位不能继续取得正文；重放不重复计数。现有随机路径和管理 API 继续有效。 |
| 3. 通知聚合，同时保留全部证据 | 复用 `notification_events` 与 `notification_deliveries`；另设聚合策略，默认维持现有投递。 | 同来源窗口内的多次命中仍逐条入库；通知显示首末时间、次数和关联事件；不同来源及不同级别不被错误合并；重启、并发、重试、审批撤销和窗口边界行为确定。新增策略的 API、数据库与回退设计在实现前单独审查。 |
| 4. 对知道蜜罐存在的来访者做配对评估 | 复用既有 HTTP/SSH/MCP 场景、维护流程及加密证据。 | 固定 Persona、任务、模型和预算，比较静态与有状态响应；分别报告状态矛盾、有效后续动作、正常任务误报、应用可用性和出站隔离。人工、脚本与已知 Agent 分组，保留样本数；不能将规则分数解释为 AI 概率。 |

切片 1 是确定性正确性修复，不涉及性能收益指标。切片 4 才能回答诱饵是否更有效；当前源码对照没有给出此类结论。

## 首个切片的调用契约与验证入口

`Shell.ls` 仅由 `shell.go` 的命令分派调用；`Shell.Execute` 的生产调用位于 `internal/terminal/session.go` 的 `connectionState.execute`，SSH exec 与交互 shell 经该处执行并记录结果。直接单元调用位于 `internal/terminal/shell_test.go`。生产调用方为 SSH 客户端，回显还会进入加密终端证据、调查导出和回放，因此长格式内容属于可观察行为。

本次修正长格式类型和大小，以及直接文件目标缺失长格式的问题。普通文件继续显示 `-rw-r--r--`，目录显示 `drwxr-xr-x`，两种路径共用格式化逻辑；目录保留尾随 `/` 和虚拟大小 0。普通列表和命令状态保持原有契约；不增加 HTTP API、数据库字段或配置项。不能承诺完整 POSIX `ls/stat` 语义，所有者、权限和时间的完整建模需要另一个有明确范围的切片。无持久化数据迁移；回退节点镜像可恢复原显示，已记录证据保留其生成时的原输出。

原有 `TestShellSemantics` 检查命令解析与状态，`TestVirtualWritesAndIsolation` 检查写入、追加、基础文件只读与连接隔离，`TestBoundsAndPermissions` 检查输入大小、控制字符及写权限。`TestSSHExecPTYIsolationAndEncryptedEvidence` 使用真实 SSH 传输检查 exec、PTY、跨连接隔离、禁用转发／SFTP和证据加密，本次追加同连接后续通道的长列表检查，并将四条实际列表回显与解密后的证据逐字比对。

新增回归已先在修复前复现缺陷，再用同一输入检验修复：

1. `ls -l /srv/app/config.json` 返回长格式，文件大小等于 `VirtualTree.Read` 取得的字节数。
2. 目录长列表中的文件与直接文件目标相符，子目录以目录类型显示。
3. 在可写目录中使用 `printf` 创建文件并追加，长列表的大小跟随变更；中文内容按字节计数。
4. 普通列表、隐藏项过滤、目录项排序和显式文件目标的参数顺序保持；多目标中存在缺失路径时，仍返回原错误和退出码。
5. 同一 SSH 连接的后续通道能看到 PTY 写入文件，另一个连接仍看不到临时文件；读写权限检查继续通过。80 个带中文文件名的目录项触发原输出上限，保留截断标记且输出为有效 UTF-8。

仓库 CI 的命令来源为 [verify.yaml](../.github/workflows/verify.yaml)。本地实际结果：

- Windows Go 1.27.4：`go test ./internal/terminal -count=1 -v`、`go vet ./internal/terminal` 通过。
- Linux amd64：在 Dockerfile 固定的 `golang:1.27.4-bookworm@sha256:b754301872c53d3dff666ec39e3fae971dc6f5ecd5a9b01fdefabbebb0f59901` 短命工具容器内执行 `go test -race ./internal/terminal -count=1 -v` 通过。源码只读挂载，容器关闭网络，仅复用模块和构建缓存。
- 受影响文件的 `gofmt` 与 `git diff --check` 通过。红测、终端包测试和 Linux race 日志保存在本地 `artifacts/ssh-listing-2.1.1/`。

这些结果覆盖终端包及其真实 SSH 测试，不代表全量发布矩阵或公网部署验收。发布前继续执行 CI 的全量 `go test ./...`、`go test -race ./...`、`go vet ./...`、模块与格式检查、构建、漏洞扫描及 Python 检查；容器验收使用 `RUN_CONTAINER_TESTS=1` 和 `uv run --locked --extra dev pytest tests/test_deployment.py tests/test_admin_gateway.py -s`，浏览器验收使用部署生成的 `result.json` 执行 `tests/test_ui.py`。

固定源码快照保存在本地 `artifacts/decoy-comparison-20261125/`，不随产品分发。本文没有引入上游运行依赖或改变部署。

## 生产观测补充（只读）

本次将脱敏生产快照中的访问行为与当前源码逐项对照，没有运行上游蜜罐，也没有修改生产策略。以下记录检查时的缺口和独立发布边界；`uname` 与连接数指标修复的最终结果以 2.1.2 发布验证为准。源码对照不能证明本项目或上游的实际诱捕效果更好。

以下四项为修复前的诊断记录。2.2 对发现链、文本工具、SSH 连接阶段和分别统计的实现范围见[功能说明](capture-completion.md)，实际本地与生产检查见[验收记录](verification.md)；未实现能力不因本次发布自动变为已实现。

1. **SSH 会话统计缺少连接前后两个阶段。** 本项目在 `internal/terminal/server.go` 的 `acceptLoop` 中接纳 TCP，在 `handle` 中完成 SSH 握手；失败分支调用 `recordFailedAuthentication`，但 `internal/terminal/session.go` 的该函数在认证尝试数为零时直接返回。`connectionState.close` 只关闭连接，没有发出关闭事件。因此未进入密码回调的握手探测、连接关闭原因与持续时间不能从当前会话事件完整还原；现有活动连接指标不能替代这些事件。固定 Cowrie 的 [transport.py 第 72 行](https://github.com/cowrie/cowrie/blob/3d732c3423685f46e1d06e840d1a8a0dcc7c8cde/src/cowrie/ssh/transport.py#L72)在直连建立时绑定事件，PROXY 包装连接延迟到真实来源解析后；[events.py 第 211 行](https://github.com/cowrie/cowrie/blob/3d732c3423685f46e1d06e840d1a8a0dcc7c8cde/src/cowrie/core/events.py#L211)绑定源／目的地址和端口并发出 `cowrie.session.connect`，[transport.py 第 309 行](https://github.com/cowrie/cowrie/blob/3d732c3423685f46e1d06e840d1a8a0dcc7c8cde/src/cowrie/ssh/transport.py#L309)及 [events.py 第 192 行](https://github.com/cowrie/cowrie/blob/3d732c3423685f46e1d06e840d1a8a0dcc7c8cde/src/cowrie/core/events.py#L192)记录关闭与时长。此结论限于存在 dispatcher 且到达这些 transport 回调的连接，不能扩大为所有 TCP 流量。后续切片应区分接入、握手、认证、命令和关闭，并对无认证断开、超时、限流与正常退出做真实 SSH 验收；新增记录不能静默改变现有会话和交互数，来源元数据继续遵守加密与审计访问约定。

2. **常见 Linux 指纹命令暴露确定性语义缺口。** 生产证据包含 `uname -s -v -n -r -m`；检查时的 `internal/terminal/shell.go` 只特判单独 `-r`、`-m` 和独立 `-a`，其余返回成功但仅输出 `Linux`。固定 Cowrie 的 [uname.py 第 109 行](https://github.com/cowrie/cowrie/blob/3d732c3423685f46e1d06e840d1a8a0dcc7c8cde/src/cowrie/commands/uname.py#L109)解析短项组合和长选项，并按字段顺序输出，但它把 `-p`／`-i` 合并为 machine，不应照搬。Debian 12 对应 GNU coreutils 9.1 的 [uname.c 第 184 行](https://github.com/coreutils/coreutils/blob/v9.1/src/uname.c#L184)及[第 294 行](https://github.com/coreutils/coreutils/blob/v9.1/src/uname.c#L294)给出选项集合、错误行为和固定输出顺序；`-a` 省略未知的 processor／hardware-platform。2.1.2 的最小修复只完善已有 `uname` 命令，不放宽 `Execute` 对替换、括号和花括号的拒绝。另两类实际管道分别使用 `awk` 和 `uptime | grep | sed | awk`；当前实现既拒绝其花括号，也没有相应完整命令语义，仅移除字符拒绝不会使其正确。Cowrie 的 [uptime.py 第 16 行](https://github.com/cowrie/cowrie/blob/3d732c3423685f46e1d06e840d1a8a0dcc7c8cde/src/cowrie/commands/uptime.py#L16)和 [awk.py 第 113 行](https://github.com/cowrie/cowrie/blob/3d732c3423685f46e1d06e840d1a8a0dcc7c8cde/src/cowrie/commands/awk.py#L113)仅作为仿真机制参考；其选定 `awk` 输出实现也不能据此承诺完整 `printf` 兼容。受限文本处理器、时钟一致性和命令分类需要另一个有独立验收的切片，不对单个探测字符串特判成功。

3. **受管诱饵的地址与自然发现链尚未连接。** `internal/store/decoys.go` 的 `CreateDecoy` 只生成随机 `/lures/` 地址；`internal/sensor/http.go` 在访客已经访问完整地址后才设置 `managed_decoy`。`Persona.Files`、`responseFor` 的目录／配置和 MCP 工具不读取这些受管诱饵，创建后的界面提示也要求管理员自行将地址放入合成业务线索。固定 Canarytokens 的 [canarydrop.py 第 372 行](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/canarytokens/canarydrop.py#L372)支持语境路径元素和路径覆盖，可参考其地址表达，不能据此宣称上游会自动替管理员投放。建议下一独立切片增加默认关闭、按节点绑定稳定 decoy ID 的一个 HTTP 配置附件位置：在原事务内读取 active/current-generation locator，轮换后新请求引用新代，撤销／删除后停止发布。首片限定普通 HTTP GET；SSH 仿真 `fetch` 只调用 `HTTPIntent`，没有受管 `/lures/` 映射，MCP 也没有对应的受管读取工具，不能宣称三种入口同时覆盖。验收从首页开始且不预知随机地址，覆盖关闭、轮换、撤销、跨节点、事件重放和增量配置兼容；如增加持久化绑定，还须单独处理 schema 升级及数据库回退。

4. **命中历史尚不能回答发现率或成功读取率。** `internal/engine/engine.go` 在检查 active/current-generation 前调用 `RecordDecoyHitTx`，`internal/store/insider.go` 也记录已知 locator 的尝试；`ListDecoys` 汇总所有历史代。现有生命周期测试明确要求五次命中，其中两次取得正文，三次在旧代、撤销或删除后返回 404。固定 Canarytokens 的 [channel_http.py 第 138 行](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/canarytokens/channel_http.py#L138)构造带输入通道和来源信息的结构化触发记录，[canarydrop.py 第 283 行](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/canarytokens/canarydrop.py#L283)保存历史并单独标记忽略来源；这只支持结构化触发历史的比较，不提供本项目的曝光分母。后续应保留 `hits` 现有含义，增量记录“提供当前代链接”“访问已知 locator”“成功解析当前代响应”三个事实，按事件／诱饵／代去重。提供链接不代表读者看见，HEAD 不代表正文读取，暂停后的 503 也不能计为成功；历史缺失结果标未知，不从当前状态倒推。发现转化必须按同会话、同代计算，不能将总命中除以全部公网会话。子审查已运行 `go test ./internal/control -run '^TestManagedDecoyLifecycleAcrossTransports$' -count=1 -v`，HTTP 与 Agent 两组通过。

未配置的能力需与上述代码缺口分开解释：本次快照中模型未启用且调用数为零，符合 `internal/llm/broker.go` 在 `LLMURL` 为空时跳过的行为；Agent 入口启用但没有已接入动作事件，不能据此判断内部 Agent 的检测效果；外送连接器为零，`internal/store/operations.go` 只为 active 连接器创建投递，因此外送投递为零符合现有契约。配置模型、接入真实 Agent 动作源和建立通知目的地各自需要独立验收，界面调整不会自动建立这些集成。
