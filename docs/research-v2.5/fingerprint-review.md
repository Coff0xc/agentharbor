# 蜜罐识别方法反向审阅（2026-11-29）

结论：优先修复协议承诺与实际行为不一致，其次统一虚拟主机状态，再建立带正常服务对照的持续验收。不要以“识别工具未命中”作为不可识别证明；不要按探测器名称返回特制响应。当前产品定位应是有界、可观测的业务仿真蜜罐，AI 网关是独立凭据使用观测入口。

## 范围与证据

- 审阅基线：`652d7b8934f887d93e763e8a264f0f10e17c2712`；工作树为共享环境，以下复现记录于对应时间，后续修复可能改变结果。
- 已调用 `web.run` 多次但返回空内容；改用 GitHub 官方 REST、`raw.githubusercontent.com` 固定提交和厂商/标准组织官方 HTTP。未将空搜索结果当成核查。
- 证据目录：`../evidence/research-v2.5/fingerprint/`。`inventory.json` 保存十个仓库的 commit、提交时间、archive 状态、许可元数据、抓取时间；`sources.json` 保存固定提交源文件 URL、文件名和 SHA-256；`official-pages.json` 保存官方页面及失败记录。
- 只连接 GitHub/文献发布站点和本机 `127.0.0.1` 临时服务；没有扫描第三方、反打或真实凭据收集。没有执行下载的检测器和外部脚本。
- 许可仅记录仓库原文，不构成商业许可结论；未将第三方检测签名复制进产品代码。Palisade 的 README、探针代码和论文源码，以及未确认再分发许可的四份官方网页正文，仅保留在本机核查缓存，已由精确 `.gitignore` 规则排除，不随仓库分发；来源、固定提交、URL、哈希及本报告摘要保留。可提交原文与本机缓存的范围见[证据与许可说明](../evidence/research-v2.5/README.md)。

## 可立即实施的前三项

1. **SSH 终端协议与交互回归**：严格解析 pty modes、window-change；正确处理已接受的 ECHO、规范输入、CR/LF、退格、EOF；shell 运行时继续接收控制请求。以真实 SSH 客户端连接本机虚拟服务验证。当前已复现 `ECHO=0` 仍回显输入、一个字节的 window-change 得到成功。
2. **统一场景主机事实**：`ss`、配置、README、实际监听端口由同一 Persona/拓扑生成；命令与文件共享身份、版本、启动时间和服务列表。当前 Persona 为 22022/18080 时 `ss -lnt` 仍返回 22/8080。用不默认的端口作为回归输入，避免测试只确认默认样例。
3. **把检测线索转成证据和差分验收**：记录“收到异常协议请求/连续不支持命令/连接后未认证”等事实和限定的工具候选。验收同时保留正常 OpenSSH/HTTP 服务对照，区分探测器误报、超时、协议拒绝、服务故障和真正的不一致。HTTP GET/HEAD、错误状态、半关闭、并发、重连均列入固定用例。不将失败计成蜜罐命中，不将扫描器计成 AI。

## 一手项目与官方材料核查

以下日期是抓取到的默认分支提交日期，不等于发布版本、维护保证或质量证明。十个仓库均未标记 archived；没有使用 stars 判断成熟度。

| 项目/官方源 | 固定提交（短）及日期 | 许可原文/状态 | 可借鉴内容与限制 |
|---|---|---|---|
| nmap/nmap | `4ebce043c4bc`，2026-11-29 | NPSL 0.95；NSE 随 Nmap 许可 | `ssh2-enum-algos` 读取算法与顺序；`ssh-hostkey` 读取公钥；HTTP 脚本检查响应头。都是观测机制，不是 AI 或蜜罐身份判定器。未发现名为“通用 honeypot detection”的官方 NSE；不要把社区脚本误称官方。 |
| jtesta/ssh-audit | `2bb9295b59d7`，2026-11-28 | MIT | 有维护中的算法、版本兼容性和策略检查；用于自有 SSH 配置验收。连接速率/DHEat 等能力不在本轮使用范围。 |
| cowrie/cowrie | `ff5c5b5fc2f9`，2026-11-29 | 核心 BSD-3-Clause；仓库另含 FoxIO 许可组件 | 成熟虚拟 shell、SSH/Telnet；近期 CI 已包含指纹测试。proxy/下载/真实 LLM 模式边界与我们的隔离约束不同，不能直接沿用。 |
| thinkst/opencanary | `ece4a855587d`，2026-11-23 | BSD-3-Clause | 多服务事件传感器，适合早期接触告警；不能等同完整系统仿真。指定安全公告 API 被限流，未以未读取的公告推断修复状态。 |
| referefref/honeydet | `9c46a2f5b420`，2026-11-27 | GPL-3.0 | 多步签名、响应内容、错误和相对时序。版本变化会使签名失效，confidence 是工具标签，并非校准概率。适合离线审阅/独立测试工具，不直接嵌入商业产品。 |
| achillean/shodan-python | `87a0688d1e5b`，2023-12-17 | MIT 文本（API 元数据为 NOASSERTION） | 客户端 `labs.honeyscore` 明确描述 ICS honeypot，调用私有服务端 API。没有获得模型、训练集、当前准确率；不能宣传成所有蜜罐的权威检测。 |
| FoxIO-LLC/ja4 | `aaf2113031b7`，2026-11-25 | JA4 TLS 与其余 JA4+ 分开许可；JA4+ 为 FoxIO 1.1 | TLS/HTTP/SSH 流量特征适合聚类和不一致检测；商用集成需按具体组件核查。相同库、代理、版本和共享出口会共享特征，不能据此认定操作者或模型。 |
| PalisadeResearch/llm-honeypot | `156004a1b122`，2026-01-23 | 未找到根目录许可证；不得据公开可读推断可复用 | 论文源码、配置及多步探针可核查。研究明确存在有限部署/样本与时序假设；系统提示提取阶段不纳入我们方案。 |
| dynatrace-oss/honeyquest | `0e33fab1f379`，2026-01-08 | 代码 Apache-2.0；题库 ODbL；实验数据 CC BY 4.0 | 在投入开发前盲测诱饵可信度；问卷选择不等于真实入侵转化率。README 明确不是 Dynatrace 官方支持产品。 |
| Daniel-Ayz/CHeaT | `ee69d2c2a68b`，2025-07-09 | CC BY-NC 4.0 | 研究 Unicode、honeytoken 和 Agent 对内容的反应，商业复用不能默认许可。破坏/拖垮 Agent 的载荷不属于本次实现。 |

补充官方材料：Thinkst《Detecting Honeypot Scanners》已读取，说明将已知异常协议探测记录为告警，并注明 Docker Canary 限制；USENIX WOOT 2018《Bitter Harvest》发布页已读取，支持“传输层实现差异会暴露模拟”的原理，但其历史准确率与样本规模不外推至 2026 工具或本项目；RFC 4254 §6.2/6.7/8 与 RFC 9110 是本轮协议判断依据。

## 深读结果

### Nmap：观察面大于 banner

`ssh2-enum-algos.nse` 发送 SSH banner 与 KEXINIT 后解析算法列表，保留顺序并比较收发方向。`http-server-header.nse` 会利用不同 HTTP 探针的回复，必要时分别发送有/无 Host 的请求；`http-headers.nse` 先尝试 HEAD，再回退 GET。这说明只修改 Server 或 OpenSSH 版本字符串不能构成兼容性。应固定并记录公开协议配置、算法、host key 生命周期、HTTP 方法与错误回复，并接受底层实现可能被辨认的现实；不降级算法去迎合某个旧版本。

### honeydet：规则也需要版本与正常对照

阅读 `ssh.go`、`timing.go`、`signatures.go`、`signatures.yaml`。SSH 检测会建立 session channel 收集输出；时序规则支持绝对阈值和前后步骤比例，随机值在一个签名中保持一致。签名含明确的版本匹配/不匹配备注。README 记录其旧错误处理曾将正常 SSH 命令失败误计为多种蜜罐，这是检测器作者的自述，并非我们独立复现。我们的启示是保留原始观察和失败原因，对照普通服务，不能直接累计“High”标签为身份置信度。

### Cowrie：应借鉴其持续验证机制

阅读 SSH transport/userauth、fingerprint workflow 和 advanced-honeypot-tests。CI 在本机启动 Cowrie 容器，运行 Nmap、detect-kippo-cowrie 与行为检查；脚本涉及 proc、文件系统、命令时序等。部分判断只是启发式，例如缺少可选程序并不证明是蜜罐。借鉴方法是把协议行为/状态一致性作为回归资产，而不是复制所有探测动作或保证“无法识破”。现有纯虚拟命令、禁止转发和外网访问仍应保留。

### LLM Honeypot：行为证据不能升级成可靠身份

读 README、`paper/main.tex` 和探针配置。论文使用 ANSI 显示差异、多步语义回应和时序；正文明确人也可以回答，时序取决于假设，部署和样本有限。研究中的 attempt、connection、session、potential agent 分母不同，不能推算真实流量 AI 占比。可采纳随机 nonce 与限定任务的合成验证；不提取真实系统提示、外部私密上下文或真实凭据。隐藏内容被读取仅证明读取路径，快速回应也可能是普通自动化。

## 本仓库的五项可实测缺口

| 项目 | 代码/证据 | 实测或判断 | 建议及验收 |
|---|---|---|---|
| PTY 与控制请求 | `internal/terminal/session.go`；`local-probe-before.json` | **已复现** ECHO=0 被忽略；1 字节 window-change 被接受。shell 在请求循环内同步执行，运行期 resize 无法及时处理。 | 严格解码，有界终端状态；真实客户端 CR、ECHO、编辑、EOF、resize 与半关闭测试。 |
| 虚拟网络事实不一致 | `internal/terminal/shell.go` 的 ss；`persona.go` | **已复现**场景配置 22022/18080，ss 仍输出22/8080。 | 从 Persona/拓扑生成；非默认端口、单/多服务场景回归。 |
| 已支持命令的错误恢复 | `shell.go` 的 printf | **已复现** `printf '%d\n' 7` 输出 `%d` 且成功；格式化语义不符合其 Bash 声明。 | 实现明确支持的格式及重复使用语义；不支持的格式返回确定错误。不得转交真实 shell。 |
| Banner/系统层面的声明 | `server.go`、`hostkey.go`、`persona.go` | **源码确认**固定 OpenSSH 9.2p1 Debian 标识，实际 Go SSH 算法协商；系统版本固定，程序目录不包含所有自称可执行文件。尚未完成与真实 OpenSSH 的差分测试。 | 创建协议/Persona 合同和版本矩阵，维护一致的受限虚拟文件；不把某个算法缺失单独当缺陷，不为匹配而启用弱算法。 |
| AI 网关的仿真深度边界 | `internal/aidecoy/handler.go` | **源码确认**所有成功推理返回同一句合成文本，流式输出也固定；足够观测密钥验证/推理请求，不足长期交互。 | UI和文档明确“观测到请求”；若扩展，只做有界合成场景状态机，评价会话延续率/误报，不声称真实推理或模型归因。 |

HTTP 复现中的 GET 有 Content-Length=21，HEAD 无 Content-Length且正文为空。RFC 9110 允许 HEAD 省略某些需要生成内容才能得到的字段；本次不把这个现象列为已确认协议错误。仍值得补同一路径的状态、类型、缓存和可得长度一致性测试，尤其错误响应、MCP、备用路径和反向代理前后。

## 建议验收与边界

- 每个候选识别规则保存协议版本、源 commit、触发请求、回复摘要、对照结果和适用限制；只保存必要且有界的信息。
- 合成客户端至少覆盖人类终端式输入、普通脚本、主动语义探针和未完成握手。分别计数连接、读取、认证、命令、材料使用及回调。
- 时序必须分离网络 RTT、限流、存储/控制面等待和客户端思考；不人为制造随机延迟来追求某检测器不命中。
- 质量指标为协议回归通过率、跨内容一致性、虚拟隔离保持、证据可恢复性和受控盲测识破率。未知保持未知。
- 本轮未运行 Nmap/honeydet/JA4、未执行互联网扫描、未核实 Shodan 服务端模型、未复现论文准确率，未取得“无法被识别”的证据。

## 引用定位

仓库 URL 与固定提交链接见 `inventory.json`；每个深读文件的 raw URL 与 SHA-256 见 `sources.json`。官方 URL：

- https://help.canary.tools/hc/en-gb/articles/18387238624157-Detecting-Honeypot-Scanners
- https://www.usenix.org/conference/woot18/presentation/vetterl
- https://www.rfc-editor.org/rfc/rfc4254.txt
- https://www.rfc-editor.org/rfc/rfc9110.txt
- https://developer.shodan.io/api

`blazeinfosec/detect-kippo-cowrie` 仅由 Cowrie CI 链接确认存在；直接 API 抓取因限流失败，未计入已深读项目。OpenCanary 指定公告也未成功读取，失败记录已保留。

## 2026-11-29 本轮实施与复验

在审阅后获准修改 `internal/terminal`，已修复 PTY 模式解析与已支持模式的输入处理、运行中的窗口调整、虚拟终端输出换行/流合并，以及 `ss` 使用 Persona 端口。输入仍仅进入有界虚拟解释器，没有系统 PTY、主机 shell、进程执行或出站网络访问。支持的虚拟终端行为不是完整 POSIX TTY/readline 实现：未知但格式合法的模式按 RFC 允许忽略；终端宽字符显示、作业控制、完整 raw-mode 程序不在本轮范围。

新增真实 SSH 客户端测试覆盖关闭回显、CR 与 CRLF、退格、UTF-8 字符删除、Ctrl-C 后恢复、Ctrl-D、stdin 半关闭、运行期间 resize、错误请求拒绝、单通道输入超限及取消时的退出。解析/输入工作量均有上限，反复编辑或中断不能无限绕过会话输入预算。

`go test -race ./internal/terminal -count=1 -timeout=90s`、`go vet ./internal/terminal`、`git diff --check` 已通过。测试记录见证据目录 `validation.txt`。其他模块的全库测试、正式环境部署和第三方工具差分验收由主任务另行处理，此文不声称已完成。

调查时曾观察到半关闭后的空输出，最终定位为探测脚本让 stdout/stderr 的两个并发复制共享未加锁 bytes.Buffer，已改为独立缓冲区，**不是已证实的产品半关闭缺陷**。早期 JSON 只用于它确实呈现的 ECHO/window-change/ss 现象，不把空捕获当服务器行为。

所有第三方脚本和本地一次性探测源码已以 `.txt` 结尾保存，不能作为 Go 构建包。原始 SHA-256 保留于 manifest。`local-state-*` 是仅含合成密钥与本机测试数据库的临时目录，已按目录 `.gitignore` 排除；自动执行策略拒绝其清理后未继续删除，也不将其作为交付证据。
