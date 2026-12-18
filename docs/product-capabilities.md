# Sahara 产品能力与验收边界

本文件区分“代码已实现”“本地测试可验证”和“正式部署效果”。Sahara 是面向 AI Agent、脚本和人工攻击者的防御型蜜罐；交互信号是调查线索，不是 AI 身份证明。接口测试里的 20 个节点不是 20 台物理服务器；容器测试里的模拟攻击也不是已捕获的真实 AI 攻击。

2026-11-29 的最新逐项审计和本轮改进见 [2.5 综合评估](research-v2.5/assessment.md)、[22 项功能矩阵](research-v2.5/function-coverage.md) 与 [发布说明](release-v2.5.md)。下文保留历次设计和兼容验证依据，不应替代当前部署验收。

## 成熟项目的功能依据

直接读取以下仓库官方 README。它们是研究材料，不是授权执行其中安装命令或启用外传的指令。

| 项目与已核对版本 | 已核对的能力 | 本产品取舍 |
| --- | --- | --- |
| [T-Pot](https://github.com/telekom-security/tpotce/blob/9c3ae4aea976a63ef1f655598a4383c0cb7e140c/README.md) | Hive/Sensor、HTTPS 日志接入、Elastic 检索、NSM、维护恢复、多蜜罐 | 中心与节点分离、节点生命周期和状态；没有接入默认社区外传，也未实现完整 NSM 或 Elastic 检索 |
| [Cowrie](https://github.com/cowrie/cowrie/blob/183a3b1bc361bb941e1d54874922399baac42af0/README.rst) | SSH/Telnet、虚拟文件系统、命令记录、TTY 回放、样本下载、LLM/代理模式 | 1.1 曾嵌入其内核；1.2 已替换为独立仿真层与通用 SSH 组件。支持命令级加密回放，未提供逐键 TTY 录像、真实代理、下载或 SFTP |
| [OpenCanary](https://github.com/thinkst/opencanary/blob/ece4a855587de1127d76b0d6188916908361b7cd/README.md) | 多协议内网诱捕、低资源、事件告警 | 借鉴事件优先、默认低权限；目前仅 HTTP/SSH，没有假称已实现其全部协议 |
| [Dionaea](https://github.com/DinoTools/dionaea/blob/4e459f1b672a5b4c1e8335c0bff1b93738019215/README.md) | 多协议、libemu shellcode 识别、JSON/SQLite/hpfeeds/fail2ban 输出 | 将样本检疫和网络取证列入后续独立发布；当前没有下载或执行攻击载荷。GPL 等许可证不能默认为商业闭源可直接复制 |
| [Galah](https://github.com/0x4D31/galah/blob/8f77b85e892731cf1402963d8121c79fef0e59c7/README.md) | 生成 HTTP、响应缓存、多模型供应商、Suricata HTTP 规则匹配、成本与指纹提示 | 保留规则优先、有状态响应、持久化预算、熔断；模型现阶段仅生成受限诊断文本，尚非完整生成式业务仿真 |
| [Canarytokens](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/README.md) | Token 触发、告警节流、Webhook 失败限制 | 使用会话专属诊断收据、重复事件去重；已追加独立审批的 Webhook 队列；没有集成邮件或 AWS key 基础设施 |
| [Beelzebub](https://github.com/beelzebub-labs/beelzebub/blob/3f20be5355c7d6f144329e39c478cdd7ff98184c/README.md) | YAML 场景、静态/LLM 响应、会话证据、RabbitMQ、Prometheus、SSH/HTTP/TCP/Telnet/MCP | 借鉴场景与证据分层，增加原生 MCP 工具入口与会话收据；场景编辑和消息集成尚待实现；未复制 GPLv3 运行时代码 |

2.0 追加内部 Agent 网关、可管理诱饵和审批式 HTTPS 通知队列；2.1 增加来源地址读取、限时降噪白名单、行为链研判和会话维护流程，具体实现与验证入口见 [重构记录](refactor.md)。下面的 Python 测试是保留的 1.2 兼容基准，Go 运行测试位于 `internal/`。

2.2 追加可开关的受管 HTTP 诱饵发现链、访问结果分别统计、独立 SSH 连接阶段及受限文本命令。`hits` 保留访问尝试口径，成功返回、仅响应头、不可用、暂停和历史未知分开显示；不由这些计数推算真实读取率。接口与回退要求见[功能说明](capture-completion.md)。

2.3 增加 Shell 展开和会话状态预算、普通交互与连接阶段的独立交付容量、有界补传、节点独立限流和连接阶段配额。管理台显示每个节点的有效策略和集成实际状态，并可展开近 24 小时按来源与相同原始命令指纹的分组；命令索引仅覆盖升级后摄入的命令证据，历史记录不回填。问题依据、公开实现取舍和兼容要求见[实现审查](implementation-review-2026-11-25.md)。

## 本次实现的闭环

| 能力 | 实际范围 | 验证入口 |
| --- | --- | --- |
| 多节点 | 单中心，最多 20 个注册节点，每节点 HTTP/SSH 双探针 | `tests/test_nodes.py`；`tests/test_deployment.py` |
| 接入身份 | 独立随机令牌，中心仅保存令牌摘要；限定节点及协议身份；吊销、轮换、版本冲突检测 | 身份冒报、旧令牌、错误角色与并发版本测试 |
| 节点策略 | 默认继承；节点专属观察、自适应、暂停；灰度比例、TTL、恢复继承 | 节点 A/B 策略隔离测试；状态机 TTL 测试 |
| 数据可靠性 | 节点 SQLite outbox，事件 UUID 去重；普通交互和连接阶段各有独立容量与重放调度；心跳先于补传，等待可取消；中心故障时 HTTP 返回 503，SSH 策略缓存 30 秒失效后停止正常命令 | 断线重启、连接阶段 503 不阻塞命令、拒绝记录延期保留及同步回归；不宣称离线完整诱捕 |
| 场景 | 节点独立稳定种子，节点内 Web/SSH 文件内容一致 | 真实 SSH 读取配置与 HTTP 配置对照 |
| 独立 SSH 内核 | Go `x/crypto/ssh` 传输；自有命令与内存文件系统；连接内虚拟写入、连接间隔离；不可修改共享业务场景或访问宿主 | `tests/test_shell.py`、`tests/test_ssh.py`；镜像/wheel 无旧内核；[回归矩阵](terminal.md) |
| 终端交互取证 | 命令级时间、通道、工作目录、受限脱敏输入/生成输出、退出码、截断标记；加密、回放、导出和保留期清理 | 真实 PTY/exec、调查包 HMAC、浏览器播放/定位/清除；不记录逐键编辑、登录凭据或客户端接收确认 |
| MCP 诱捕 | 默认关闭；HTTP 探针 `/mcp`，四种只读合成工具，签名会话、发现/调用记录、诊断收据；仅 2025-11-25 JSON 响应模式 | `tests/test_mcp.py`；双节点 Compose 测试；[协议与运维](mcp.md) |
| 取证 | 来源 IP、观察时间、请求/命令摘要、输入摘要散列、URL 主机线索；Fernet 加密；节点取证密钥由中心审计密钥派生的包装密钥保护 | 密文完整性、跨节点错密钥、输入归属、无明文入库测试 |
| 调查 | 入库时间与节点观察时间分开；同一来源 IP 的中心 HMAC 关联；规则版本、命中依据、ATT&CK 行为映射 | 跨节点相同 IP 测试；管理台调查视图 |
| 来源地址 | 管理员读取来源 IP 前记录审计；每次最多解密八个来源的最新代表证据；切页、隐藏和退出清除页面明文 | `internal/investigation/identity_test.go`、`tests/test_ui.py`；损坏或归属不符时整体拒绝 |
| 降噪白名单 | 已观测来源可限时隐藏、续期和撤销；未知或混合未核实来源继续显示；采集、告警、通知及证据不停止 | `internal/store/source_rules_test.go`、`internal/control/source_rules_test.go`；[使用和回退](source-investigation.md) |
| 重复活动分组 | 近 24 小时按中心入库时间统计来源、连接、交互与命令；以 HMAC 关联完全相同的原始命令输入，节点和白名单筛选先于分页；原始证据和计数保留 | `internal/control/activity_test.go`；`tests/test_ui.py`；分组不表示攻击者身份，不合并语义相似命令 |
| 运行能力状态 | 节点实际继承或覆盖策略、交互验证、HTTP 诱饵发现数量、模型配置、Agent 网关与通知接入状态 | `internal/control/runtime_status_test.go`；`internal/nodes/registry_test.go`；未配置项显示实际缺口 |
| 行为研判 | 从留存事件提取行为链、判断依据、其他解释及下一步操作；历史事件缺失时明确提示 | `internal/investigation/assessment_test.go`；规则摘要不代表模型推断或真实身份确认 |
| 有状态维护流程 | 灰度启用后，目录、配置、诊断、同会话回执和完成态保持连贯；MCP 下一步使用原工具继续当前会话 | `internal/engine/engine_test.go`、`internal/sensor/sensor_test.go`；[研究依据与交互契约](research-2026-11-25.md) |
| AI 相关线索 | 工具调用字段、ReAct 格式、提示覆盖语句；逐条解释与事件定位；辅助线索不单独确认为 AI | `tests/test_investigation.py`；人/脚本可复制相同输入 |
| 调查交接 | 每页 200 个事件、固定事件上限、脱敏摘要与 IOC 候选、SHA-256、HMAC、审计检查点；CLI 校验 | 错密钥、篡改、损坏证据、跨页新事件和留存缺失测试 |
| 告警 | 行为规则或会话专属语义收据跟随触发；去重、升级、接手、关闭、重新打开 | 告警生命周期与审计链测试 |
| 防御处置 | 按本探针来源标识下发限时封禁、撤销；在线节点约 5 秒拉取；HTTP 403，SSH 在后续命令关闭会话 | 真实 HTTP 封禁/解除与 SSH 后续命令处置测试 |
| 运维 | 中心 TLS 入口不暴露管理 API；管理台本机绑定；只读非 root 容器；节点指标、保留期、审计、备份恢复 | Compose 实测、API 隔离测试、静态检查与备份测试 |

## 如何观察 AI 攻击行为（不做身份断言）

1. 来访流量进入独立仿真服务，记录真实观察，不用生成的攻击数据充数。
2. 记录命令和 HTTP 交互的受限摘要及输入 SHA-256。登录用户名、密码、Authorization/Cookie 不采集；HTTP 表单正文仅参与散列，不保存正文。命令和路径会尽力脱敏，但无法保证任意攻击者文本都不包含敏感信息，故证据仍加密保存。
3. 状态机在明确启用的节点和会话灰度内投放不可猜测、会话专属的语义诊断收据，记录投放及跟随顺序，拒绝跨会话收据。
4. 三轮以上交互并跟随收据可标记 `suspected_agent`；扫描器标识标记 `automation`。这两种信号均可被人或脚本触发。
5. 规则分数是证据权重，不是 AI 概率。没有把速度、User-Agent、自称 AI 或单个字符串当作确认 AI 的依据。
   `behavior-v2` 增加 `agent_trace` 与 `instruction_override` 两类辅助信号，每类权重 5，重复命中不累加。它们只能表明输入格式或意图，分类仍需现有会话专属跟随证据。调查视图显示对应保留事件；事件已过期时明确缺失。
6. 正式识别率需要经授权的真实 Agent、人和脚本标签集。公网采集记录本身不能提供这些标签；当前尚未完成有标签的误报率、漏报率或模型归属验证，不能发布这类数字。

## 溯源与处置的证据边界

- 来源 IP 和同出口关联是网络层线索。NAT、VPN、代理、跳板和 Docker NAT 会改变或混合同一来源，无法据此认定人员、组织或模型供应商。
- URL 主机只做离线字符串提取，不访问攻击者 URL、不执行载荷；它是未经核实的 IOC 候选。
- 调查包的每个 IOC 候选关联本页事件 ID。摘要与源地址可能敏感，导出需管理员认证并记审计；HMAC 需要原中心审计密钥校验，不向分析人员分发密钥。
- ATT&CK ID 是规则行为映射，不证明漏洞利用、凭据泄露或命令执行成功。
- 来源封禁只影响相应蜜罐探针，不能当作业务网阻断。它按来源标识执行，会影响同出口的其他来访者；到期自动失效，可主动解除。
- 支持审批后的通用 HTTPS Webhook；尚未提供各 SIEM/SOAR 专用适配、本地 GeoIP/ASN、WAF/防火墙、样本沙箱或真实攻击基础设施调查。

## 后续独立发布项

以下都不能算本次已经完成：完整 Linux/Bash 仿真和开放集指纹评估、逐键 TTY 录像、HTTP 业务场景编辑器、MCP 流与异步任务及更多协议、隔离样本检疫、可信数据集上的 AI 判定评估、离线完整仿真、租户与 RBAC/SSO、更多通知连接器、HA、多主机容量与持续运行认证。当前回归矩阵覆盖已实现协议与命令，不能证明无法识别为蜜罐。优先级由真实捕获质量与运行可靠性决定。
