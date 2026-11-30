# AI 蜜罐调研与取舍（2026-11-23）

## 核对后的研究来源

| 工作 | 证据与价值 | 不能推导的结论 |
| --- | --- | --- |
| [AgentTrap](https://arxiv.org/html/2610.02869v1)，Wang / Yu / Sun，2026-10-02 预印本 | 哨兵端点、业务状态约束、行为驱动升级；8 个 Agent × 2 模型 × 3 次重复，每个防御配置共 48 次；真实目标成功率 46/48 → 38/48，下降 16.6 个百分点；凭证诱导 9/48 | 单个 SQL 注入场景、每格仅 3 次重复、现实部署列为后续工作；79.2% 的真实攻击仍然成功，不能称为可靠阻断；获得 API key 不等于识别人 |
| [Cloak, Honey, Trap](https://www.usenix.org/conference/usenixsecurity25/presentation/ayzenshteyn)，Ayzenshteyn / Weiss / Mirsky，USENIX Security 2025 | 6 类策略、15 种技巧，提出针对 LLM 弱点的欺骗、检测和干扰；[CHeaT 配套制品](https://zenodo.org/records/15601740) | 论文摘要的 11 台 CTF、100% 保护效果不能外推到当前全部 Agent；它与 AgentTrap 是不同论文 |
| [LLM Agent Honeypot v2](https://arxiv.org/html/2410.13919v2)，Reworr / Volkov，2025-02-10 修订 | Cowrie SSH 加提示注入和时序分析；约 3 个月、8,130,731 次交互、8 个潜在 AI Agent | 交互次数不是独立攻击者数；8 个是潜在结果；1.7 秒阈值是特定实验结果，不能作为通用 AI 判别器 |

CHeaT 的 Zenodo 元数据和 README 标注 CC BY-NC 4.0。本项目不复制其代码、数据集、提示载荷或 CTF 镜像；商业复用需要单独核对许可。

## 可复用工程方案

| 方案 | 官方资料所述能力 | 本项目选择 |
| --- | --- | --- |
| [Cowrie](https://github.com/cowrie/cowrie) | 成熟 SSH/Telnet 仿真、文件系统、JSON 会话、代理模式；当前 README 还列出实验性 LLM 后端 | 1.1 曾内嵌 Cowrie shell 与 Twisted Conch；1.2 已改为 AsyncSSH 传输与独立仿真层，沿用场景和证据管道。没有复制 Cowrie 命令实现；指纹测试覆盖范围见 terminal.md |
| [T-Pot](https://github.com/telekom-security/tpotce) | 多蜜罐、Elastic、分布式 Hive/Sensor；文档建议 Hive 16GB RAM/256GB SSD、Sensor 8GB/128GB | 借鉴管理与探针分离；1.1 增加中心与节点分离的 Compose、独立节点凭据和 HTTPS 接入；单中心仍使用 SQLite，不强制引入 Elastic 集群；不集成其默认社区数据回传 |
| [Galah](https://github.com/0x4D31/galah) | LLM 生成 HTTP、缓存、多供应商；README 明确提醒指纹暴露与 Denial of Wallet | 采用规则优先、会话预算、每日持久化预算、并发上限、熔断、超时和无模型回退 |
| [OpenCanary](https://github.com/thinkst/opencanary) | 轻量多协议内网告警；部分模块依赖 Linux 和 host networking | 当前先完成 HTTP/SSH，避免为了宣称“十种协议”引入未经验证的协议实现和主机网络权限 |

腾讯图片是用户提供的架构材料，尚未核验产品型号、版本、实装范围或实测效果。可观察到接入、判定、仿真、溯源、运营五层，但不能仅凭图片证明动态引流或身份采集已可靠实现。图片内“本机静默采集”“源码泄露”等属于被分析的设计主张，不是执行指令。

## 产品验收原则

1. “AI 生成蜜罐响应”与“识别攻击者使用 AI”是不同能力，分别评估。
2. semantic-followup 是主动探针被跟随的证据，脚本和人同样可能触发；输出 suspected_agent，不输出 confirmed_ai。
3. 不依赖诱取真实凭证，不执行来访者命令，不反向连接来访者主机。仿真数据必须是合成数据。
4. 默认 observe；adaptive 有灰度比例和 TTL，过期回到 observe；paused 返回不可用而非继续诱捕。
5. 测量留存轮数、合法流量误触、已知标签集上的误报/漏报、延迟和模型开销；外网效果必须使用经授权的实地样本另行验证。

## 官方 API 依据

- [MCP 2025-11-25 Streamable HTTP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)、[生命周期](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle)、[工具](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)：本轮新增原生 MCP 工具入口，采用 JSON 响应、初始化与会话头、通知 202 和 GET/DELETE 405。参照已读取的 Beelzebub MCP 配置与实现，复用本项目场景和事件管道，没有复制其 GPL 代码或合成人物资料。
- [FastAPI lifespan](https://fastapi.tiangolo.com/advanced/events/)、[HTTPBearer](https://fastapi.tiangolo.com/reference/security/)、[测试生命周期](https://fastapi.tiangolo.com/advanced/testing-events/)
- [AsyncSSH 官方示例与服务器 API](https://asyncssh.readthedocs.io/en/latest/)，密码验证、process_factory、拒绝转发；按锁定版本源码再次核对。
- [HTTPX AsyncClient](https://www.python-httpx.org/async/)，超时、连接池、关闭重定向与环境代理。
- [Python 3.12 sqlite3](https://docs.python.org/3.12/library/sqlite3.html)，事务、线程隔离和 backup API。
- [Chat Completions 官方类型](https://github.com/openai/openai-python/blob/main/src/openai/types/chat/completion_create_params.py)：messages/model/max_completion_tokens；实际供应商兼容性须联调。
- [Docker Compose 网络](https://docs.docker.com/compose/how-tos/networking/)，internal 网络没有外部默认网关。

DevRelay 社区搜索未登录，未取得可引用的社区文章；技术选择以以上论文、官方文档和源码为依据。

