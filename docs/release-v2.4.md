# AgentHarbor v2.4 发布与回滚说明

v2.4 的第一版交付是 SSH／Web 配置诱饵到受控 AI API 的可观测路径，以及 SSH 证据队列的容量与重试改进。它能将合成凭据的使用关联到场景、版本和投放位置。本文描述源码已实现的行为与发布步骤；发布必须另附目标宿主的验收结果、镜像摘要和备份记录，不能把 CI 或本文当作生产验收证明。

## 第一版实际能力

| 能力 | 本版实现 | 需要保留的边界 |
| --- | --- | --- |
| 业务场景 | `scenario generate` 校验 2—4 个角色、角色引用、1—32 个投放点并生成一致配置；每个投放点有独立随机凭据及有效期 | 必须包含且只包含一个 AI 角色；角色图是声明和内容校验，不是动态网络编排器；尚无 AI 推荐蜜罐或拓扑编辑流程 |
| SSH 诱饵 | `TRAP_SCENARIO_BUNDLE` 与 `TRAP_SCENARIO_ROLE` 将指定角色的配置放入虚拟文件系统 | 不读取宿主同名文件；不是完整真实操作系统；standalone 固定选择 `ops` 角色 |
| Web 诱饵 | 部署脚本通过已有 HTTP 诱饵 API 发布配置，并把实际 `/lures/...` 路径记录到 `publications.json` | 声明中的文件路径不等于实际 Web 发布地址；验收应使用 publication 映射 |
| AI API | 支持 `GET /v1/models`、`POST /v1/chat/completions` 和基本文本 SSE；先持久化观察事件，再返回合成结果 | 固定文本响应，不提供真实推理、不转发真实上游、不执行请求中的 URL／工具；不承诺覆盖完整兼容 API |
| 事件与证据 | 记录凭据验证／推理请求、投放关联、来源 IP、客户端和请求结构；完整事件加密入独立 SQLite journal | 事件说明凭据曾被使用；不能认定操作者是 AI，不能把请求中的模型名当作攻击者实际使用的模型 |
| 管理端 | AI 诱饵页面展示场景、容量和最近 100 条事件；敏感详情读取须经过认证并先写审计事件 | 列表隐藏 IP、UA 和摘录；分类为 `unassessed`；未实现 AI 识别准确率、模型／框架归因和完整策略吊销／轮换 UI |
| 可靠性 | 独立 SSH 生命周期容量；持久化 429／503 重试期限、队列顺序与分通道公平调度 | 本地队列仍有容量；无限期断网时不能无限接收，也不能恢复从未成功持久化的事件 |

生成目录包含 `spec.json`、`bundle.json`、`gateway.json` 和 `configuration-backup.zip`。Bundle 和 ZIP 含有用于诱饵的合成明文 key；网关配置仅存 key 哈希。生成器拒绝覆盖已存在目录，单个文件排他创建，但整个目录不是原子发布事务；失败后可能留下不完整新目录，必须检查并换用完整的新版本目录。

场景文件加载拒绝未知／重复字段、错误大小写、路径冲突和凭据跨投放绑定。凭据最长期限为 365 天。存在注册表撤销原语，但当前没有管理端完整撤销工作流或热加载；场景变更需将相关文件作为同一版本部署并重启有关服务。

## 本版单机边界

生产模板为 `deploy/compose.standalone.yaml` 加 `deploy/compose.admin.yaml`，面向专用 Linux 单机。旧的根目录 Compose、hub／node 模板继续保留，其拓扑不会因升级镜像而自动增加 AI 服务、证据卷和场景挂载。

| 入口／组件 | 默认位置 | 用途 |
| --- | --- | --- |
| 宿主管理 SSH | TCP 22 | 运维登录，与蜜罐 SSH 独立 |
| HTTP 蜜罐 | TCP 80 | 配置诱饵发布与 HTTP 观察 |
| SSH 蜜罐 | TCP 2222 | 虚拟交互与配置诱饵 |
| 管理入口 | HTTPS 443 | 访问门禁、管理认证、审计 |
| AI API 入口 | HTTPS 8443 | Caddy 仅代理支持的 AI 路由 |
| control／AI 上游 | 宿主 `127.0.0.1:9000`／`127.0.0.1:9083` | 不直接开放公网 |

`control`、`sensor` 和 `terminal` 位于 `br-ah-public`；`aidecoy` 独占 `br-ah-ai`，不通过网络向中心送证据。中心以只读卷读取 AI journal。运行容器使用非 root、只读根文件系统、资源上限和禁止提权配置，但 public 网桥中的服务并非逐服务网络隔离。

出口边界依赖宿主 nftables、Docker 启动顺序以及显式 DNS 设置；仅复制 Compose 不等于完成隔离。改变桥名、网段、代理位置或启用 IPv6 后必须重新验收。停止或替换防火墙前先停止诱捕服务，避免运行中的容器失去出口限制。详见 [单机部署复核](production-review-v2.4.md)。

这是单机、单 journal 写入者的部署。数据库、磁盘、Docker 和宿主共用故障域；没有无缝故障转移、跨机复制、多写者接管或承诺的恢复时间。备份和恢复演练不能替代这些能力。

## 新配置与容量

| 配置 | 本版要求／默认值 |
| --- | --- |
| `AGENTHARBOR_IMAGE`、`TRAP_ACCESS_IMAGE` | 发布时固定到已验证镜像 digest；standalone／admin 的默认 tag 为 `agentharbor:2.4.0` |
| `TRAP_SCENARIO_DIR` | standalone 必填，完整编译场景目录的绝对路径 |
| `TRAP_HUB_ENV_FILE`、`TRAP_NODE_ENV_FILE`、`TRAP_AI_ENV_FILE` | 分别为中心、采集节点、AI 证据配置文件；与 Compose 的 `--env-file` 插值文件不同 |
| `TRAP_AIDECOY_EVIDENCE_KEY` | 独立 Fernet key；中心读证据与 AI 写证据使用同一值，单独备份 |
| `TRAP_AIDECOY_DATABASE`、`TRAP_AIDECOY_GATEWAY` | 中心读取 AI 数据与网关配置的路径；standalone 已配置 |
| `TRAP_AIDECOY_TRUSTED_PROXY` | standalone 固定为 `172.30.81.1`；仅可信代理可提供转发来源 IP，变更必须同步验证 |
| `TRAP_SSH_LIFECYCLE_MAX_EVENTS` | 中心全局生命周期阶段事件容量，默认 100000 |
| `TRAP_SSH_LIFECYCLE_MAX_EVENTS_PER_NODE` | 单节点阶段事件容量，默认 100000，不能超过全局容量 |
| `TRAP_SPOOL_LIMIT` | 既有节点队列上限；普通事件、生命周期事件分别保留一份容量 |

生命周期的两个上限均允许 3—10000000，统计的是阶段事件而非会话数。`TRAP_MAX_EVENTS` 不再决定生命周期容量；旧安装若自定义了这个值，升级时必须显式选择两个新容量。默认值不会为每个节点预留等额份额。降低容量不会删除已留存记录。详细语义与指标见 [可靠性说明](reliability-v2.4.md)。

AI CLI 的 `--max-events` 默认 100000，standalone 也显式设为 100000。这个容量写入 journal 后固定；以不同容量再次打开写库会报错，修改启动参数不会扩容。达到容量后新观察请求返回 503，健康检查也返回 503，已有证据保留。当前没有自动清理、保留期任务、轮换或扩容接口。上线前应依据事件速率制定告警阈值、受控归档及离线迁移流程；不能用删除活动数据库解决满额。

摘录在模块／CLI 默认关闭；生产 standalone 显式使用 `--excerpt-bytes 256`，最大允许 512 字节。它是有限脱敏的摘录，并非完整任务上下文，也不能保证任意攻击者文本都已脱敏。确认部署所需采集范围后选择该参数；关闭摘录不会删除已存证据。普通列表不返回摘录，受限详情访问会留审计记录。

## 构建与发布门禁

`.github/workflows/verify.yaml` 保留全量 Go 单测、race、vet、覆盖率、漏洞检查和交叉构建，保留 Python 兼容回归与既有双节点／管理网关／浏览器验收，并新增：

1. 场景验收器的离线单测、部署隔离验收器自测、发布脚本语法检查。
2. 使用本次构建的真实 CLI 生成临时场景、AI env 和 Compose 插值文件；SSH 角色与 standalone 的 `ops` 对齐。
3. 校验所有 Compose 模板，包括必填场景目录和 AI env。CI 的 `2.0.0` 镜像名仅为旧验收测试保留的别名，与 `2.4.0` 指向同一次新构建。

上述 CI 场景 fixture 仅用于生成与配置解析，不会自动启动四服务生产拓扑，也不会证明公网路径、隔离、防火墙重启顺序或 AI journal 满容量恢复已经在目标机器通过。发布记录必须注明实际执行的测试、失败和未执行部分。

## 初次部署与已有安装升级

初次部署辅助入口是 `deploy/bootstrap-host.sh` 和 `deploy/provision-production.py`。它们面向专用 Debian 主机；provision 需要 Python bcrypt、Docker 和 nftables。安装包来源、宿主已有规则和软件冲突需按实际环境复核。provision 会写 `/opt/agentharbor`、配置宿主规则并启动服务，不是供任意已有主机直接重跑的通用升级器。

provision 接受 `--release`、`--image`、`--host`，应传已验证源码发布目录、固定镜像摘要和实际 TLS 主机名／IP。默认生成 `northstar` 场景，角色为 `ops`、`portal`、`inference`，凭据有效期 90 天；这不会自动仿真客户真实业务。先准备场景和一致性评审，再确认投放内容。

场景先生成到临时目录、严格校验后原子发布；已有场景每次重新校验。节点配置和发布清单采用原子写入。节点注册的数据库事务与配置文件写入仍不构成跨资源原子事务：若注册已提交但一次性响应丢失，脚本停止并要求恢复已备份的 `node.env`，不会自动轮换或覆盖证据密钥。首次注册前无备份时需单独核查中心节点状态并受控恢复，不能以删除活动数据库处理。Web 发布响应丢失时可通过同节点、同内容的唯一活动发布恢复清单，出现歧义则停止。

运行保障由两个本机 systemd 定时器提供：每日一致备份、每五分钟健康检查。健康检查核对七个容器、磁盘、备份时效、AI 容量与两个 TLS 入口；结果写入受限的 `health-status.json` 和 journal，不外发通知。先手动完成备份及恢复验收，再启用定时器。没有备份、备份超过30小时、AI容量达到80%、磁盘不足1GiB或15%、证书剩余不足48小时都会报告失败。已有备份不会自动删除，需要运营者处理归档和容量。

对已有安装按以下顺序升级：

1. 记录当前镜像摘要、Compose project 名、实际卷映射、env 文件、场景版本、SSH host key、证据密钥、防火墙与管理入口配置，以及中心计数、节点待发数和磁盘剩余空间。不要从目录名猜测现有卷。
2. 暂停新流量，给待发队列完成补传的机会，保存全套一致备份并复制到独立受限存储。备份应有哈希清单，且至少完成一次空目录／新卷恢复演练。待发不为零时要保留完整队列与其证据密钥，不能只备份中心。
3. 在新的版本目录生成场景；核对 `gateway.json`、`bundle.json`、发布映射和角色匹配。凭据不能指向真实业务权限；网关地址应指向受控 8443 入口。保存此前场景版本，更新 Web 发布需记录实际 locator。
4. 准备 `release.env` 和 `admin.env`，显式设置新生命周期容量、场景目录和独立 AI env。核对只读卷和非 root 读取权限，不以开放 secrets 父目录权限解决挂载问题。
5. 先校验并应用宿主网络边界，再更新中心、AI 服务，确认健康后更新 HTTP／SSH 采集服务和管理入口。保持宿主管理 SSH 22 的独立可用性。实际命令中的 project 和卷映射必须沿用现场核实值。
6. 在恢复完整暴露面之前完成下述验收并记录。发生失败先停止受影响入口，保存日志与证据，按回滚步骤处理。

默认生产目录的配置解析命令为：

```sh
docker compose --env-file /opt/agentharbor/release.env \
  -f /opt/agentharbor/deploy/compose.standalone.yaml config --quiet
docker compose --env-file /opt/agentharbor/admin.env \
  -f /opt/agentharbor/deploy/compose.admin.yaml config --quiet
```

用 `config --quiet` 避免把展开后的环境秘密输出到日志。单纯校验成功不表示启动或隔离成功。

## 目标机器验收

在拥有并管理的宿主运行 `scripts/verify-deployment.py`，确认四服务限制、双网桥、卷关联、代理上游仅绑定回环、DNS 与新建出站连接阻断、跨桥阻断以及 Docker／防火墙启动依赖。使用自己的确定在线 TCP／443 测试端点时传 `--egress-ipv4` 和 `--egress-ipv6`。脚本失败或无法判定都不能视为通过。

从独立受控测试机运行场景路径检查，例如：

```sh
python3 scripts/verify-scenario.py \
  --host OWNED_TARGET_IP \
  --bundle /restricted/scenario-v1/bundle.json \
  --publications /restricted/publications.json \
  --known-hosts /restricted/verified_known_hosts
```

`OWNED_TARGET_IP` 替换为实际自有目标，脚本把连接固定到它并校验 TLS。SSH host key 应独立取得并验证，也可使用脚本支持的 SHA256 pin。真实 SSH 路径依赖 Paramiko。脚本会读取 SSH／Web 配置并使用取得的 key 请求模型列表、JSON／SSE 接口，验证未知 key 被拒绝；流量携带验收标记且输出 `test_traffic: true`，不能作为真实攻击或 AI 识别统计。

还须人工核对管理端的场景／投放关联、敏感证据查看审计、外部无法直连 9000／9083、管理认证、宿主 SSH 22、重启后隔离、断线重试与积压恢复、备份恢复结果。检验未知／过期／撤销 key 的 401 不应误认为成功使用事件。新 journal 成功写入后才能返回成功响应；测试必须区分请求成功、事件落盘、中心可见这三个事实。

## 备份与回滚

中心 CLI 为 `agentharbor backup DESTINATION`，AI journal CLI 为：

```sh
agentharbor ai-backup --database /path/to/ai-events.db --output /restricted/NEW-backup.db
```

AI 命令从环境读取原 `TRAP_AIDECOY_EVIDENCE_KEY`，输出文件必须不存在。应由受限部署环境注入密钥，不把值写在命令行或报告。快照包含已提交 WAL 数据；复制活动 `.db` 文件不能替代一致备份。一次 AI 快照也不等于整个系统备份：中心数据库、HTTP／SSH outbox、SSH host key、全部 env／证据密钥、场景文件、发布映射、配置和镜像清单都需保留。多存储业务一致恢复需暂停新写入并记录各检查点。

回滚应先确定是程序问题还是数据不兼容：

1. 暂停新会话和 AI 新请求，保留防火墙；停止相关写入服务前完成可行的最后补传，并记录尚未送达队列。保存升级后的证据与队列快照。
2. 若已经在恢复演练验证旧版本能读取当前数据，恢复升级前的镜像摘要及配置后，先启动中心，再逐个恢复采集服务。旧版无 AI journal 服务时，保留 AI 数据与对应密钥供离线调查，不要求旧程序读取它。
3. 不兼容或未经验证时，不把旧程序直接指向当前数据。将升级前快照恢复到新的空目录／新卷；使用原审计／证据密钥验证完整性，保留升级后数据和配置。中心 `restore` 要求空目标并验证支持的 schema 和审计链。AI journal 无对应的一键整机恢复编排，需单独验证恢复库及原密钥。
4. 恢复原来的安全边界、配置及业务路由后，再做管理认证、SSH／HTTP 路径、队列和健康检查。不得通过 `down --volumes`、删除数据库、覆盖当前证据或撤销出口规则来完成回滚。

本版 outbox 增加 `blocks_lane` 列及索引。旧程序可读取旧有字段，但不会遵守新增的通道阻塞期限；降级可能恢复频繁重试。不能并发运行旧、新采集进程操作同一队列。其他 schema 是否兼容须按目标版本验证，不能从“增加一列”推断整个产品可无条件降级。

回滚完成不代表升级期间的新增事件自动合并到旧快照；它们应保留为独立证据，后续通过经过验证的流程处理。实际恢复点、丢失窗口与恢复耗时必须由演练或现场记录给出。
