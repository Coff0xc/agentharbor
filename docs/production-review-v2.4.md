# 单机公网部署复核与验收范围

这份记录区分本次已核实事实与真实生产宿主仍需执行的验收。本轮没有登录云主机、部署容器或开放公网端口；已读取本地配置、查询官方文档/源码和镜像Registry，编写只读检查脚本。不能把本记录当作生产已验收。

## 当前四服务、双网桥边界

当前 Compose 包含四个服务：`control`、`sensor`、`terminal` 位于 `br-ah-public`（172.30.80.0/24），`aidecoy` 独占 `br-ah-ai`（172.30.81.0/24）。每个容器只接一个网络。`control` 的9000和 `aidecoy` 的9083仅发布到宿主127.0.0.1；AI API由宿主Caddy的8443入口代理。本文脚本验证容器与网桥配置，Caddy证书、实际外部8443访问以及宿主其他监听仍需单独验收。

`deploy/standalone-egress.nft` 的 inet input/forward 链允许两个桥上已建立连接的回复，允许public桥内节点到中心通信，阻止其余来自两个桥的新宿主、跨桥和外部连接。AI服务不通过网络连接中心；中心以只读卷读取AI journal。四个服务各有独立可写 `/data` 卷，中心另将AI卷挂为只读 `/ai-data`；中心和SSH服务只读挂载同一场景目录，AI服务仅挂其中的哈希网关配置。共享public桥不是单服务微隔离：public侧服务之间仍可建立连接，其应用认证与请求限制继续承担边界。

仅有桥上的input/forward规则仍不能覆盖由Docker守护进程从宿主网络命名空间发起的DNS转发，因此所有runtime明确禁用继承的外部DNS路径。

Docker官方网络文档说明用户定义网络使用嵌入DNS，外部查询转向宿主配置的DNS。进一步核查固定Moby提交 `645f1c4c50c2d98934d5b099d65811f0f0e71129`：

- `resolvconf.TransformForIntNS` 将继承自宿主的nameserver标为HostLoopback；这里不只指127.0.0.1，标记表示从宿主网络命名空间访问。
- `resolver.dialExtDNS` 对该标记直接在宿主拨号；显式DNS override则进入容器网络命名空间拨号。
- 因此只审查桥的input/forward规则不足以保证DNS不外传。

当前四个runtime都已明确配置 `dns: [127.0.0.1]` 和 `dns_search: ['.']`。Docker内部的同网服务名解析仍由127.0.0.11提供；外部转发的上游127.0.0.1按override在容器自身命名空间访问，那里没有DNS服务器。不要把127.0.0.11自身设置为上游。该配置须用实际Docker版本验证，不能仅凭上游源码代替目标宿主运行结果。

## 安装与镜像核查

Docker官方Debian安装页面列出Trixie13支持，官方 `download.docker.com/linux/debian/dists/trixie/Release` 本轮HTTP200。生产应使用官方apt源与密钥环，选择并记录实际可用的Docker/Compose版本，避免在生产主机运行便利安装脚本。安装前检查现有软件和iptables规则，不能把卸载冲突包的文档命令不加判断应用到已有业务主机。

Docker原生nftables后端官方标为experimental；本版不顺便切换后端。Docker的iptables/iptables-nft后端与我们独立inet表共存，需验证有效hook及启动顺序；不要修改Docker管理的表，也不要以UFW规则替代published-port检查。

Registry真实响应已保存至 `docs/evidence/production-v2.4/registry-checks.json`：

| 镜像引用 | 本轮结果 |
|---|---|
| `golang:1.27.4-bookworm@sha256:b754301872c53d3dff666ec39e3fae971dc6f5ecd5a9b01fdefabbebb0f59901` | manifest HTTP200，响应摘要匹配 |
| `gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab` | manifest HTTP200，响应摘要匹配 |
| 可变 `golang:1.27.4-bookworm` tag | 现指向 `sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34`，与固定值不同 |

固定digest仍可获取，tag漂移不是必须换digest的理由。以上只验证manifest可取得，没有声称镜像已经拉取、构建成功、镜像无漏洞。主机Debian13与容器用户态Debian12不是同一层，无需为了主机版本机械替换基础镜像。

## 实际宿主检查

新增 `scripts/verify-deployment.py` 从真实Linux宿主执行，依赖root、Docker CLI、nft、nsenter、systemctl、宿主Python3。示例：

```sh
sudo python3 scripts/verify-deployment.py --project agentharbor-production
```

脚本不会部署、改规则、读取env文件、读取Docker Config.Env、读取数据库、访问云API或请求元数据内容。它通过受限Docker inspect投影检查运行时配置，通过netns中的宿主Python发送少量连接/健康/DNS探测；这些探测可能计入运行日志。适用范围是上述四服务、双桥、固定IPv4子网配置；变更拓扑、启用容器IPv6或增加服务要更新验收配置，不能跳过失败直接放行。

检查包括：

- 容器健康、非root、read-only、cap_drop ALL、no-new-privileges、资源上限、受限tmpfs与挂载。
- 显式DNS override、两个专属bridge、固定子网/网关、无意外同网容器、管理端及AI上游仅绑定127.0.0.1、无意外端口发布。
- 四个写卷彼此独立，中心AI证据挂载只读且对应AI写卷，场景只读挂载指向同一编译目录。
- inet input/forward规则语义与防火墙systemd启用/运行状态、Docker Requires/After顺序。语义检查遍历接口及连接状态的等价类别，支持等价拆分规则；未知表达式失败退出，需要人工复核。
- public侧容器内的control服务名解析、AI容器内的aidecoy服务名解析、全部容器外部UDP/TCP DNS失败；NXDOMAIN是响应路径证据，不能当作隔离成功。
- 宿主bridge gateway、外部IPv4/IPv6、常见IPv4/IPv6云元数据地址的TCP连接拒绝；只建立连接，不发送元数据HTTP请求。无路由结果说明当时不可达，不能代替未来启用IPv6后的复测。
- 节点到control的健康连接、本地HTTP健康、Docker记录的SSH健康，以及AI和其余三个服务之间双向新TCP连接均失败。

返回0仅表示这些检查通过，非0表示失败或未完成。无法运行/结果不明确时失败退出；连接被拒绝也不被自动当作防火墙成功，因为目标可能没有监听。其外部TCP目标默认Cloudflare公共地址，仅用于连接测试，可用 `--egress-ipv4` / `--egress-ipv6` 替换为我们拥有且确定监听443的测试端点。上线门禁最好使用自己的双栈测试端点及权威DNS日志再次验证没有回连。

本轮只运行脚本11项本地自测和Python语法检查，尚无真实宿主结果。自测覆盖等价防火墙规则、AI出口和跨桥误放行、未知表达式、DNS继承/NXDOMAIN、只读挂载、卷关联以及连接拒绝的歧义。完整生产验收还必须有外部机器测试允许的公网端口、禁止的管理端口、宿主管理SSH保留、重启后隔离仍生效、断线恢复、告警与证据事件闭环；这些不是脚本当前覆盖的事项。

## 备份、回滚与密钥

已有中心backup采用SQLite `VACUUM INTO`，应在运行进程中通过现有CLI调用并复制生成的备份，不能直接复制WAL模式下的live.db作为一致快照。备份先写专用受限目录，记录SHA256、镜像digest、schema版本与生成时间，再复制到独立存储；不要把含密钥/证据的文件提交仓库。

新增AI `decoyjournal` 也提供 `Backup(ctx, destination)`，在运行中的只读SQLite连接上执行 `VACUUM INTO` 生成独立一致快照，包含已提交WAL数据，拒绝覆盖目标。只读连接使用 `mode=ro`，不使用禁止备份输出的 `query_only`，仍由SQLite拒绝源库写入。`ReadOnly` 不创建缺失数据库/父目录、不改变权限；活动库的WAL/SHM须可访问，不能对活动WAL库使用 `immutable=1`。已完成包级测试：只读连接拒绝SQL写入、并发读取观察到新WAL数据、快照包含已提交事件且不包含后来的事件、备份前后源DB/WAL字节不变。Windows本地测试不等同于Linux只读卷上的实测。

Journal将完整事件Fernet加密，peer、UA、摘录和原始body摘要不以明文存储；可检索元数据包括场景/版本、投放/凭据ID、事件ID、操作及时间。容量保存在数据库中，达到上限后拒绝新事件而不删除旧证据，完全相同事件的重试仍成功；同ID不同内容拒绝。重新打开写库必须使用原容量和密钥，调整容量需单独迁移流程。当前没有自动过期清理，运维必须监测剩余容量、按保留策略导出和轮换，不能将“有容量上限”理解为“已有完整保留期管理”。

配置与密钥必须在数据库之外另做受限备份：中心审计密钥、节点证据密钥/配置、SSH host key、镜像digest以及新增诱饵注册表和独立journal。一个数据库的备份不能替代所有独立数据库和队列卷。需要一致业务恢复时先暂停新会话/写入，记录各独立存储的检查点，再分别用其一致备份接口生成文件。

升级先备份并完成一次离线恢复演练，再中心和单节点灰度，随后扩展。当前Restore要求空目标目录、SQLite integrity_check、支持的schema及原审计密钥验证审计链。旧镜像回滚不能直接读升级后的schema；恢复升级前快照到新卷/空目录，保留升级后证据供单独调查，不覆盖。正常停止不使用 `down --volumes`。

`agentharbor-egress.service` 和宿主入口防火墙单元都没有删除规则的 `ExecStop`；停止单元本身不会清空已装载的表，重载采用检查后的单次 nftables 事务替换。Docker 的 `Requires` 和 `After` 同时包含两个防火墙单元，安装脚本先写入两份单元再安装依赖配置，任一启动失败都会阻止随后启动 Docker。已有运行实例不会因安装依赖自动完成重启验收。主动删除或变更规则前仍须停止相关探针，且启动顺序不能保证规则永远存在：纳入监控并复测主机重启、Docker重启与防火墙维护过程。

## 一手来源与证据

官方URL、下载文件与SHA256在 `docs/evidence/production-v2.4/official-sources.json`：Docker Debian安装、network DNS、nftables后端文档；Moby固定源码resolver、sandbox DNS和resolvconf保存为 `moby-*.go.txt`，避免进入Go应用包扫描；Docker Trixie Release、Go发布JSON。Registry检查另有manifest原文与registry-checks.json。资料只用于研究，不会执行下载的源码/文档。

部署变更由主任务实现；本文与当前本地四服务配置一致，但不代表已通过生产验证。
