# 官方蜜罐产品与安全团队仓库：v2.5 落地调研

核查日期：2026-11-29；本项目基线：`652d7b8`。本轮覆盖14个仓库，深读OpenCanary、Canarytokens、Koney、Cowrie、T-Pot及ggcanary的关键源码/部署配置。没有运行上游安装脚本、创建云资源或接触生产。

`web.run`搜索和页面读取连续返回空结果，因此改用GitHub官方API、`git ls-remote`与固定提交raw文件核查。所有仓库元数据、默认分支提交、含时区的获取时间、原始URL、内容SHA-256保存于[证据目录](../evidence/research-v2.5/vendor/)，正文链接固定到核查提交。`pushed_at`是仓库活动时间，不是最新版本发布日期，不能据此断言稳定版。部分默认分支提交与11月25日研究相同；这次补的是实际交付契约和故障边界。源码/许可为研究证据，未复制进运行代码。

下载的87份原始源码、配置和说明均以`.txt`结尾保存，防止构建及检查工具把研究样本当作本项目代码；只有文件名调整，内容字节与SHA-256保持不变。`source-manifest.json`的`path`保留上游路径，`saved_as`记录实际本地文件名。

## 本轮最值得实施的三项

| 顺序 | 最小交付 | 对应当前缺口 | 验收门槛 |
|---|---|---|---|
| 1 | **通知聚合与证据采集分离**：按节点、规则、诱饵版本、来源引用建立短窗口聚合；保留首次/末次/计数及原事件ID。复用已有持久通知队列。 | 已有事件去重和通知重试，但没有同源时间窗口聚合；来源白名单只是显示筛选。 | 同窗口100个不同ID的事件全部保存，通知按规则聚合；节点/诱饵版本不能串组；重启、429/503、超时后能恢复；所有被抑制通知有计数，不把采集事件丢弃。 |
| 2 | **场景部署状态与删除确认**：逐角色/投放维护期望版本、实际版本、配置摘要、更新时间及部署/监测/清理状态；先做CLI和状态API。 | 当前生成2—4角色内容与部署验收已有基础，仍缺版本确认和完整轮换/撤销运营。 | 版本错配、离线节点、部分发布失败不能显示完成；撤销后逐节点确认并说明在途请求边界；清理失败保留待处理状态；重启后状态可恢复。 |
| 3 | **投放身份加可信自测链**：每个投放保留唯一凭据和位置映射；服务端生成限时自测任务，关联材料获取、凭据验证和第二跳事件。 | 现有脚本带接受测试UA，但UA可由任意访问者填写，不应据此排除真实告警。 | 伪造UA、跨任务/跨版本复用标记不能成为可信自测；成功读取与实际使用独立计数；原始证据永远保留；失败指出具体断点。 |

这三项按已有Go模块独立实现。参考Koney的条件/清理模型不意味着本轮引入Kubernetes；参考Canarytokens机制不意味着复制其代码；参考ggcanary的自测也不意味着本轮创建真实AWS凭据。节点离线仿真和归档仍是已有迭代计划中的较大可靠性任务，需要单独故障实验，不能被本表替代。

## 14个仓库比较

“成熟”描述项目定位和可复核交付结构，并非本轮完成其生产认证。许可列依据实际许可文件，不只照抄GitHub自动识别字段。

| 官方仓库 | 固定提交 / 仓库push日期 | 定位 | 可借鉴 | 当前取舍 | 许可核查 |
|---|---|---|---|---|---|
| [thinkst/opencanary](https://github.com/thinkst/opencanary/blob/ece4a855587de1127d76b0d6188916908361b7cd/README.md) | `ece4a855587d` / 2026-11-23 | 成熟轻量传感器 | 协议模块、稳定日志类型、按节点标识 | 官方容器用host网络；TCP日志重试耗尽会丢弃 | BSD-3-Clause |
| [thinkst/canarytokens](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/README.md) | `61f3e0c7790f` / 2026-11-26 | 成熟Token平台 | 触发历史与通知节流分开；多类诱饵 | AWS key发行服务已转私有；不是克隆即可全功能自建 | GPLv3正文加自定义澄清/例外 |
| [thinkst/canary-utils](https://github.com/thinkst/canary-utils/blob/8c45685c69753349182feca5bdb67bb6ac512f9c/README.md) | `8c45685c6975` / 2026-10-26 | 配套运维工具集 | 按主机/路径独立投放、导出、备份辅助 | 多数依赖Thinkst商业控制台/Factory API；不等于开源控制面 | MIT |
| [telekom-security/tpotce](https://github.com/telekom-security/tpotce/blob/9c3ae4aea976a63ef1f655598a4383c0cb7e140c/README.md) | `9c3ae4aea976` / 2026-11-27 | 成熟聚合平台 | Hive/Sensor、日志归一化、运维部署 | 资源较重；默认社区回传；部分组件host网络/额外权限 | GPL-3.0，子组件分别审查 |
| [cowrie/cowrie](https://github.com/cowrie/cowrie/blob/ff5c5b5fc2f9c3df196f345f4b8ebf68e619a53b/README.rst) | `ff5c5b5fc2f9` / 2026-11-29 | 成熟SSH/Telnet仿真 | 命令覆盖、虚拟文件系统、会话日志/TTY | 代理、真实下载与LLM模式扩大边界；Kafka内存积压可丢失 | 主项目BSD-3-Clause；JA4+另有FoxIO-1.1 |
| [GitGuardian/ggcanary](https://github.com/GitGuardian/ggcanary/blob/105756d04976dd759e21402b4aabdc6d0fdb8582/README.md) | `105756d04976` / 2025-06-30 | 可用IaC参考 | 独立IAM用户、CloudTrail→S3→Lambda、触发自测 | 当前提交较旧；运行时/模块需更新评估；云成本/时延 | MIT |
| [dynatrace-oss/koney](https://github.com/dynatrace-oss/koney/blob/b7da71a1a7cf142c8bf973c4eea97063927878d4/README.md) | `b7da71a1a7cf` / 2026-11-26 | 研究阶段Operator | 部署/监测分离状态、finalizer清理、角色选择 | 官方明确early-stage；依赖K8s及Tetragon/Kive；转发不保证无损 | AGPL-3.0-or-later |
| [dynatrace-oss/honeyquest](https://github.com/dynatrace-oss/honeyquest/blob/0e33fab1f3791eeb74be6d1ceed30320247844f8/README.md) | `0e33fab1f379` / 2026-01-08 | 评测工具 | YAML题库、问卷、结果数据 | 题目吸引力不等于真实入侵效果；不是蜜罐运行时 | 代码Apache-2.0；数据CC-BY-4.0；题库ODbL |
| [Cisco-Talos/DECEIVE](https://github.com/Cisco-Talos/DECEIVE/blob/cce98f3dcd9de74f32f683998e95aa19b795724e/README.md) | `cce98f3dcd9d` / 2026-11-07 | 明确PoC | 业务背景提示、SSH输入/输出/会话摘要 | 官方明确非生产；实时LLM、明文认证日志；未核实日预算保障 | MIT |
| [mushorg/conpot](https://github.com/mushorg/conpot/blob/40cee334712fe3de5b290c5216641e7bbb907b18/README.md) | `40cee334712f` / 2026-11-09 | ICS专用传感器 | 工业协议与设备模板 | 协议领域不同；Compose不能替代出口隔离和资源上限 | GPL-2.0 |
| [DinoTools/dionaea](https://github.com/DinoTools/dionaea/blob/4e459f1b672a5b4c1e8335c0bff1b93738019215/README.md) | `4e459f1b672a` / 2024-08-01 | 恶意样本采集专用 | 多协议与恶意载荷分析 | 最近仓库push为2024年；下载/样本链超出当前目标 | GPLv2+，TFTP/FTP等含额外许可 |
| [mushorg/snare](https://github.com/mushorg/snare/blob/b17fdfe7c2ba3ac540548763d73fc475cfc185c4/README.md) | `b17fdfe7c2ba` / 2024-06-10 | Web仿真前端 | 页面克隆与前后端拆分 | 2024年后本次未见新push；不能直接克隆真实业务敏感内容 | GPL-3.0 |
| [mushorg/tanner](https://github.com/mushorg/tanner/blob/3bc9ae2831db2d7e9c3aa3fb98b3b3a6fc73b18c/README.md) | `3bc9ae2831db` / 2024-08-19 | Web分析后端 | Redis、API、仿真/沙箱分工 | 含PHP沙箱与多容器；当前目标用确定性仿真即可 | GPL-3.0 |
| [aws-samples/sample-mysql-active-security-honeypot](https://github.com/aws-samples/sample-mysql-active-security-honeypot/blob/3742d1a96673f1f08b44686c30ce00013c400dc2/README.md) | `3742d1a96673` / 2025-12-17 | 官方研究样例 | MySQL协议、查询日志和合成schema | README声明实际漏洞、教育用途、完全隔离；不作为当前运行内核 | Apache-2.0 |

## 关键源码结论

### OpenCanary：轻量日志契约值得学，默认边界不直接采用

[logger.py](https://github.com/thinkst/opencanary/blob/ece4a855587de1127d76b0d6188916908361b7cd/opencanary/logger.py) 为事件补充`node_id`、UTC时间、源/目的地址端口、`logtype`和`logdata`。这适合定义协议无关的最小事件封套；我们的事件还需要保持事件ID、场景版本、投放身份和采集结果，避免把所有事件硬塞为HTTP请求。

同文件中的IP与logtype忽略发生在logger输出之前，会让这些活动不进入该日志路径；`SocketJSONHandler.send`最多尝试10次，每次延迟1.5秒，耗尽后丢弃。没有看到该路径的磁盘队列或接收端持久确认。因此参考日志格式，不能继承“忽略即不采集”和仅内存重试契约。我们的白名单继续只影响视图，已接纳事件继续按持久队列处理。

[Compose](https://github.com/thinkst/opencanary/blob/ece4a855587de1127d76b0d6188916908361b7cd/docker-compose.yml) 设置512MiB、1 CPU、200 PID并使用`network_mode: host`。这些是配置值而非实测最低资源。主机网络和`/root/.opencanary.conf`挂载不应照搬到现有双网桥/禁出站设计；HTTP/SSH已有能力也没有必要为协议数量再引入一套运行时。

### Canarytokens：触发事实、通知策略与外部发行基础设施应分开

[README](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/README.md) 明确非DEBUG默认按独立调用IP每分钟最多一次通知，活动仍进入数据库和管理台；Webhook连续失败达到默认5次会关闭通知。[canarydrop.py](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/canarytokens/canarydrop.py)保存触发历史并给忽略来源附加状态；[Webhook源码](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/canarytokens/channel_output_webhook.py)使用受限地址访问库、连接/读取超时并记录失败次数，源码仍留有重试设计待办。这可以支撑“证据不能因通知节流而丢失”的产品契约，不能证明其Webhook具备我们的持久重放保证。

AWS API key Token的用户发行、安全检查已迁入私有仓库，缺`CANARY_AWSID_URL`或`CANARY_AWSID_AUTH`会禁用创建；公开仓库里出现AWS相关目录不等于完整自建链。对我们最实用的是合成key+受控网关已经形成的路径，无需为第一版依赖真实云权限。

[许可全文](https://github.com/thinkst/canarytokens/blob/61f3e0c7790f08f1be09a947cb0d68e6152cde6a/LICENSE)在GPLv3正文前增加自定义澄清/例外与专有产品另行许可说明；GitHub识别为`NOASSERTION`。按具体文件审查复用义务，当前只独立实现机制。

### Koney：同一策略里仍必须区分部署成功与监测成功

[控制器](https://github.com/dynatrace-oss/koney/blob/b7da71a1a7cf142c8bf973c4eea97063927878d4/internal/controller/deceptionpolicy_controller.go)分别维护策略有效、诱饵部署、Captor部署条件；条件包含True/False/Unknown、原因、说明和转换时间。删除通过finalizer先清理诱饵/监测对象，成功后再移除finalizer；策略删去的trap也有清理流程。[状态结构](https://github.com/dynatrace-oss/koney/blob/b7da71a1a7cf142c8bf973c4eea97063927878d4/api/v1alpha1/deceptionpolicy_status.go)可作为我们的版本确认/清理状态设计依据。

官方[README](https://github.com/dynatrace-oss/koney/blob/b7da71a1a7cf142c8bf973c4eea97063927878d4/README.md)仍明确研究阶段。路径监测需要Tetragon或Kive；Tetragon模式存在符号链接和选择器能力边界，不能只靠“文件已写出”宣称监测有效。Chart的manager请求10m CPU/128Mi、上限500m/256Mi，alerts上限25m/32Mi；这是Operator容器配置，不含Kubernetes、Tetragon和所有工作负载成本。[values.yaml](https://github.com/dynatrace-oss/koney/blob/b7da71a1a7cf142c8bf973c4eea97063927878d4/dist/chart/values.yaml)

可靠性反例很明确：[relay.go](https://github.com/dynatrace-oss/koney/blob/b7da71a1a7cf142c8bf973c4eea97063927878d4/internal/forwarder/relay.go)使用Unix datagram，注释说明relay宕机时alerts日志会丢失，错误日志和外部sink另行处理；[sink.go](https://github.com/dynatrace-oss/koney/blob/b7da71a1a7cf142c8bf973c4eea97063927878d4/internal/forwarder/sink.go)对各sink失败记录错误，未在这条调用链实现持久重试。[debounce.go](https://github.com/dynatrace-oss/koney/blob/b7da71a1a7cf142c8bf973c4eea97063927878d4/internal/forwarder/debounce.go)用5秒静默期、30秒最大等待合并触发，这是“减少拉取次数”，不能拿来当已保存攻击事件的去重算法。

### Cowrie：覆盖面与输出故障必须分开评估

[README](https://github.com/cowrie/cowrie/blob/ff5c5b5fc2f9c3df196f345f4b8ebf68e619a53b/README.rst)区分虚拟文件系统仿真、真实代理/QEMU和实验性LLM模式；提供命令交互、TTY、SFTP/SCP、样本保存等能力。我们优先用它做SSH交互覆盖对照，真实后端、下载和LLM请求不进入当前隔离边界。

[JSON日志](https://github.com/cowrie/cowrie/blob/ff5c5b5fc2f9c3df196f345f4b8ebf68e619a53b/src/cowrie/output/jsonlog.py)先序列化再一次写入整行并flush，避免轮换时把单条事件拆在两个文件；没有因此证明每条落盘fsync或故障无损。[Kafka输出](https://github.com/cowrie/cowrie/blob/ff5c5b5fc2f9c3df196f345f4b8ebf68e619a53b/src/cowrie/output/kafka.py)有1000个待处理任务上限，积压满后丢弃并计数，30秒重连、关闭等待最多5秒。它明确承认容量边界，值得继承“拒绝/丢弃必须可观察”，但我们的接纳后事件应保留磁盘队列，不应换成内存Kafka任务。

主许可为BSD-3-Clause，但当前树仍包含[FoxIO-1.1](https://github.com/cowrie/cowrie/blob/ff5c5b5fc2f9c3df196f345f4b8ebf68e619a53b/LICENSES/LicenseRef-FoxIO-1.1.txt)和JA4+源码，商业/托管分发需逐组件处理，不能只看主LICENSE。保持独立Go仿真能避免无意继承整套组件义务，但不构成对相似算法的法律结论。

### T-Pot：管理/采集分离适合参考，平台资源和默认外送不适合直接合入

[README](https://github.com/telekom-security/tpotce/blob/9c3ae4aea976a63ef1f655598a4383c0cb7e140c/README.md)给出Hive 16GB RAM/256GB SSD、Sensor 8GB/128GB SSD的部署建议，Sensor日志默认保留30天，并说明默认向社区提交数据。它是聚合多种蜜罐和Elastic的完整平台，不能拿其资源数字与单个AgentHarbor服务直接比较。

[Sensor输出流水线](https://github.com/telekom-security/tpotce/blob/9c3ae4aea976a63ef1f655598a4383c0cb7e140c/docker/elk/logstash/dist/http_output.conf)从多个本地日志读取、统一源地址/端口/类型等字段，再以TLS/Basic Auth发送JSON批次到Hive；保留日志与上送分离值得学。同文件对解析失败采用drop，当前读取的Logstash配置没有显式启用持久队列；未进行断网/崩溃实验，不能称其端到端无损。

[Sensor Compose](https://github.com/telekom-security/tpotce/blob/9c3ae4aea976a63ef1f655598a4383c0cb7e140c/compose/sensor.yml)中部分服务只读，但tpotinit等拥有host网络、额外能力或Docker socket挂载。我们的现有管理入口与诱捕入口分离、禁止外送和出口控制继续保留。T-Pot适合作为外部对照环境，不作为Go镜像内嵌依赖。

### ggcanary与canary-utils：借用运营模型，不继承云权限和脚本秘密处理

[IAM定义](https://github.com/GitGuardian/ggcanary/blob/105756d04976dd759e21402b4aabdc6d0fdb8582/canary_users.tf)每个条目创建独立用户/key并绑定标签；[CloudTrail定义](https://github.com/GitGuardian/ggcanary/blob/105756d04976dd759e21402b4aabdc6d0fdb8582/trail.tf)配置多区域、管理事件和S3数据事件，日志进入加密且禁止公网访问的桶；[Lambda处理](https://github.com/GitGuardian/ggcanary/blob/105756d04976dd759e21402b4aabdc6d0fdb8582/lambda/lambda_py/lambda_function.py)按用户前缀筛选、按用户名聚合并取标签后发通知。[自测脚本](https://github.com/GitGuardian/ggcanary/blob/105756d04976dd759e21402b4aabdc6d0fdb8582/scripts/ggcanary_call.sh)以被拒绝的S3调用验证触发路径，说明“调用被拒绝”也能是有效观测，不能仅以HTTP成功衡量诱饵价值。

该处理器取S3通知`Records[0]`，已读代码没有全批次遍历或事件级幂等存储；Terraform用Python3.10、旧Lambda模块，`force_destroy`会让存储桶销毁清空日志。以上均需整改后才能作为我们的云扩展；本轮不作“云事件无延迟/全覆盖”承诺，也不引入实际AWS凭据。

[Ansible投放器](https://github.com/thinkst/canary-utils/blob/8c45685c69753349182feca5bdb67bb6ac512f9c/ansible/Tokening/token_multi_dropper.yaml)把主机和路径写入memo，文件存在时跳过创建。它依赖Factory Auth与控制台API，文件存在检查也不等于版本一致性或凭据仍有效。我们采用唯一投放ID与内容摘要，由中心确认实际版本，不能把幂等文件创建误当成完整轮换生命周期。

## 其他方向的明确边界

- Honeyquest适合离线筛选文件名、上下文和角色一致性。代码Apache-2.0与数据CC-BY-4.0、题库ODbL分别核查，不能以代码许可覆盖题库；先建立可重复评测再宣称模板更有效。[数据许可](https://github.com/dynatrace-oss/honeyquest/blob/0e33fab1f3791eeb74be6d1ceed30320247844f8/dataset/LICENSE.txt)；[题库许可](https://github.com/dynatrace-oss/honeyquest/blob/0e33fab1f3791eeb74be6d1ceed30320247844f8/querydb/LICENSE.txt)
- DECEIVE的当前README明确PoC/非生产，SSH源码逐轮调用模型并记录认证字段，token裁剪是每请求上下文限制，不是每日成本预算。可在离线合成内容时参考业务一致性，公网实时输入不直接送真实LLM。[SSH实现](https://github.com/Cisco-Talos/DECEIVE/blob/cce98f3dcd9de74f32f683998e95aa19b795724e/SSH/ssh_server.py)
- AWS样例README明确教育用途与实际漏洞，源码存在响应中的插件/版本注入设计。官方组织归属不使其自动满足本项目“不反打、确定性仿真、隔离”的边界；不采用其注入能力。[官方说明](https://github.com/aws-samples/sample-mysql-active-security-honeypot/blob/3742d1a96673f1f08b44686c30ce00013c400dc2/README.md)
- Conpot留作客户明确需要ICS场景后的协议路线；Dionaea留作隔离样本采集专项；SNARE/TANNER留作Web外观/分析分工参考。它们不是目前AI配置诱饵的必要依赖，单纯增加协议种类会扩大测试、日志和运维成本。

## 本轮证据范围与未证明事项

87个固定提交文件已保存于证据子目录，另有14份仓库元数据、14份树索引、AWS官方组织搜索结果和来源清单。读取了实际源代码和配置，但没有安装或压测14个产品，没有验证其最新发行包的供应链、云账单、真实网络误报率或攻击者识破率。没有搜索到公开AWS honeytoken仓库不代表不存在；本轮AWS范围仅包含已核对的官方样例。所有资源数字均标清来自默认配置或README建议，不能当成本机实测。

本项目后续应保留事件原始事实、协议解析版本、场景/投放版本、来源引用、存储接纳结果、队列积压/拒绝计数、通知投递结果和可信自测任务ID。所谓“看到诱饵”“用过凭据”“疑似Agent”需要不同证据；任何产品的命中、时序或客户端指纹都不能单独确认AI。
