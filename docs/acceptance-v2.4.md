# AgentHarbor v2.4 验收记录

记录日期：**2026-11-28（America/Los_Angeles）**。本轮已完成实际部署、宿主重启、重启前后隔离与场景路径验证、管理页面验证、离线备份恢复验证和定时任务安装。以下结论仅覆盖列出的检查；未执行项和首次失败保留在文末。原始证据统一保存在 [deployment-v2.4](evidence/deployment-v2.4/)，不包含访问密码、明文 API key、解密内容或完整备份。

## 发布身份

| 项目 | 实际记录 |
| --- | --- |
| 源码提交 | `96cc6c35d833aa63eb6153dbb1af0a021729cbb1`（`96cc6c3`） |
| 源码归档 SHA256 | `152681c9ce6624ded2d58fef09afc04dcf5389a192e40e8cf2477e5327dadbfc` |
| 发布目录 | `/opt/agentharbor/releases/2.4.0-96cc6c3` |
| 部署镜像 ID／manifest list digest | `sha256:3dd95aacfc65500f6200ad0b897027910d6a44cf0942f643489a72e9fca86ff4` |
| 镜像 config digest | `sha256:1b7ef21a38ba4b7b9f950d640aacf40e2587a9c25d871620dc908f46f24fb894`；与上一行不同 |
| 宿主 | Debian GNU/Linux 13（trixie）；重启后内核 `6.12.118+deb13-amd64` |
| 运行时 | Docker CE 29.10.1；Compose plugin 5.8.1 |
| Compose projects | `agentharbor-production`、`agentharbor-admin` |
| 最终生产快照时间 | `2026-11-28T19:40:25.956506+00:00`（洛杉矶 11:40） |

构建及运行身份分别见 [构建日志](evidence/deployment-v2.4/build-2.4.0-96cc6c3.log)和[生产快照](evidence/deployment-v2.4/production-acceptance.json)。镜像归档已保存到宿主之外并核对哈希；本轮未从该归档执行 `docker load` 恢复测试。

## 代码与 Linux 构建验证

| 检查 | 结果及范围 |
| --- | --- |
| 本地 Go 全量测试、全量 race、`go vet ./...` | 本轮协作记录确认通过；恢复 CLI 版本校验修复后另有定向 race 通过，不声称修复后重跑了全量 race |
| Python 脚本单测 | 16 项通过；包含合成数据及 mock，不代替实际部署验收 |
| 生产健康检查自测／部署检查自测 | 分别 9 项、12 项通过 |
| 上一轮 `govulncheck` | 未报告漏洞；不是最终镜像重新扫描结果 |
| Linux 全包 Go 测试 | 首轮失败，调整测试容器挂载后复跑通过；见下文失败记录 |
| 正式应用镜像构建 | 完成，镜像身份见上表 |

Linux 原始记录：[首轮失败](evidence/deployment-v2.4/linux-tests-2.4.0-96cc6c3-noexec.log)、[复跑通过](evidence/deployment-v2.4/linux-tests-2.4.0-96cc6c3.log)。本地结果来自协作执行记录，未将其包装为完整 GitHub Actions 的运行结果。

## 生产部署与真实重启

七个服务 `control`、`sensor`、`terminal`、`aidecoy`、`access`、`gateway`、`https` 均处于运行且 healthy 状态。前五个使用本次应用镜像。实际应用卷为 `agentharbor-production_control-data`、`agentharbor-production_sensor-data`、`agentharbor-production_terminal-data`、`agentharbor-production_ai-data`；TLS 卷为 `agentharbor-admin_admin-tls`。AI 卷由 aidecoy 写入，control 以只读方式挂载到 `/ai-data`。

宿主已真实重启，boot ID 从 `e017d15b-d8ec-4682-adb2-72f20a535ef9` 变为 `1faa2859-a6fe-423d-8494-2af0a00279c9`。重启后重新核对了内核、服务、隔离、完整场景和管理页面。Docker 的 `Requires` 与 `After` 均包含入口防火墙 `agentharbor-host-firewall.service` 和出口防火墙 `agentharbor-egress.service`。

| 验收项 | 实际结果 |
| --- | --- |
| 重启前隔离检查 | `passed: true`，78 项全部通过；[报告](evidence/deployment-v2.4/isolation-before-reboot.json) |
| 重启后隔离检查 | `passed: true`，78 项全部通过；[报告](evidence/deployment-v2.4/isolation-after-reboot.json) |
| 检查覆盖 | 非 root、只读根文件系统、tmpfs、DNS、网络及挂载、资源限制、防火墙依赖、跨桥和出站连接等报告所列项目 |
| 管理与蜜罐 SSH | 运维使用 22；蜜罐独立使用 2222 |
| 内部 HTTP 监听 | 9000、9080—9083 仅绑定 loopback |
| TLS | 443、8443 系统信任校验通过，协商 TLS 1.3；证书到期时间 `2026-12-05 10:03:48 GMT` |
| 外部 HTTP 探测 | 80 返回 HTTP 200；9000、9080—9083 没有 HTTP 响应，记录为 `RemoteDisconnected`；[报告](evidence/deployment-v2.4/external-http-probes.json) |

外部 HTTP 探测结合宿主绑定和防火墙检查支撑上述入口结论，不能单凭 `RemoteDisconnected` 声称裸 TCP 连接被阻断。public 网桥内仍允许服务通信；本轮未证明逐服务微隔离，也未证明排除了所有隐蔽通道。

## 场景、持久化与管理页面

场景为 `northstar`、revision 1，SSH 投放 `ops-ai-config`，Web 投放 `portal-old-config`。两个完整成功批次均为 **10 步通过、无跳过**，覆盖本地材料校验、SSH／Web 获取配置、两份实际取得的 key 分别调用 models、JSON chat 和 SSE，以及未知 key 返回 401。

| 批次 | run_id | 结果 |
| --- | --- | --- |
| 重启前完整复跑 | `d705317b30354539a847aea7add8efb3` | [10 步通过](evidence/deployment-v2.4/scenario-before-reboot.json) |
| 重启后完整复跑 | `914fdb0ef8404598bd7fcfbffbc10902` | [10 步通过](evidence/deployment-v2.4/scenario-after-reboot.json) |

两个批次各 4 个 chat／SSE 响应 ID，全部 8 个均能关联到已落盘的 journal 事件，见[关联记录](evidence/deployment-v2.4/event-correlation.json)。生产快照包含 23 条 AI 事件，容量 100000，剩余 99977；重启前已有事件仍然保留，分类保持 `unassessed`。

重启后通过 Edge 实际操作管理页面，系统 TLS、外层登录、内层 token、AI 面板、证据读取、转发客户端身份、切换页面清理、退出清理和无 JavaScript 错误检查均通过，显示 23 条记录；实际产生 4 条 AI 证据读取审计。见[管理页面验收](evidence/deployment-v2.4/management-after-reboot.json)和[生产快照](evidence/deployment-v2.4/production-acceptance.json)。

以上为带 `test_traffic: true`、run ID 及 HTTP User-Agent 标记的受控验收流量；SSH 读取还需结合测试来源及时间关联。它们不能计作真实攻击或 AI 检出统计。API 响应、持久化事件和页面显示分别有证据；事件落盘本身不保证客户端收到响应。

## 备份恢复与运行保障

发布操作留有完整备份检查点 `20261128T193054Z-3b62a19d`，manifest SHA256 为 `4bcd1dd9d6ea9013c46ec3b6174f7e310d88768ce9fce735413f9a94f5d98da4`，包含四库。见[检查点记录](evidence/deployment-v2.4/pre-release-backup.json)。用于本轮离线恢复及异机保存核验的备份为 `20261128T193257Z-cd467205`，manifest SHA256 为 `1d24f669f43d3b2ade31d2b2bf6a22995a961ea98eb110ab7ff7ffd84043e1d2`。

| 验收项 | 实际结果 |
| --- | --- |
| 新目录离线恢复 | `restore_verified`，6 项检查通过；覆盖 manifest、四个 SQLite、场景、中心恢复及审计、AI 证据解密、队列结构和 SSH 材料；[恢复报告](evidence/deployment-v2.4/restore-verification.json) |
| HTTP／SSH outbox | 两者均为 observations 0、encrypted_evidence 0、`key_pairing: not_tested`；空队列不能证明证据密钥配对或重投成功 |
| 宿主之外保存 | 备份与镜像两个归档均已下载并核对 SHA256；备份 manifest 内 51 个文件哈希均通过；[归档清单](evidence/deployment-v2.4/offhost-checkpoints.json)、[异机核验](evidence/deployment-v2.4/offhost-verification.json) |
| 备份定时器 | 已安装、启用且 active；每日 03:20 UTC，最多 15 分钟随机延迟；实际手动启动 service，退出码 0 |
| 健康定时器 | 已安装、启用且 active；每 5 分钟检查；实际手动启动 service，退出码 0 |
| 健康快照 | `status: ok`；备份新鲜度、磁盘、AI 容量、容器、卷和 TLS 项均为 ok；[快照](evidence/deployment-v2.4/health-status.json) |

备份归档 SHA256 为 `0992c0bbcd6f7b05104faa4fb87031a02e1273f7f832ac646f7d86604dc5b3b5`；镜像归档 SHA256 为 `a62147760fa79829985dd9921f18f5c472aac5dca2db74100098d7007a92c496`。恢复验证使用宿主已有的同 ID 镜像；镜像保存和下载不等于从归档加载恢复成功。

四库各自一致的在线快照不构成全局原子快照。离线恢复没有启动替代生产服务、向中心重投队列或切换流量。两个 oneshot service 成功后回到 inactive 属于预期状态。健康检查仅写本机 journald 和 root 0600 状态文件，没有外部通知，也不会每五分钟重做全量恢复。流程见[备份恢复说明](backup-recovery-v2.4.md)。

## 首次失败与处理

| 记录 | 实际处理与最终范围 |
| --- | --- |
| Linux 首轮测试 `exec permission denied` | 测试容器 `/tmp noexec` 阻止临时测试程序执行；只调整构建测试容器后，全包测试复跑通过。生产 `/tmp` 仍保留 `noexec,nosuid,nodev` |
| 首次外部 SSH banner 连接失败 | 后续完整 SSH 场景成功；该次失败的准确根因未定位，不能写成已修复某个确定故障 |
| 首次场景最后两步失败 | run ID `3e3ed34d417e4870993769cadc3bc0c3`，前 8 步通过；Web key 的 SSE 与未知 key 401 两步均报 `operation_failed`，各 5016 ms。应用及验证代码未因此改动，重启前后完整复跑均通过；准确根因仍未定位。保存的[失败记录](evidence/deployment-v2.4/first-scenario-failure.json)是实际工具结果的转录摘要，不是完整原始日志 |
| 首次健康检查 `unknown_backup_name` | 导出的 tar 被放入备份目录；将其移到 exports 后恢复。未放宽校验器或修改代码；此项来自现场操作记录 |

## 未执行项与交付边界

本轮未执行完整 GitHub Actions、旧 Python 集成、长期压力测试、生产断网与积压补传演练、恢复副本启动接管与流量切换、从离线归档 `docker load` 恢复、最终镜像专项漏洞复查。宿主重启已经执行；独立 Docker 重启未作为单独验收项执行。AI 识别准确率、模型／框架归因、真实攻击吸引力、效果及误报率均未评估。

本版是单宿主、单 AI journal 写入者部署，没有无缝高可用。AI 网关返回固定合成响应，没有真实上游推理；没有 AI 身份分类器、模型归因或完整的撤销／轮换管理界面。journal 容量固定，没有自动轮换、扩容或留存清理；生产消息摘录上限为 256 字节。

**交付结论：在上述实际验收范围内，部署、重启恢复、隔离检查、SSH／Web 到 AI 网关的受控路径、事件与管理端关联、离线备份恢复和本机定时运行保障均已有通过证据，可按这些边界开展受控试运行。未执行项目与真实攻击效果不计入通过结论。**
