# 四服务生产备份与恢复验收

本流程适用于当前单机 Docker 配置：中心、HTTP节点、SSH节点、AI诱饵各有独立数据卷，配置和密钥位于 `/opt/agentharbor/secrets`。新增脚本只在宿主本地操作，不发送文件或通知。本轮完成的是Windows本地合成数据测试；尚未运行真实Docker、systemd或生产恢复验收。

## 备份内容与一致性

`deploy/backup-production.py` 通过受限 `docker inspect` 查找数据卷，只读取service、运行状态、镜像ID和挂载；不读取容器环境。它使用宿主Python标准库 `sqlite3.Connection.backup` 为以下数据库生成独立一致快照，源连接为 `mode=ro`，保留读取已提交WAL的能力：

| 顺序 | 生产卷文件 | 备份文件 |
|---|---|---|
| 1 | sensor `/data/outbox.db` | `databases/sensor.db` |
| 2 | terminal `/data/terminal-outbox.db` | `databases/terminal.db` |
| 3 | aidecoy `/data/ai-events.db` | `databases/aidecoy.db` |
| 4 | control `/data/control.db` | `databases/control.db` |

先队列后中心可保留备份期间被中心确认、从队列删除的事件；恢复可能重放重复事件，需要沿用原事件ID及中心幂等处理。四个快照不是全局原子检查点，不能保证包括备份期间新到达但未进入各自快照的事件；备份也不保存活跃SSH连接、内存会话或缓存。要求精确同一业务时刻时，需要另行停接流量、正常结束写入后执行受控维护备份，不要把这个在线脚本解释为该能力。

同时保存：

- 整个 `secrets` 目录，包括中心审计密钥、节点证据密钥、AI证据密钥、访问密码/哈希、场景bundle/gateway及投放关联文件。
- SSH的 `ssh_host_ed25519_key`，若存在则包括兼容的 `terminal-state/lib/ssh_host_rsa_key`。
- 当前 `deploy` 目录、`release.env`，以及存在的 `admin.env`、`current-release.txt`、`host-packages.txt`。
- 默认从 `agentharbor-admin` 的 `https` 服务备份Caddy `/data` 卷，包含证书及ACME账户材料。仅在明确独立管理TLS恢复时才使用 `--skip-admin-tls`；遗漏会写进manifest。
- 每个文件的长度和SHA256、数据库版本/统计、捕获时间、四个卷名、同一应用镜像ID，以及整体时间区间。

配置、密钥、SSH key和Caddy状态在开始复制及结束检查之间有变化会导致备份失败，保留 `.incomplete-*` 目录便于调查。失败目录不能用于恢复。脚本不删除旧备份、生产文件或卷，也不自动做保留期清理。

备份根目录和每次备份目录要求root所有、0700；文件创建为0600。拒绝符号链接、硬链接、非本地/带driver options的Docker卷和未知服务拓扑。完成前写到 `.incomplete-*`，完成后才原子重命名为 `backup-*`。日志只包含状态、随机备份ID和manifest摘要，不包含密钥、路径内容、数据库行或应用命令输出。文件本身包含恢复密钥，因此整个备份是敏感材料；这里是权限保护，未额外实现整包加密或异地复制。

## 宿主集成

将这两个文件一并放到 `/opt/agentharbor/deploy`：

```text
backup-production.py
backup_support.py
```

检查目录权限后手工运行一次：

```sh
sudo python3 /opt/agentharbor/deploy/backup-production.py
```

默认根目录 `/opt/agentharbor`，输出为其 `backups` 子目录；可用 `--root`、`--output`、`--project`、`--admin-project` 覆盖。生产要求Linux root、Docker CLI与Python3；源数据库每个最多8 GiB，单个配置文件最多64 MiB，配置树最多256 MiB，单次SQLite快照默认限时120秒。根目录与输出父目录必须预先存在，脚本不会递归创建任意父路径。

手工备份和恢复验证通过后再启用定时任务：

```sh
sudo install -m 0644 /opt/agentharbor/deploy/agentharbor-backup.service /etc/systemd/system/
sudo install -m 0644 /opt/agentharbor/deploy/agentharbor-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now agentharbor-backup.timer
sudo systemctl list-timers agentharbor-backup.timer
```

计划为每天03:20 UTC加最多15分钟随机延迟，错过后补运行。service以root执行、umask0077、仅允许AF_UNIX连接，不改变生产容器或防火墙。它需要Docker socket以及Docker本地卷读权限，不能仅凭unit中的限制认为它能安全运行任意不受信任脚本。请通过现有运维监控检查service失败、最近成功时间、剩余磁盘以及备份规模；脚本不外发告警。`Persistent=true`不意味着恢复演练自动执行。

## 离线恢复验收

将 `scripts/verify-backup.py` 与同级项目布局中的 `deploy/backup_support.py` 一起保留。目标机必须已经有manifest记录的应用镜像ID；验证使用 `--pull never`，不会下载镜像。上线归档还应在独立制品库保存该镜像，保留源码不能替代镜像可取得性。

示例中用实际备份ID、全新目标目录、从独立日志保存的manifest摘要替换占位值：

```sh
sudo python3 /opt/agentharbor/releases/RELEASE/scripts/verify-backup.py \
  --backup /opt/agentharbor/backups/backup-BACKUP_ID \
  --destination /opt/agentharbor/restore-check-BACKUP_ID \
  --manifest-sha256 MANIFEST_SHA256
```

目标目录必须不存在且父目录已存在；脚本创建root0700目录，保留恢复产物及 `verification.json`，成功或失败均不自动删除。它不挂载、替换、启动生产卷，不开放监听，也不向生产中心发送队列事件。

验证步骤为：

1. 检查完整文件清单、SHA256、权限和四份SQLite `integrity_check`，对比库版本/行数。
2. 要求manifest记录的场景目录中存在bundle/gateway/spec，使用 `scenario-verify` 严格加载并核对bundle与gateway。使用保存的应用镜像ID运行官方 `restore` 到空的中心目录，再运行 `verify-audit` 校验审计链。
3. 使用 `ai-backup` 生成AI恢复库，再运行 `ai-verify` 对所有AI事件解密、校验payload摘要、事件ID及明文索引一致性。
4. 复制两个outbox到各自恢复目录，调用Go `outbox-verify` 遍历记录，验证Observation、事件ID以及存在的加密证据可用备份节点密钥解密且绑定同一事件/节点。恢复报告和成功状态输出分别记录每个队列的 `observations`、`encrypted_evidence` 和 `key_pairing`。有加密证据且全部验证通过时为 `verified`；空队列或全部记录没有加密证据时为 `not_tested`，此时只能确认结构/身份检查通过，不能确认密钥配对。使用应用自身实现以校验完整加密密钥，不能只验Fernet签名而忽略AES密钥。此步骤没有将队列事件实际投递到中心。
5. 恢复SSH host key并用 `ssh-keygen -y` 验证可解析，丢弃公钥输出；保留其原有字节。恢复配置和可用的Caddy状态文件。
6. 再次检查恢复库统计，并重新校验原备份清单未改变。

所有Docker命令显式指定本机Unix socket，不使用可能留存的远程Docker context。所有应用命令均在一次性容器中执行，`network=none`、只读根文件系统、drop全部capabilities、no-new-privileges，只挂载新验证目录。失败/超时时按本次生成的随机容器名清理，不执行全局prune。使用root容器用户只是为了访问root0700恢复目录；真正投入运行前，需要将每个数据卷文件权限/所有者恢复为应用的运行UID，场景目录恢复为运行用户可读。不要直接把root0700验证目录挂给nonroot生产容器后假定能够启动。

SHA256用于损坏检测。攻击者若能替换整个备份及manifest，单靠同目录内的摘要不能发现；使用日志中另存的manifest摘要，必要时结合既有外部审计检查点，才能约束整个备份被替换或审计尾部被截断的风险。脚本可选 `--image-id` 与独立记录的镜像ID比对。

这次验收通过意味着文件、SQLite结构、场景、中心审计链、AI证据和现有队列记录完成对应的离线校验恢复。队列密钥配对是否得到验证必须查看逐队列的 `key_pairing`，`not_tested` 不会被转换成已验证。正式灾备仍需在隔离部署中完成启动、节点身份/队列重投、SSH指纹、TLS访问和诱饵事件闭环验证，随后才按批准的切换步骤迁移流量。

## 本地验证记录

`python scripts/test_backup.py` 的11项测试覆盖：活动WAL已提交数据进入快照、源DB/WAL不变、后续写入不进入已完成快照、禁止覆盖快照、缺失源库不创建、manifest路径与篡改检测、硬链接拒绝、复制权限、只读源连接拒绝写入、临时验证容器超时后只清理自身，以及四个合成数据库/场景/密钥到完整manifest的备份流程（Docker发现使用mock）。新增用例验证有证据时的计数与配对状态、空/无证据队列标为未验证，以及计数不一致或意外CLI输出失败退出。另完成Python语法编译检查。Go校验器的加密/绑定测试由应用包测试覆盖。没有声称运行过生产备份、Docker离线恢复或systemd定时任务。
