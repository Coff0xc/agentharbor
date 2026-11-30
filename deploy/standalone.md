# 单机公网节点（v2.4）

`compose.standalone.yaml` 在专用 Linux VM 上运行 `control`、HTTP `sensor`、SSH `terminal` 和 `aidecoy` 四个服务。完整首次部署使用下述 provision 脚本，同时启动 `compose.admin.yaml` 中的访问门禁与 TLS 入口。源码与 CI 检查不能替代目标宿主的隔离、TLS 和路径验收；升级和回滚详见 [v2.4 发布说明](../docs/release-v2.4.md)。

| 服务入口 | 默认端口 | 边界 |
| --- | --- | --- |
| 宿主管理 SSH | 22 | 保留运维入口，不改成蜜罐 |
| HTTP 蜜罐 | 80 | 对外提供合成内容 |
| SSH 蜜罐 | 2222 | 虚拟终端及配置诱饵 |
| HTTPS 管理入口 | 443 | 独立账号门禁，加中心管理员令牌认证 |
| HTTPS AI API | 8443 | 合成模型列表和 chat completions，固定响应 |
| 中心／AI 内部上游 | 9000／9083 | 仅宿主 `127.0.0.1`，不直接公开 |

## 首次部署

先在专用 Debian bookworm／trixie 主机核对软件与防火墙现状，将已审查发布目录放入 `/opt/agentharbor/releases/RELEASE_ID`，构建或导入已验证镜像并记录 digest。`bootstrap-host.sh` 安装宿主依赖，要求现有 sshd 监听 22；`provision-production.py` 需要 root、Docker、nftables 和 Python bcrypt。以下占位值必须替换为实际发布路径、固定镜像摘要、TLS 主机名或 IP：

```sh
sudo bash /opt/agentharbor/releases/RELEASE_ID/deploy/bootstrap-host.sh
sudo python3 /opt/agentharbor/releases/RELEASE_ID/deploy/provision-production.py \
  --release /opt/agentharbor/releases/RELEASE_ID \
  --image REGISTRY/IMAGE@sha256:VERIFIED_DIGEST \
  --host TLS_HOST
```

provision 会安装宿主与出口规则、配置 Docker 启动依赖、生成受限环境文件和独立证据密钥、编译初始场景、注册节点、发布 Web 诱饵并启动服务。它保留已有 secrets，但会写部署配置及宿主规则；已有业务安装应按发布说明逐项迁移，不能把首次部署脚本当作无条件升级器。

默认配置保存在 `/opt/agentharbor/release.env`、`/opt/agentharbor/admin.env` 和 `/opt/agentharbor/secrets/`。`hub.env` 提供中心密钥，`node.env` 保存注册返回的节点配置，`aidecoy.env` 提供独立 `TRAP_AIDECOY_EVIDENCE_KEY`，`access.env` 提供外层登录配置。密码文件、原始 key 和环境文件应只在受限运维路径读取，不输出到报告或版本库。

## 场景与必需配置

`release.env` 用于 Compose 插值，至少包含下列实际值；容器的 `env_file` 由这些路径分别指定：

```dotenv
AGENTHARBOR_IMAGE=REGISTRY/IMAGE@sha256:VERIFIED_DIGEST
TRAP_HUB_ENV_FILE=/opt/agentharbor/secrets/hub.env
TRAP_NODE_ENV_FILE=/opt/agentharbor/secrets/node.env
TRAP_AI_ENV_FILE=/opt/agentharbor/secrets/aidecoy.env
TRAP_SCENARIO_DIR=/opt/agentharbor/secrets/scenario-v1
TRAP_NODE_ID=public-01
TRAP_HTTP_PORT=80
TRAP_SSH_PORT=2222
```

`TRAP_SCENARIO_DIR` 是必填完整编译目录。默认场景 `northstar` 有 `ops`（SSH）、`portal`（Web）、`inference`（AI）三个角色，诱饵 key 有效期 90 天。SSH 服务固定读取 `ops` 的虚拟文件；Web 发布后的真实地址保存在 `secrets/publications.json`，不等于场景声明的文件路径。修改场景应部署新的完整版本并校验相关文件与发布映射。

AI 服务只读挂载 `gateway.json` 中的哈希凭据，独立写入 `ai-events.db`；中心以只读挂载查看证据。standalone 显式配置 `--excerpt-bytes 256`，而模块／CLI 默认 0；上线需确认是否启用这份有限脱敏摘录。journal 默认容量 100000 且初始化后固定，满额返回 503，没有自动清理／轮换或在线扩容。调用 key 可证明使用了某个投放材料，不能直接证明操作者是 AI。

## 网络和启动

`br-ah-public`（172.30.80.0/24）承载中心、HTTP 和 SSH；`br-ah-ai`（172.30.81.0/24）单独承载 AI API。宿主 Caddy 通过回环 9083 提供 8443 入口；中心无需跨桥访问 AI 服务。public 桥内可通信，应用认证仍是必要边界。

出口规则允许 public 桥内部必要通信和已建立连接的回复，拒绝来自两个桥的新宿主、跨桥和外部连接。所有运行容器显式配置本地 DNS，防止通过 Docker 的宿主 DNS 转发绕过边界。网络名称、子网、挂载或代理地址变化必须同步调整并重新验收。不要把无关工作负载加入这些桥。

只有完成配置与网络校验后，才按已保存 release 配置启动或重启：

```sh
docker compose --env-file /opt/agentharbor/release.env \
  -f /opt/agentharbor/deploy/compose.standalone.yaml config --quiet
docker compose --env-file /opt/agentharbor/release.env \
  -f /opt/agentharbor/deploy/compose.standalone.yaml up -d --wait
docker compose --env-file /opt/agentharbor/admin.env \
  -f /opt/agentharbor/deploy/compose.admin.yaml up -d --wait
```

防火墙必须先于诱捕服务生效；停止或维护出口服务前先停止诱捕服务。当前默认部署不启用真实模型外调或通知外送，也没有无缝故障转移。

## 验收、备份与回滚

宿主运行 `scripts/verify-deployment.py`，独立测试机运行 `scripts/verify-scenario.py`，再核对管理端证据及访问审计。验证 22 与 2222 分工、443／8443 的 TLS、9000／9083 无法外部直连，以及主机／Docker 重启后的隔离。详见 [部署复核及验收范围](../docs/production-review-v2.4.md) 和 [发布门禁](../docs/release-v2.4.md)。

升级前保存中心一致快照、独立 AI journal、HTTP／SSH 队列、SSH host key、env 与证据密钥、场景／发布映射和镜像配置清单，并复制到独立受限存储及验证恢复。中心 `backup` 不会自动包含其他卷；活动 WAL 数据库也不能只复制 `.db` 文件。

回滚先暂停新流量并保存升级后证据；只有验证兼容时才让旧镜像读取现有数据。不兼容时将旧快照恢复到新空卷，保留升级后数据。正常停止保留卷，不使用 `down --volumes`。完整顺序与生命周期队列降级限制见 [v2.4 回滚说明](../docs/release-v2.4.md#备份与回滚)。
