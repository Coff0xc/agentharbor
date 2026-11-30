# 部署验收包

日期：2026-11-30。目标版本：2.10.0（schema 11）。当前生产：2.8.0（schema 8），
**未部署**。

每条验收的“通过”定义：

- `0` = 断言成立；
- `1` = 断言失败，必须停下；
- `77` = 前置条件缺失（**待 VPS**），不算通过。

## 步骤

| # | 脚本 | 证明什么 | 通过条件 | 本机状态 (2026-11-30) |
|---|---|---|---|---|
| 00 | `00-preflight.sh` | 工具链与客户端存在 | 输出 JSON，`fail=false` | 可跑 |
| 01 | `01-build.sh` | 镜像可构建、依赖可清单 | 退出 0，产出 `image-manifest.json` | **待 VPS**（无 docker） |
| 02 | `02-migrate.sh` | schema 8→11 在类生产数据上正确 | 五个 PASS 行，退出 0 | 可跑 |
| 03 | `03-multihost-scenario.sh` | 两节点跑通使用链，链 `complete=true` 且 `derived_v1` | 退出 0 | **待 VPS**（需 NODE_B 与控制面地址） |
| 04 | `04-negative-ipv6.sh` | 容器 IPv6 出站被阻断 | 连接**失败**才退出 0 | **待 VPS**（无 docker/容器） |
| 05 | `05-negative-firewall.sh` | 管理端口对不可信主机不可达 | 所有端口拒绝 | **待 VPS**（需公网主机） |
| 06 | `06-negative-container-egress.sh` | 容器任意出站被阻断 | 公网目标**不可达** | **待 VPS** |
| 07 | `07-openssh-e2e.sh` | 真实 OpenSSH 客户端登录并归因 | 链完整、有 credential_id | **待 VPS**（缺 sshpass） |

`run-local.sh` 一次跑完并把 0/1/77 汇总到 `out/local-summary.txt`。

## 多机 scenario（03）的最小环境

1. 中心与 portal 在主机 A，inference/API 与 ops 在主机 B（或两个 network namespace）。
2. 两个节点都注册到同一中心，`node.env` 含**同一个** `TRAP_CORRELATION_KEY`。
3. 场景 bundle 同时投放到两台节点；`BUNDLE` 指向操作机上的 `bundle.json`。
4. 运行：`NODE_B=root@10.0.0.2 HUB=... ADMIN_TOKEN=... PORTAL=... API=... BUNDLE=... ./03-multihost-scenario.sh`

## 负向测试的边界

- 04/06 用 `agentharbor health --url` 作为连接探针；它只能证明 TCP/HTTP 可达性，不覆盖任意协议。
- 05 用 `/dev/tcp` 只能测 TCP；UDP 端口未测。
- 这些脚本验证的是**当前配置**，不是产品在所有网络环境下的承诺。

## 本地已跑的结论

- `00-preflight.sh`：go/ssh/git 存在；docker、sshpass 缺失。
- `02-migrate.sh`：schema 11、旧 `delivery_state=unknown`、旧链键为空、新旧共存、
  `scenario_deployments` 新建且为空 —— 全 PASS。
- 其余步骤按表标注待 VPS，未以任何形式记作通过。
