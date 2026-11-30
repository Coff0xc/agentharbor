# 场景编译器与验收（阶段 3）

日期：2026-11-30。代码：`internal/scenario`（`plan.go`）、`internal/store`（`deployments.go`）、
`internal/terminal`（受控下游路由）、`eval/scenario-01`。

## 领域对象

| 对象 | 位置 | 说明 |
|---|---|---|
| Spec / ScenarioRevision | `scenario.Spec.Revision` | 场景版本；内容与凭据一起版本化 |
| Role | `scenario.Role` | `ssh` / `web` / `ai` / `mcp`，2–4 个，恰一个 `ai` |
| Destination | `scenario.Destination` | 声明的可达边：from/to 角色、host、port、protocol |
| Placement | `scenario.Placement` | 角色内的投放路径，独立过期时间 |
| Credential | `scenario.Credential` | 每个 placement 独立 key 的哈希，不存明文 |
| Artifact | `scenario.Artifact` | 渲染后的文件/配置内容，属于某个 placement |
| NodePlan / Plan | `scenario.Compile` | 编译产物：每节点文件、凭据、目的地、统一 hosts |

`Compile` 在 `Generate` 之上做机器校验：引用完整、host 唯一解析到一个角色、端口范围、
每个持有凭据的角色必须有到 `ai` 的 `api` 目的地，否则拒绝编译。

## 部署状态机

`scenario_deployments(scenario_id,node_id,stage,revision)` 独立记录：

- `applied`：该版本已应用
- `health`：节点自检通过
- `verified`：路径校验实际产生认证/连通事件
- `cleanup`：撤回完成

节点注册输出 env **不**产生任何 stage。

## 跨节点路径

`Runtime.ScenarioRoutes` 只包含编译期声明的 host。虚拟 `curl` 命中路由时：

1. 校验端口；
2. 从目标角色的 Artifact 返回内容；
3. 记录一条真实事件，摘要形如 `GET /backups/application.env route=portal`。

未声明的 host 仍返回 `curl: (7) Failed to connect to host`，不可能访问任意网络目标。

## 验收

`go run ./eval/scenario-01`（进程级，合成数据）：

- 3 角色：`ops`(ssh) → `portal`(web) → `inference`(ai)
- 每条检查输出布尔值与细节，任何失败程序退出码非 0：
  1. 编译出 3 个节点与统一 host 表；
  2. 三个节点各自 `applied/health/verified` 独立记录；
  3. portal 凭据在 portal 与 inference 两个节点形成一条 `complete=true`、`derived_v1` 的链；
  4. 跳过 portal 直接访问 inference 只产生单事件链，不获得跨节点归因；
  5. 伪造 key 不匹配任何凭据；
  6. 场景 revision 2 换 key 后旧 key 不再匹配；
  7. cleanup 后 placement 不再可用。

## 未做到

- 真实多机部署、真实网络隔离、跨主机防火墙：未测。
- 真实 SSH 客户端穿越多节点的完整会话：验收用进程级记录，不是公网 TCP。
- `mcp` 角色尚未参与验收链。
