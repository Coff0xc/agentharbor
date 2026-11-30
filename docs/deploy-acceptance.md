# 2.10 上线 checklist（一页）

日期：2026-11-30。详细步骤见 `docs/upgrade-2.9.md`；脚本体见
`eval/deploy-acceptance/`。当前生产 2.8.0 / schema 8，**未升级**。

## 顺序（不可跳步）

1. **备份**：按 2.4 恢复流程做全量备份，验证可恢复；记录镜像摘要与 `PRAGMA user_version=8`。
2. **冻结**：停止写入流量（维护页或防火墙只放行管理）。
3. **迁移演练**：在备份副本上跑 `02-migrate.sh`，必须 5 项 PASS。
4. **补关联键**：为集群生成一个 `TRAP_CORRELATION_KEY`（`openssl rand -hex 32`），
   写入每台节点的 `node.env`，权限 600；旧节点必须手工补，新注册节点自动获得。
5. **逐节点升级**：先升一台，`01-build.sh` 产物一致；`docker compose up -d --wait`。
6. **单节点验证**：
   - `agentharbor version` = 2.10.0；
   - 启动日志无 `correlation_key_fallback`；
   - 一次真实 SSH 登录 + 一次 `/v1/chat/completions`；
   - `/api/v1/events/{id}/chain` 返回 `key_scheme=derived_v1`、`complete=true`。
7. **扩到第二台**：重复 5—6；跑 `03-multihost-scenario.sh`，链 `complete=true`。
8. **负向**：`04`/`05`/`06` 必须退出 0（即攻击路径失败）。
9. **真实客户端**：`07-openssh-e2e.sh` 必须退出 0。
10. **恢复流量**：移除维护限制，观察 `delivery_generated` / `delivery_written` 与队列。

## 回滚触发条件（任一即回滚）

- 迁移后 `02` 任一断言失败，或 `user_version != 11`；
- 升级后中心/节点无法通过 health，或证据解密失败；
- 控制面 5xx 持续超过 5 分钟，且队列不下降；
- 出现跨节点串链（不同 token 合并）或 `planted_credential` 错配。

**回滚方式**：schema 11 高于 2.8 已知版本，没有原地降级；停服务、恢复备份、
回到 2.8 镜像。升级后新事件随恢复丢失，需在维护窗口说明。

## 断链窗口

升级前的事件没有 `correlation_key`；补键前运行的事件标 `per_node_fallback`。
两类事件都不会并入新链，`/chain` 会显式提示不完整。查询方不得把这段窗口内的
链当作完整链。

## 责任边界

checklist 的每一步都对应 `eval/deploy-acceptance/` 的一个脚本；脚本退出码
0/1/77 的含义见该目录 README。**脚本在本地未跑到的步骤一律记为“待 VPS”，
不作为升级完成依据。**
