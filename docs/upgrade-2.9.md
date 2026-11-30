# 2.9 升级手册（凭据链 + AI 适配器）

日期：2026-11-30。适用：生产 2.8.0 / schema 8 → 2.9 / schema 11。
本文是操作手册与本地预演结论，**不是生产验收记录**。

## 1. 升级前

1. 备份（沿用 2.4 恢复流程），确认备份可恢复。
2. 记录当前 `current-release.txt`、镜像摘要、`PRAGMA user_version`。
3. 在维护窗口内逐节点升级；中心先升或后升均可，但节点升级前不会产生新字段。

## 2. schema 变化（均为加法）

| 表 | 新列 | 旧数据取值 |
|---|---|---|
| `delivery_state`（decoy_hit_outcomes） | `delivery_state` | `unknown` |
| `sessions` | `correlation_key`、`key_scheme` | `''` |
| `events` | `credential_id`、`placement_id` | `''` |

旧数据不会被推断成“已送达”或“已归属”。本地预演（合成 schema-8 数据）：

```json
{"schema_version": 11, "legacy_delivery_state": "unknown", "legacy_correlation_key": "", "legacy_key_scheme": ""}
```

## 3. 关联键配置（断链窗口）

**问题**：2.8 的 `node.env` 没有 `TRAP_CORRELATION_KEY`，升级后会退回 per-node `TRAP_PRIVACY_KEY`，事件标 `key_scheme=per_node_fallback`，跨节点链不完整。

**做法**：为集群生成一个共享值，写入**每台节点**的 `node.env`：

```bash
openssl rand -hex 32
# 得到 64 位十六进制，写入所有节点的 node.env：
# TRAP_CORRELATION_KEY=<shared-value>
```

- 同一中心下所有节点必须相同；不同场景/不同产品可以不同。
- 不要提交到仓库，不要写入镜像。
- 新注册节点自动获得中心派生的同值（无需手工）；已存在的节点需要手工补。

**断链窗口**：从补变量并重启节点起，新事件使用新键；升级前的事件没有 `correlation_key`，不会被并入新链。预期表现：

- `/chain` 对旧事件只返回自身，`key_schemes` 为空，`warning` 为空；
- 跨升级的新旧事件不会合并；
- `key_scheme=per_node_fallback` 的链会带 warning：“本链不保证跨节点完整”。

## 4. 升级步骤（每台节点）

1. 写入 `TRAP_CORRELATION_KEY`，保持 600 权限。
2. 拉取 2.9 镜像，`docker compose ... up -d --wait`。
3. 验证：
   - `agentharbor version` → 2.9.x；
   - 启动日志无 `correlation_key_fallback` warning；
   - 用测试凭据登录一次 SSH / 调一次 `/v1/chat/completions`；
   - `GET /api/v1/events/{event_id}/chain` 返回 `key_scheme=derived_v1`。
4. 观察 `delivery_generated` / `delivery_written` 计数是否分离。

## 5. 回滚

- schema 11 高于 2.8 的已知版本，2.8 二进制会拒绝启动（`unsupported database schema`）。
- **没有原地降级**。回滚 = 停服务、恢复升级前备份、回到 2.8 镜像。
- 升级后产生的新事件会随备份恢复丢失，这是可接受的取舍，需在维护窗口说明。

## 6. 公开 AI 适配器

- 新服务 `public-ai` 使用独立 profile，默认只监听 `127.0.0.1:9084`。
- 对外仍由管理侧 Caddy `:8443` 的 `/v1/*` 入口代理；`aidecoy` 保留为旧路径，二者不要同时对公网开放。
- 打开后确认：未识别 key 得到合成响应并记 `unknown_key`；预算超限返回 429；证据中无消息正文。
