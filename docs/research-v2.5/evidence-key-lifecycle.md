# 证据密钥生命周期改进

本轮本地改动解决正常 HTTP、SSH 和 Agent 历史证据在轮换后不可读取的问题，同时允许轮换前生成的 HTTP/SSH 待发送事件由中心验证。没有部署生产。

## 数据和行为

- schema 从 7 升为 8，新增 `node_evidence_key_history`。只保存节点范围内的 wrapped key、退休时节点版本和时间；wrapped key 沿用审计密钥派生的包装密钥。当前 key 仍在 `nodes.evidence_key`，既有密文不改写。
- 轮换在同一事务内校验版本、保存旧 wrapped key、更新当前 key、推进版本并写审计。每节点最多保留 8 个历史 key，达到上限返回 HTTP 409 / `evidence_key_history_full`，不更改当前 key 或版本，不自动删除历史 key。
- 新 Agent 证据使用当前 key；中心按节点范围尝试当前和最多 8 个历史 key。历史 key 继续用于旧队列验证和管理员读取，不能理解成已撤销旧 key 的使用资格。节点接入 token 撤销仍阻止上报，管理员经原有授权和审计路径仍可读取历史证据。
- SSH 本地队列不因当前 key 解不开历史密文而删除或拒绝发送；中心验证成功后才能移除。损坏密文被中心拒绝并按原队列机制持久延后。
- 这是轮换与保留机制，不是泄露密钥的紧急撤销机制。若旧 key 已泄露，应同时撤销节点接入 token，并在保全证据后规划新节点身份；当前实现没有单独禁用某代 key 的接口。

## 迁移与恢复

首次打开旧数据库时只创建空历史表，保留当前 wrapped key，不会找回旧版本已经覆盖掉的密钥。版本 8 必须使用支持 keyring 的程序；schema-7 程序应拒绝打开。回退程序版本需恢复升级前备份，不能直接改 `PRAGMA user_version`。

`outbox-verify --database FILE` 保留原当前密钥验证方式。新模式 `outbox-verify --database FILE --control-database RESTORED_CONTROL_DB` 从 `TRAP_NODE_ID` 和 `TRAP_AUDIT_KEY` 读取节点身份和包装凭据，只读验证控制库审计链及有界 keyring，再验证全部队列记录。CLI 不输出 key、原始事件、源地址或消息内容。

备份脚本接受 schema 8 且要求历史表存在。恢复脚本对 schema-8 备份采用新模式，并通过两份私有 env 文件传入配置；旧 schema 的固定镜像继续使用原 CLI。备份历史 key 不等于外部不可篡改归档，审计与清单仍需要原有独立保护。

极旧 Go 2.0.0 队列可能包含错误标注为 HTTP 的 SSH fetch 密文；已有本地修复需要原节点 key。升级前应先用原 key 完成这种特定坏封装的修复和回放。历史 keyring 不放宽事件、节点和协议绑定，也不会将该异常封装自动认定为合法 SSH 证据。

## 已运行的针对性验证

`go test ./internal/nodes ./internal/control ./internal/investigation ./internal/store ./internal/app ./internal/backup` 和 Python 备份脚本单元测试均在本地运行；最终完整测试结果由本轮总验收记录。

新增回归覆盖：历史 key 包装存储和上限、拒绝轮换的原子性、并发版本冲突、跨节点拒绝、存储异常不伪装成坏事件、重启/撤销后的历史读取、HTTP/SSH/生命周期旧事件接纳、Agent 历史读取、非空旧 key outbox 和真实旧 Agent 密文的备份恢复、schema-7 迁移、SSH 重启回放与损坏密文的中心拒绝。已有历史来源身份测试也改为真正损坏 wrapped key，避免把正常轮换继续当成损坏。

未在本轮部署生产或进行实际灾难切换。可选的旧二进制降级拒绝测试需要 `AGENTHARBOR_LEGACY_BINARY`，未提供时会明确跳过。
