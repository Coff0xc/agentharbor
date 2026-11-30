# 证据 keyring 第二轮独立审阅

日期：2026-11-29。审阅基线为 `652d7b8` 上尚未提交的 schema-8/keyring 改动。首次审阅只读；确认缺陷后由主任务授权修复第 2、3 项，主任务修复第 1 项。未提交或部署。没有重复运行全库测试。

复现使用 Go `-overlay` 将临时测试映射到 `internal/app`、`internal/nodes`、`internal/control`，不改运行源码。测试只创建临时数据库，使用合成密钥和示例地址。复现临时目录为 `C:/Users/coff0/AppData/Local/Temp/agentharbor-keyring-review-782c5a8f98be43e89975b99eb3ec5257`。

## 1. P1：keyring 恢复校验曾跳过节点实际配置密钥

位置：`internal/app/recovery_verify.go` 的 `runOutboxVerify`。

初始实现进入 `--control-database` 分支后，用数据库 keyring 覆盖从 `TRAP_EVIDENCE_KEY` 读取的列表，此后只检查数据库密钥。非空队列能由数据库密钥解开时，即使 `node.env` 的证据密钥缺失、损坏或属于其他节点，也会报告验证成功。这样无法证明恢复后的节点能够生成中心可接纳的新证据。

复现条件：创建合法节点和含一条加密证据的队列，保留正确的 `TRAP_NODE_ID`、`TRAP_AUDIT_KEY`，分别把 `TRAP_EVIDENCE_KEY` 设为空、非法文本、其他有效 Fernet key，再调用 `outbox-verify --database QUEUE --control-database CONTROL`。

主任务已修复：无论是否使用 keyring，都先验证配置 key 格式；keyring 模式再确认配置 key 属于该节点当前或历史 key。允许仍使用已保留旧 key 的合法离线节点。复现测试执行时已读到该修复，三个反例均被拒绝，`TestReviewerKeyringIgnoresConfiguredNodeKey` 通过。

## 2. P2：轮换把损坏当前 key 归档并错误报告成功

位置：`internal/nodes/registry.go` 的 `RotateEvidenceKey`，以及 `internal/nodes/evidence.go` 的 keyring 解包。

初始实现把旧 `nodes.evidence_key` 直接插入历史表，再生成新当前 key；轮换前不检查旧 wrapped key 是否可认证、解包后是否是有效 Fernet key。与此同时，`EvidenceKeys` 在返回任何 key 前会验证所有历史条目。因此轮换可以返回成功和新 key，但新 key 生成的合法证据仍因坏历史条目被拒绝。历史条目已损坏时继续轮换也有同样问题。

复现：创建节点 `edge`；在临时数据库把当前 wrapped key 改为 `invalid-wrapped-key`；调用 `RotateEvidenceKey(ctx,"edge",1)`；使用返回的新 key 生成合法 `edge-http` 证据；调用 `OpenEvidence(ctx,"edge",sealed)`。

实际输出：

```text
CONFIRMED rotation_succeeded=true new_evidence_usable=false error=wrapped evidence key integrity failed
```

修复要求：在轮换的同一事务内检查当前和全部有界历史 wrapped key 的认证及解包格式。异常应拒绝轮换，当前 key、节点版本、历史条目数和审计条目数不变。既有无 key、无历史的旧节点重新绑定流程仍应可用。

## 3. P2：历史读取和签名报告没有完整绑定事件身份

位置：`internal/investigation/investigation.go` 的 `Evidence`、`Report`，以及 `internal/control/agents.go` 的 `agentEventEvidence`。这是本轮审阅确认的既有完整性缺口，不能表述为 keyring 新引入的回归。

`OpenEvidence` 验证密文和节点归属，但不知道调用者正在读取哪个事件。上述三个调用点未比较解密后的 EventID、SensorID、Protocol 与外层事件/会话。交换同一节点两个合法事件的密文后，接口仍返回成功，报告还会给错误关联结果签名。已有 `SourceIdentity`、SSH lifecycle 路径有更完整的绑定校验。

复现：同一节点记录事件 A、B；只将 A 的 `event_evidence.sealed` 改为 B 的密文；请求该会话的 evidence 和 report。Agent 路径以两个正常 Agent 事件做相同交换。无需伪造 Fernet token；这是用于检验存储关联错误或篡改能否被检测的临时数据库故障注入，不代表远程来访者可以直接修改数据库。

实际输出：

```text
CONFIRMED route=evidence swapped_event_accepted=true
CONFIRMED route=report swapped_event_accepted=true
CONFIRMED route=agent-evidence swapped_event_accepted=true
```

修复要求：每条读取结果同时核对 EventID、SensorID、Protocol 与所在记录/会话；不匹配时不返回敏感观察内容，也不生成成功签名报告。

## 其余审阅结论与范围

未发现 schema-8 创建表和设置版本号之间的事务缺口；旧版本大于支持版本的拒绝逻辑在初始化写入前执行。当前 key 与历史 key 在一个 UNION 查询快照内读取，轮换受写事务和版本校验保护；没有确认跨节点 keyring 回退或并发轮换丢 key 的缺陷。损坏任一 wrapped key 时拒绝整个 keyring 是当前明确的完整性策略，本报告没有将该策略本身列为缺陷。

恢复脚本以 hub env 在前、node env 在后的顺序传入 Docker，参数中不放密钥值；schema-7 备份不附加旧镜像不支持的 `--control-database` 参数。极旧 Go 2.0.0 的 SSH fetch 错误协议封装需要原 key 先修复，其限制已有生命周期文档说明，不另列为新发现。

## 修复与最终验证

第 2 项已增加同事务内的当前/历史 key 解包校验；覆盖当前密文损坏、当前格式错误、历史密文损坏、历史格式错误和有历史但当前 key 缺失这 5 类故障，全部拒绝且 key、版本、历史内容/计数、审计计数不变。旧节点的空 key、空历史重新绑定流程保持可用。

第 3 项已在 Evidence、Report、Agent evidence 加入 EventID、SensorID、Protocol 绑定。错配时不返回观察内容，也不会生成签名。Agent 输入原本接受大写 UUID，因此按解析后的 UUID 身份比较，保持已有合法记录兼容。

针对性验证通过：

```text
go test ./internal/nodes ./internal/investigation ./internal/control -run 'TestEvidenceRotationRejectsCorruptKeyringWithoutMutation|TestHistoricalEvidenceAndReportRejectBindingMismatch|TestAgentHistoricalEvidenceRejectsBindingMismatch|TestRotatedEvidenceHistoricalReadsAndQueuedHTTPSSH|TestEvidenceKeyRebindForLegacyNodeIsAtomic|TestEvidenceRotationConcurrentVersionAndStorageFailure|TestEvidenceHistoryBoundedWrappedAndSurvivesRestartRevocation' -count=1
```

另以已有 `.local/ci-v24/agentharbor.exe` 作为 `AGENTHARBOR_LEGACY_BINARY`，实际执行 `TestSourceRulesLegacyReleaseRefusesKeyringSchema` 通过，未跳过。该测试确认旧程序拒绝 schema 8 后，新程序仍可重新打开并读到原记录。没有运行生产恢复或实际灾难切换。
