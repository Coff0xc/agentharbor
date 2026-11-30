# 真裁判抓真 bug（两次记录）

日期：2026-11-30。这条规律来自两次真实事故，不是方法论口号：

> 组件级测试自洽时，缺陷会躲在“两个组件都以为对方做了”的缝里。
> 只有让真实外部实现来裁判，缝才会露出来。

## 事故一：`terminal.NewServer` 丢弃种植凭据

- 阶段 1 写真实 SSH 登录测试（`TestSSHLoginWritesPlantedCredentialAndCorrelation`），
  用 `x/crypto/ssh` 客户端登录，断言事件带 `credential_id` 与关联键。
- 结果失败：`server.Credentials` 为空。`runtime.Credentials` 已加载，但
  `NewServer` 只复制了 Persona，没有复制凭据表。
- 组件测试全绿：`matchPlantedPassword` 单测通过，HTTP 归因通过。缝在
  “部署路径把凭据放进 runtime，而 SSH 读的是 Server 字段”。
- 修复：`NewServer` 从 runtime 复制凭据；真实登录测试留下作为回归。

## 事故二：流式帧不合 SDK 协议

- 阶段 2 写官方 SDK 兼容测试（Python `openai`、Node `openai`），
  对 `/v1/chat/completions?stream=true` 逐帧解析。
- 结果失败：最后一帧只带 `usage`，没有 `choices`/`object`，SDK 拒绝。
- 自测全绿：手写断言只检查“有 chunk、有 [DONE]”，没有按官方客户端解析。
- 修复：最后一帧改成合法 `chat.completion.chunk`（`choices: []` + `usage`）。

## 可操作的规则

1. 凡是“兼容/归因/送达”这类主张，裁判必须是外部实现或外部事实，不能是
   本仓库对自身输出的断言。
2. 每加一条真裁判，就保留它作为回归；失败一次就证明它有存在的价值。
3. 组件测试仍然要写，但它只证明组件自洽，不证明链路成立。
4. 报告里引用裁判时，写明版本与日期；跳过（skip）不算通过。

现有真裁判清单：`internal/terminal/credential_chain_test.go`（真实 SSH 登录）、
`internal/publicai/sdk_compat_test.go`（官方 SDK）、`eval/deploy-acceptance/`
（真实主机/网络，待 VPS）、`eval/corpus/`（对照集，待样本）。
