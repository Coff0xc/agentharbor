# 行为对照集 v1

日期：2026-11-30。代码：`internal/evalcorpus`。数据：`eval/corpus/v1/`。

**这个仓库只存样本，不存分类器结论。** 在对照集上跑出 precision/recall 之前，
任何“AI 识别可用”的说法都不成立。

## 标签

| 标签 | 定义 | 现有样本 |
|---|---|---|
| `human` | 真实人员操作会话（手工构造不算） | 0（待补） |
| `script` | 非 LLM 的自动化：扫描器、爆破、脚本 | 8（合成描述） |
| `llm-agent` | 由语言模型驱动的 agent 会话 | 0（待本地 ollama） |
| `unknown` | 无法归入以上，必须保留 | 0 |

## 来源

| 来源 | 含义 | 能证明什么 |
|---|---|---|
| `synthetic` | 按文档行为编写的样本 | 只能做管线冒烟，不能当检测率 |
| `local-capture` | 本机场景上的真实抓取 | 可做本地对照，但不是公网分布 |
| `public-capture` | 公网部署后的真实流量 | 唯一可外推到公网的说法，需标注窗口 |

## 版本与完整性

- 目录名即版本（`v1`）；结构变化开 `v2`，不原地改历史。
- `manifest.json` 记录 schema、创建时间、各标签计数、provenance、`samples_sha256`。
- 哈希由 `go run ./eval/corpus-hash` 计算；`Load` 会校验计数与哈希。
- 追加样本后必须重算哈希并更新计数，否则加载失败。

## 公网采集 schema（先定，未灌）

与 `Sample` 相同字段，`source=public-capture`：

- `captured_at` 用 UTC RFC3339，来自证据的观察时间，不是入库时间；
- `actions` 必须是已脱敏的规范化命令/请求行，禁止明文凭据；
- `scenario` 填场景 ID + revision；
- 同一会话只入一条样本，多步放 `actions`；
- 不允许把系统自己的分类结果写进标签。

## 当前缺口

- `nmap`/`hydra` 未安装，script 样本是**合成描述**，`provenance` 已注明，不算本地采集。
- `ollama` 未安装，`llm-agent` 为 0，没有占位样本。
- `human` 为 0；手写的人类行为不进入该标签。
