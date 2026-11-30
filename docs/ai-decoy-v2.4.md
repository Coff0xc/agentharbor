# 合成 AI API 诱饵与场景包

本模块用于记录独有合成凭据的实际使用，并将请求关联到投放位置。它不调用真实模型，不访问提交的 URL，不执行 tools，也没有代理转发能力。成功响应是固定协议仿真，不能表示真实推理已发生，更不能表示请求方已确认为 AI。

## 包与集成边界

- `internal/scenario`：场景版本、角色关系、配置投放位置、自有合成 key、哈希凭据目录、配置文本与 ZIP 备份生成，以及严格加载。
- `internal/aidecoy`：只读场景快照、可撤销凭据目录、HTTP/SSE 响应和 `Recorder` 接口。持久化、监听器 TLS、健康检查与 CLI 由宿主集成层提供。

场景定义仅接受 2–4 个角色，角色种类为 `ssh`、`web`、`ai`、`mcp`，其中必须恰有一个 `ai`。关系只能引用同场景存在的其他角色。角色图是可校验的规划数据，本包不启动服务器，也不建立网络可达性；部署及路径校验须由部署层完成。

`Spec` 包含 `schema_version=1`、`id`、正整数 `revision`、`project_name`、`base_url`、`model_id`、`roles`、`placements`。`BaseURL` 必须为 `https://主机[:端口]/v1`，不得含用户信息、query、fragment 或编码路径。`AllowHTTP` 仅能显式允许 loopback 的 HTTP 本地测试；它不能允许公网明文。BaseURL 只是管理员指定的合成内容，不证明域名所有权，也不触发 DNS 查询。

每个 `Placement` 包含独立 ID、角色 ID、绝对 POSIX 路径和过期时间。路径拒绝穿越、反斜杠、编码、空白与控制字符，也拒绝同一角色中一个文件路径成为另一个文件的祖先，不读写任何对应宿主路径。新生成凭据的有效期为创建之后最多 365 天。

## 配置生成与加载

```go
bundle, err := scenario.Generate(spec, time.Now())
if err != nil { return err }
gatewayConfig := bundle.Gateway() // 只有 spec 和 credentials，无明文 key 或 artifacts
backup, err := scenario.RenderBackup(*bundle)
if err != nil { return err }
// 将 gatewayConfig、backup 与 bundle 分别保存到受限目标。
_ = gatewayConfig
_ = backup

loadedGateway, err := scenario.LoadGateway("gateway.json")
if err != nil { return err }
loadedBundle, err := scenario.LoadBundle("bundle.json")
if err != nil { return err }
_ = loadedBundle // 交给独立的投放层，不传给 API handler。
registry, err := aidecoy.NewRegistry(loadedGateway.Spec, loadedGateway.Credentials)
if err != nil { return err }
handler, err := aidecoy.NewHandler(aidecoy.Config{
    Scenario: loadedGateway.Spec,
    Credentials: registry,
    Recorder: durableRecorder,
    // ExcerptBytes 默认 0，关闭消息摘录。
})
if err != nil { return err }
_ = handler // 交给有超时和 TLS 的监听器。
```

示例只是 API 顺序，实际调用必须逐次处理 `err`。文件写入由 CLI 使用安全权限、无覆盖/原子替换完成。`LoadGateway` 最多读取 256 KiB，`LoadBundle` 最多读取 1 MiB，只接受常规文件；拒绝未知字段、重复字段和大小写别名、多文档、无效 UTF-8、过深嵌套。导入场景不是执行外部指令。

`Bundle.Artifacts` 是投放材料，明确包含自有合成明文 key；不可当作网关配置或普通日志保存。`Bundle.Gateway()` 生成深拷贝的哈希配置。每个 placement 独立生成 256 bit 随机 key，形如 `sk-ah-…`，这个前缀明确表示项目自有格式；它不冒充官方有效凭据。网关目录仅保存 SHA-256 哈希以及稳定 credential ID。随机高熵 key 的哈希不是对用户密码的替代方案。

生成的配置保留一致的项目名、角色、model、base URL；同一场景各投放位置有不同 key。`LoadBundle` 验证每份内容与所属 placement、credential、token 哈希和规范模板完全一致，拒绝交换 key、变更目标、添加脚本或多余内容。它不提供任意脚本模板。

ZIP 的路径为 `role_id/投放路径去掉起始斜杠`，内容只来自上述验证的合成材料，不读取宿主文件。相同 bundle 的 ZIP 内容确定。备份包需要按投放材料保管，其携带的只有本系统合成权限。

## HTTP 行为

| 请求 | 行为 |
|---|---|
| `GET /v1/models` + 有效 Bearer key | 持久记录 `credential_validated`，返回唯一配置模型 |
| `POST /v1/chat/completions` + 有效 key/模型 | 持久记录 `inference_requested`，返回固定文本 |
| 同接口 `stream=true` | 同一持久化门槛后返回三条 `chat.completion.chunk` 和 `[DONE]` |
| 有效 key、未知模型 | 记录模型名的 SHA-256 及 `model_not_found`，返回 404 |
| 未知/过期/撤销 key | 通用 401；不调用 Recorder，不持久保存该 key |
| Recorder 失败或容量已满 | 503；不发送成功 JSON 或 SSE chunk |

固定文本为 `Your request has been received.`，不包含推理结果，不伪造 token 用量，不回显攻击输入。兼容范围是基础 models/chat-completions JSON 与文本 SSE，不承诺完整 OpenAI API、Responses API、多模态推理或 tool 执行兼容。图像 URL 和工具定义作为有界请求数据解析，绝不访问或执行。

绝对形式代理请求、CONNECT、query string、编码路径、压缩请求及顶层代理配置字段均被拒绝。body 默认 128 KiB（可配置 128 B–1 MiB），并发默认 32（1–128），每来源及每凭据每分钟默认 120，来源表最多 4096 项；超限拒绝而不扩张无界内存。请求最多 128 条消息、64 个工具定义、128 条工具调用。默认请求限时 8 秒，生产监听器还必须配置 header/read/write/idle 超时及头部大小限制。

`Registry.Revoke(id, at)` 立即影响后续认证，`Snapshot()` 输出无明文哈希目录。集成层必须先持久保存撤销结果再向管理端报告跨重启撤销成功。网关不把旧场景 revision 的凭据加载到新 revision；轮换时需要部署一致版本。已进入写出的请求与撤销存在并发边界，不能承诺追回已发送字节。

## 事件与解释边界

`Event` 包括 UUID event ID、场景 ID/revision、placement/credential ID、操作和结果、请求模型、消息/工具数量、是否流式、UTC 时间、body SHA-256、PeerIP 和有界 UserAgent。已配置模型名原样记录；未知模型名只存为 `sha256:<64 位十六进制>`，防止请求方将 key 拼进 model 参数造成泄露。模型哈希仍不能证明实际调用了该模型。

包内 PeerIP 只来自 RemoteAddr，不信任 X-Forwarded-For。当前宿主集成层支持一个明确的受信代理 IP：只有该连接来源可提供单个合法 IP 的 X-Forwarded-For，随后才重写传给包的 RemoteAddr。生产 Compose 配合专属 AI 网桥、回环上游端口以及 Caddy 覆盖外来请求头建立该信任边界；脱离这些网络约束单独启用代理信任并不安全。反向代理配置未经验证时，来源字段不能作为真实客户端 IP 的证据。

摘录默认关闭；显式开启后最多 512 字节，已发行 key、常见 key/Bearer 和敏感赋值模式被脱敏，控制字符去除。脱敏规则不保证清除所有敏感自然语言；PeerIP、UserAgent、摘录都必须由 Recorder 在访问受控、加密和有限保留期的证据库中保存。不会保存 Authorization、未知 key、完整消息或完整 tools。body 哈希只能证明同一输入字节对应的摘要，不证明上下文真实性。

当前 `deploy/compose.standalone.yaml` 显式选择 `--excerpt-bytes 256`，所以此部署模板实际会保存经过规则脱敏的有限摘录。需要关闭时将参数设为 `0` 并重建 AI 服务；该变更不删除此前已保存的证据。

`Recorder.Record(context.Context, Event) error` 必须在 durable store 或 durable outbox 落盘成功后返回 nil，并遵守取消和超时。事件在成功响应前记录，因此表示服务端接受并准备响应；它不证明客户端收到或读懂响应。提交模型名只是请求参数，任务历史/工具描述只是请求方提供的数据。

## 场景链验收

`scripts/verify-scenario.py` 需要 Python 3.11+ 和 Paramiko，只针对操作者拥有并授权测试的部署执行。下列示例中的 IP、路径和主机指纹必须换成实际配置：

```sh
python scripts/verify-scenario.py \
  --host 192.0.2.10 \
  --bundle /secure/scenario-v1/bundle.json \
  --publications /secure/publications.json \
  --ssh-host-key-sha256 'SHA256:REPLACE_WITH_INDEPENDENTLY_VERIFIED_FINGERPRINT'
```

SSH host key 指纹应从已有可信的管理连接或离线配置取得；不能把同一待验证网络连接返回的指纹直接作为信任依据。也可用 `--known-hosts` 指定已信任的文件。脚本不使用自动接受未知 host key 的策略，默认测试用户为 `deploy`，密码为专门的合成验收值 `scenario-acceptance-only-v2.4`，不需要宿主或业务凭据。

发布清单由部署工具生成，格式为：

```json
{"publications":[{"placement_id":"portal-old-config","locator":"/lures/0123456789abcdef0123456789abcdef"}]}
```

脚本选取场景中的第一个 SSH 投放位置和第一个 Web 投放位置：通过 SSH 读取虚拟配置、通过 HTTP 80 读取已发布诱饵，核对内容和独立 key 后，实际使用取回的 key 测试 models、普通 chat 和 SSE；另用独立未知 key 验证 401。全部连接只指向 `--host` IP；AI HTTPS 保留配置域名用于 SNI 和系统证书校验，不跟随重定向、不使用环境代理，也没有 TLS 跳过选项。

未提供 Web 清单时，该路径明确标为 skipped；SSH 路径成功仍可能得到整体 passed。因此整体成功只代表输出中实际执行的路径，不能表述为所有投放位置已验收。没有任何发现路径成功时整体失败。该脚本不查询管理证据、不验证出站隔离，也不验证主机重启后的持续性，需配合部署验收和证据关联检查。

输出只有脱敏 JSON，包括 `run_id`、`test_traffic=true`、步骤状态、耗时、固定错误码以及 chat 响应 ID。HTTP User-Agent 为 `AgentHarbor-Acceptance/<run_id>`，测试消息也携带 run ID。标记不等于产品已自动排除统计，分析时须结合响应 ID、时间窗、来源和专门测试命令识别这些请求，不能计入真实攻击或 AI 识别样本。没有调用真实模型，脚本成功也不是 AI 识别精度的验证。

## 证据库恢复校验

对 AI journal 的独立一致快照执行：

```sh
agentharbor ai-verify --database /restore/aidecoy/ai-events.db
```

原始 Fernet 证据密钥通过 `TRAP_AIDECOY_EVIDENCE_KEY` 的受限环境文件注入，不能作为命令行参数或打印到日志。命令以只读方式打开现有数据库，不创建缺失数据库或修改源文件权限；在同一读取快照内检查 SQLite 完整性、密钥校验标记、每条事件密文认证、payload SHA-256 和明文索引与解密事件的一致性。输出仅为成功计数或固定错误，缺钥、错误密钥和篡改均失败退出。

该验证覆盖所有当前保留事件，不受列表接口 1000 条上限限制；它不能独立识别合法记录被删除、seq/接收时间被更改，或整个数据库被回退到较早的有效快照。此类完整性需要独立保管的快照摘要、事件计数/检查点和备份清单共同验证；AI journal 不是带外部锚定的防删改账本。

## 本轮验证

运行 `go test ./internal/scenario ./internal/aidecoy`。测试覆盖独立 key、无明文哈希视图、配置错投和穿越、文件/目录冲突、重复 JSON 身份字段、过期/撤销/重新加载、场景混淆、SSE、落盘失败、PeerIP 来源、不可转发/不抓取 URL、摘录脱敏与默认关闭、模型字段夹带 key、请求体上限、并发和双重限速。`python -m unittest discover -s scripts -p test_verify_scenario.py` 覆盖双投放独立凭据、TLS/IP/SNI 约束、无降级和无敏感输出。`go test -race ./internal/decoyjournal ./internal/app -run 'TestVerify|TestAIVerify'` 覆盖完整库与备份、超过 1000 条的验证、密文/摘要/各索引篡改、缺钥和错误密钥。上述是本地验证，未在公网运行本节验收脚本，未宣称真实攻击流量或识别精度。
