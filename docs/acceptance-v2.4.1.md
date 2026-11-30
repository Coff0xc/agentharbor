# 2.4.1 质量修复发布验收

2026-11-29（America/Los_Angeles）完成本地审计、修复、提交、Linux 构建及公网单机升级。代码提交 `bc43441`，部署目录 `/opt/agentharbor/releases/2.4.1-bc43441`。具体缺陷、删除范围和测试边界见 [质量报告](quality-v2.4.1.md)。

## 固定制品

- 源码包：253 个 Git 跟踪文件，519516 字节，SHA256 `4fed83649e59ed0654448a186b844e95558e1b95c2f3cd29bbccaaf8d7dda567`。
- 运行镜像 ID：`sha256:f459770f103c0628d4b2c8542c04ba082f8c41a5d4385ad4ec158c9566da5da6`。四个应用容器及独立访问门禁使用同一固定 ID；不是可变标签。
- CLI 实测 `agentharbor 2.4.1`；7 个容器均 healthy。源码包、镜像、数据库结构的改动均可追溯，当前 schema 没有迁移。

## 实际验证

| 范围 | 结果与证据 |
|---|---|
| 本地 Go | 完整 test、race、vet、Staticcheck、deadcode、模块一致性和格式检查通过；govulncheck 未发现已知可达漏洞。日志在 [证据目录](evidence/quality-v2.4.1/)。 |
| Python 兼容基线 | 隔离环境按锁安装，Ruff、mypy通过，102 项 pytest 通过、16 项需额外部署的用例跳过；迁移兼容回归通过。另 25 项运维脚本、12 项部署自测、9 项健康自测、4 项 Node 管理页回归通过。 |
| Linux 制品 | 用实际云端构建阶段镜像运行完整 Go 测试，通过后构建 distroless 运行镜像；见 [Linux 日志](evidence/quality-v2.4.1/linux-tests.txt)。 |
| 数据保留 | 同一批数据卷；hub/node/AI/access 配置、场景、发布映射、SSH host key 的前后哈希一致；中心及 AI 库 quick_check 为 ok，检查表计数未下降。见 [升级前](evidence/quality-v2.4.1/before-public.json)、[升级后](evidence/quality-v2.4.1/after-public.json)。哈希仅在受限宿主记录，公开报告仅保留比较结果。 |
| 部署隔离 | 78 项通过：运行身份、只读文件系统、权限与资源限制、两桥网络、DNS、IPv4/IPv6/元数据/宿主/跨桥出口边界。见 [隔离记录](evidence/quality-v2.4.1/isolation.json)。 |
| 公网路径 | SSH 读取配置、Web 获取配置、两套独立 key、models、普通 JSON 和 SSE 推理、未知 key 401 均通过。见 [场景记录](evidence/quality-v2.4.1/scenario.json)。 |
| 证据落盘 | 4 个 JSON/SSE 响应均关联到对应投放点的已保存事件；API journal 总数从 23 增至 29，增加的是本次测试流量，不是 AI 攻击样本。见 [关联记录](evidence/quality-v2.4.1/event-correlation.json)。 |
| 管理 UI | 无头 Edge 验证系统 TLS、外层登录、内层令牌、AI 面板、证据读取、代理后真实客户端字段、切换/退出清除和无 JS 错误；见 [UI 记录](evidence/quality-v2.4.1/management.json)。 |
| 运行健康 | 容器、磁盘、备份时效、journal 容量与 443/8443 TLS 检查通过；见 [健康记录](evidence/quality-v2.4.1/health.json)。 |

## 备份和恢复

升级前备份 `20261129T101647Z-691235c7` 已在独立目录用旧镜像完成恢复验证，并复制本地校验归档哈希，再执行升级。见 [升级前检查点](evidence/quality-v2.4.1/pre-checkpoint.json) 和 [恢复记录](evidence/quality-v2.4.1/pre-restore.json)。

升级后备份 `20261129T101957Z-1ee3be57` 用 2.4.1 镜像完成独立恢复验证；包含四个数据库、配置、场景、密钥和主机密钥。将备份包与当前镜像归档复制到本地 `.local/production`，验证两份归档、manifest 和 51 个备份文件的哈希。见 [升级后检查点](evidence/quality-v2.4.1/post-checkpoint.json)、[恢复记录](evidence/quality-v2.4.1/post-restore.json)、[异机校验](evidence/quality-v2.4.1/offhost-verification.json)。

两次备份时 HTTP/SSH 待投递队列均为空，因此恢复工具正确报告 `key_pairing: not_tested`，不能将其记为密文队列配对验证通过。未进行本轮镜像 `docker load` 后的整机灾难重建。

## 发布范围与限制

宿主管理 SSH 仍为 22，SSH 蜜罐 2222，HTTP 蜜罐 80，HTTPS 管理 443，AI API 8443。原凭据及场景继续有效，未创建或删除业务数据卷。原每日备份与健康检查任务沿用；没有新增外发通知。

本轮没有重启宿主、执行持续容量压测、完整远端 GitHub Actions 或双节点故障演练。Python 的容器/浏览器跳过项不等同于本次实际单机云端验收。本次临时发布脚本首次把不支持的 `--output` 传给健康检查，命令报错后已按正确参数重跑并确认通过；服务升级及此前隔离检查均成功。

API 调用只证明材料或接口被使用，不证明操作者一定是 AI。后续仍需离线容量实验、归档轮换及独立对照样本评测，见 [后续计划](next-iterations.md)。
