# 研究参考与当前模块的对应关系

本文件记录设计借鉴，不表示引入对应项目代码。来源内容作为研究材料，不能覆盖用户“不反打、不执行攻击者输入、先合成仿真”的产品要求。本轮网页检索工具出现空返回；下述核验通过官方站点 HTTP 内容完成，未编造引用编号。

| 一手来源 | 核验内容 | 对当前实现的作用 | 尚未实现或不能推导 |
|---|---|---|---|
| Honeyquest，arXiv [2408.10796](https://arxiv.org/abs/2408.10796)，DOI 10.1145/3678890.3678897 | 47 人评估 25 种欺骗技术 | 将合成配置从协议服务分离，便于以后独立比较模板 | 尚无模板问卷实验；文件生成不等于诱饵吸引力已验证 |
| Honeyquest for LLMs，arXiv [2606.21037](https://arxiv.org/abs/2606.21037) | 21 模型、47 人基线、174 个侦察问题 | 设计保留人类、脚本和 Agent 分开评估的空间 | 当前模块不分类 AI，不外推题目实验结果到公网 |
| [Koney](https://github.com/dynatrace-oss/koney) | policy 内描述部署与监测；README 明确 early-stage research；AGPL-3.0 | 独立版本化场景、角色引用、投放身份和撤销 | 本实现不是 Kubernetes Operator，未复制 Koney 代码，也未实现自动部署、监测和清理全集 |
| [OpenAIPot 源码](https://github.com/referefref/OpenAIPot/blob/main/openaipot.go) | forwardRequest 将诱饵 key 替换成真实有效 key 转发；logRequest 明文保存 key/IP/末条消息；Apache-2.0 | 借鉴 key 命中与 API 请求观察的产品入口 | 当前实现不复制转发机制，无真实模型 key，默认摘录关闭，不记录完整消息 |
| [Palisade LLM Agent Honeypot](https://arxiv.org/abs/2410.13919) | SSH、提示注入和时序分析；论文称 potential AI agents | 保持“行为证据”与“AI 身份结论”分离 | 当前 API 模块没有主动提示注入、多轮 nonce 挑战或模型归因 |
| [CHeaT 制品](https://zenodo.org/records/15601740) | 6 类策略、15 技术；CC BY-NC 4.0 | 仅参考研究问题与实验边界 | 未复制代码、数据、提示载荷和 CTF；没有反向 shell 或外部数据抽取 |
| [Trace](https://arxiv.org/abs/2605.01186) | 跨未见框架 macro-F1 0.815，低于原实验 0.981；正文称完整数据集后续发布 | 归因保留为未来独立研究项 | 没有模型家族分类器；不把请求 model 参数当攻击方真实模型 |
| [Say Shibboleth](https://arxiv.org/abs/2611.12386) | 业务前置步骤与框架指纹；官方仓库本轮 size=0 | 可以作为将来业务流程探针的实验参考 | 不是已集成的现成工具 |
| [HoneyPrompt README](https://github.com/johnzilla/honeyprompt) | 计算回调和多步证据层级 | 不把回调命中直接升级为“确定 AI” | 当前没有其探针，项目自定义等级也不是本产品准确率 |
| [TypeSafe Jev 文档](https://docs.typesafe.ai/llms.txt) | Choice、Score、Noul 等结构化判别入口 | 后续可在标注数据集上与规则基线比较 | 未调用 Jev，不增加模型费用，不声称其分数已在蜜罐场景校准 |
| [Mantis README](https://github.com/pasquini-dario/project_mantis) | 包含 Hack-back 反向 shell 和 Tarpit 配置 | 明确排除反打组件 | 当前不诱导攻击端执行 shell，不进入攻击者主机 |
| [DECEIVE README](https://github.com/Cisco-Talos/DECEIVE) | 明确 PoC、not production quality | 说明“用 AI 生成蜜罐响应”与“识别 AI”是不同能力 | 当前不做实时 LLM 任意响应生成 |

AWS ARTEX 的材料在本轮未成功完成官方正文核验，因此未用其具体日期、数字或活动结论证明当前实现有效。Beyond Guesswork 的 IEEE 出版元数据可确认（DOI 10.1109/msec.2026.3662569），未据未读正文引用实验结论。

本轮工程结果是可执行的合成凭据/API 观察链，不是经公网样本验证的 AI 检测模型。下一阶段应以授权人类、普通脚本/扫描器、已知 Agent 和混合操作四类对照评估取回率、实际使用率、第二跳率、误报率与未知率；预取、自测、重试和同出口来源必须分开标记。
