# 源码、兼容基线与发布范围

当前运行入口是 Go `cmd/agentharbor`，Docker 构建上下文采用允许列表，仅包含 Go 构建所需文件。Python 1.2 的 `src/agentharbor`、`tests`、`pyproject.toml`、`uv.lock` 和 `requirements.lock` 保留为数据、协议与回滚兼容基线：CI 使用锁定环境运行它们，`tests/test_go_migration.py` 会实际启动 Python 中心，验证旧数据库、凭据、证据、审计链和节点补传。不能因为这些文件不进入当前镜像就删除。

`cowrie-requirements.lock` 是原 1.1 依赖解析记录，生成源 `upstream/cowrie` 已不由仓库跟踪，当前构建、CI 与运行代码没有引用它。保留它供历史制品核查，不用于安装当前版本依赖。被 Git 忽略的本地研究副本、缓存和 `.local/` 运维材料不属于发布源码，也不是可据此删除的仓库代码。

## Go 部署源码包

在 Git 工作副本中运行：

```sh
python scripts/package-source.py --output /restricted/releases/agentharbor-source.tar.gz
```

打包使用 Git 跟踪清单和明确目录范围，读取这些文件当前工作副本的内容。新源码须先纳入 Git 跟踪，否则不会进入发布包。未跟踪配置和其他本地文件不会因为放在 `deploy/`、`scripts/` 等目录而进入归档；常见密钥、环境文件、数据库和缓存路径即使误入跟踪清单也会被拒绝。仍需审查拟提交文件的内容，文件名检查不等于秘密扫描。

该包包含 Go 源码、第三方许可、部署与运维脚本和文档；不包含 `docs/evidence`、Python 兼容基线及其测试依赖。它用于在部署主机构建 Go 镜像。完整开发与 CI 使用 Git 仓库，不能拿这个精简包代替完整开发仓库运行全部兼容测试。

归档拒绝符号链接、Windows 重解析点、硬链接、缺失跟踪文件和未解决的 Git 合并条目。输出归档及旁边的 `.json` 清单都必须是新文件；清单的 SHA-256 对应实际写入归档的内容。Git 的可执行位会保留到归档，Windows 打包不会使启动脚本丢失可执行位。

## 静态检查范围

CI 对 Go 运行 `go vet` 和固定版本的 Staticcheck，对 Python 兼容基线执行完整 Ruff 规则及 mypy。运维脚本的附加 Ruff `F` 检查覆盖 `scripts`、`deploy` 和 `.github/scripts`，用于发现无效引用、未使用导入等问题；该检查不是所有 Ruff 风格及安全规则均已通过的声明。

源码打包回归、备份与场景校验器单测在临时本地目录运行，不接触生产。管理台敏感详情的独立回归由 `node --test scripts/test-aidecoy-ui.cjs` 执行；它使用 Node 内置模块，不需要 npm 依赖。部署检查自测、语法检查和这些离线回归均不能代替目标机器的部署验收。
