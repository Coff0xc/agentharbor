# 2.0 Go 运行依赖

2.0 运行镜像只包含 Go 制品。完整模块版本、原始许可文本和 Go 标准库声明见 [third_party/README.md](../third_party/README.md)，随镜像安装到 `/usr/share/agentharbor/third_party`。基础镜像保留其系统包版权。下面的 Python/AsyncSSH 声明适用于保留的 1.2 源码、wheel 和旧镜像，不代表 Go 镜像包含这些组件。

# 第三方来源

1.2 的 SSH 传输使用未经修改的 [AsyncSSH 2.24.1](https://github.com/ronf/asyncssh/tree/v2.24.1)。已读取安装分发包的 METADATA、LICENSE，以及服务器、连接、进程和通道实现，核对认证、会话工厂、转发默认拒绝、窗口、行编辑及超时行为。仿真层调用和继承通用 SSH API，不复制其内部实现。

AsyncSSH 分发包标注 `EPL-2.0 OR GPL-2.0-or-later`；本产品使用 EPL-2.0 路径，保留依赖分发包内的 LICENSE 和版权信息。源代码可从上述版本标签及 [2.24.1 源码归档](https://github.com/ronf/asyncssh/archive/refs/tags/v2.24.1.tar.gz) 获取。EPL-2.0 含源代码提供和分发声明义务，并非 MIT/BSD 式许可；后续若修改该库，应保留相应修改源码和许可证。发行镜像通过 pip 安装锁定分发包，其 `asyncssh-2.24.1.dist-info/licenses/LICENSE` 保留许可文本。

Python 运行依赖和哈希见 `requirements.lock`，包含开发依赖的解析结果见 `uv.lock`。Docker 基础镜像使用 digest 固定，依赖的 dist-info 及各自许可文本由安装包保留。该列表不替代对整个镜像及基础系统包的分发义务核对。

## 旧版本来源

1.1 使用 [Cowrie v3.1.8，提交 183a3b1bc361bb941e1d54874922399baac42af0](https://github.com/cowrie/cowrie/tree/183a3b1bc361bb941e1d54874922399baac42af0)。历史版本含对 shell 协议命令选择、Twisted 插件启动和打包版本的修改；原许可证及逐文件 SPDX 信息仍保留在该版本的 Git 历史中。

旧 Cowrie 包含标注 `LicenseRef-FoxIO-1.1` 的 JA4 组件，其许可限制收费、托管等商用场景；没有额外商用授权证据。1.2 从 runtime 依赖、wheel 包清单、Docker COPY 和构建上下文中移除 Cowrie/Twisted/FoxIO，旧源码不再由当前版本跟踪。本机可能保留被忽略的 `upstream/` 研究副本，不参与新发行物。

旧 1.1 镜像和 wheel 的许可条件没有因新版本变化而消失。回退或分发历史制品时仍需核对其原许可证。

仓库保留的 `cowrie-requirements.lock` 仅用于核查旧 1.1 依赖，不参与当前构建、CI 或运行安装。保留范围与 Go 部署源码包的区别见[源码维护说明](source-maintenance.md)。

调研中的 T-Pot、OpenCanary、Dionaea、Galah、Canarytokens、Beelzebub 与 CHeaT 未复制运行时代码；研究参考不构成对其代码、数据或提示模板的复用许可。
