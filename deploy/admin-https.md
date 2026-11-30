# 远程 HTTPS 管理入口

单机部署可以追加 `compose.admin.yaml`，通过 `https://管理地址/` 先登录外层访问入口，再使用 `hub.env` 的 `TRAP_ADMIN_TOKEN` 登录工作台。外层账号密码与管理员 Token 独立；外层未登录时，后台 HTML、静态脚本、管理 API 和指标均不可访问。浏览器只在当前页面内存保存内层令牌。中心仍监听宿主回环 9000；HTTP/SSH 蜜罐和现有节点配置不变。

该入口增加了公网管理面。公网管理操作需要有效外层会话和内层凭据，两层认证不是 MFA。TLS、限流和路径隔离不能替代凭据保管，也不保证抵抗分布式拒绝服务。固定来源的部署应在宿主或上游防火墙限制管理 443 的来源；使用来源限制时仍须允许 CA 的 TLS-ALPN-01 验证，否则应改用具备 DNS 验证的证书方案或通过 VPN 访问。

## 部署

仅用于 Linux 单机部署。宿主 443、回环 9080、9081 和 9082 必须空闲，原中心须在 `127.0.0.1:9000` 就绪。Caddy、NGINX 和访问门禁使用宿主网络，但不会加入蜜罐 Docker bridge；原蜜罐出站隔离规则继续生效。Caddy/NGINX 镜像固定 digest，配置只读，丢弃默认 capabilities；仅 TLS 容器保留绑定低端口所需的 `NET_BIND_SERVICE`。门禁由同一 Dockerfile 构建，通过 `TRAP_ACCESS_IMAGE` 选择已验证镜像；生产应记录或指定镜像 ID。

将 `compose.admin.yaml`、`Caddyfile.admin` 和 `nginx.admin.conf` 放到 `/opt/agentharbor/deploy`，在 `/opt/agentharbor/admin.env` 设置：

```dotenv
TRAP_ADMIN_HOST=你的公网IPv4地址或DNS名称
TRAP_ACCESS_IMAGE=agentharbor:2.10.1
TRAP_ACCESS_ENV_FILE=../access.env
```

构建门禁镜像：`docker build -t agentharbor:2.10.1 .`。它使用 `serve access` 命令，只读取下面三个环境变量，不挂载中心数据库，也不接收内层 Token。在 `/opt/agentharbor/access.env` 单独保存：

```dotenv
TRAP_ACCESS_USER=admin
TRAP_ACCESS_PASSWORD_HASH='粘贴bcrypt哈希，保留单引号'
TRAP_ACCESS_ORIGIN=https://你的公网IPv4地址或DNS名称
```

使用独立的随机强密码，不复用 SSH 密码或管理员 Token。可通过已有固定版本 Caddy 交互生成哈希：

```sh
docker run --rm -it caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 caddy hash-password --algorithm bcrypt --bcrypt-cost 12
```

密码从终端隐藏输入，不放入命令参数。哈希必须在 dotenv 中保留单引号，避免 `$` 被 Compose 插值。`TRAP_ACCESS_ORIGIN` 必须是实际 HTTPS origin，不带路径或结尾斜杠。部署缺少凭据或配置不合法时，门禁拒绝启动。

DNS 名称需要正确的 A 记录。按实际使用的地址配置证书和防火墙；未配置可达的 IPv6 入口时，不要给该名称添加 AAAA 记录。示例占位符必须替换为实际地址。

```sh
chmod 600 /opt/agentharbor/admin.env /opt/agentharbor/access.env
docker compose --env-file /opt/agentharbor/admin.env -f /opt/agentharbor/deploy/compose.admin.yaml config --quiet
docker compose --env-file /opt/agentharbor/admin.env -f /opt/agentharbor/deploy/compose.admin.yaml up -d --wait
```

在现有防火墙中放行 TCP 443。Caddy 显式使用 Let's Encrypt `shortlived` profile，并通过 443 的 TLS-ALPN-01 自动签发、续期 IP 或 DNS 证书。HTTP-01 和自动 HTTP 跳转关闭，避免占用蜜罐 80。证书签发前 TLS 连接可能失败；不要通过关闭浏览器证书验证绕过它。无需放行 9000、9080、9081、9082 或 Caddy 配置 API，后者已禁用。

使用系统信任库检查实际证书，随后用浏览器登录：

```sh
curl --fail --silent --show-error https://管理地址/_access/login -o /dev/null
curl --silent --output /dev/null --write-out '%{http_code}\n' https://管理地址/api/v1/overview
curl --silent --output /dev/null --write-out '%{http_code}\n' https://管理地址/internal/v1/heartbeat
```

第一条应成功，后两条应分别返回 401 和 404。不要将真实 Token 写到命令行、URL 或访问日志中。健康检查只验证代理进程和后端就绪，不代替外网 TLS 与证书到期检查。

## 会话与退出

外层会话使用 256 位随机值，服务端仅存散列，Cookie 设置 `Secure`、`HttpOnly`、`SameSite=Strict` 和 `__Host-` 前缀。30 分钟无请求或登录满 8 小时后失效；后台自动刷新也算请求。会话只保存在门禁内存，重启门禁或更换密码后重建容器会使全部外层会话失效。

访问 `https://管理地址/_access/logout`，点击“退出外层登录”撤销服务端会话并清除 Cookie。原工作台“退出连接”仍只清除内层 Token；共用设备上应同时退出外层。登录和退出表单验证同源 Origin 与 CSRF 值；管理写操作也要求匹配 Origin。

每个来源每分钟最多 5 次有效格式的登录尝试，全局最多 30 次，密码校验串行执行。失败消息不区分账号或密码错误。最多保留 128 个外层会话，达到上限拒绝新会话，不驱逐其他有效登录。

## 边界与观测

- 公网仅公开外层登录页及其样式；原管理页面、静态资源、`/api/v1/` 和 `/metrics` 先验证外层会话，内层 API 仍验证原 Token。内部节点/Agent 接口和健康接口不转发。
- Caddy 重写转发来源，NGINX 只信任回环代理。每来源限速 5 请求/秒、允许 30 次突发、最多 20 个并发请求；超限返回 429。外层登录和退出各自独立限速 2 请求/秒、允许 5 次突发，普通请求耗尽限额后仍可退出并返回登录页。原应用限流仍生效，经过代理的应用层计数会聚合。
- 请求正文限制为 1 MiB，设置请求头、正文、上游和空闲超时。现有管理接口的数据格式、认证与错误码保持不变；新增代理可能返回 413、429 或上游不可用错误。
- NGINX 仅记录状态、字节数、耗时、上游状态及限流状态，不记录来源 IP、URL、请求头或正文。Caddy 错误日志过滤请求对象和响应头；不启用访问日志。
- 门禁记录成功/失败登录、退出和上游错误类型，不记录账号、密码、Cookie、Token 或来源地址。
- TLS 状态持久化在 `agentharbor-admin_admin-tls` 卷，包含私钥及 ACME 账号，按密钥资料保护。不要删除该卷进行日常重启，避免丢失续期状态。

```sh
docker compose --env-file /opt/agentharbor/admin.env -f /opt/agentharbor/deploy/compose.admin.yaml ps
docker compose --env-file /opt/agentharbor/admin.env -f /opt/agentharbor/deploy/compose.admin.yaml logs --tail 50
```

## 更新、回退与验证

代理是独立 Compose project，可以单独启停；不需要重建中心或修改数据库。更新前保留三个配置文件、`admin.env`、`access.env` 和 TLS 卷的受控备份，验证配置后只更新管理 project。门禁不可用时请求失败，不回退为直接访问中心。回退时先撤销本入口的 TCP 443 放行，再执行下列命令；原 SSH 隧道入口仍可使用：

```sh
docker compose --env-file /opt/agentharbor/admin.env -f /opt/agentharbor/deploy/compose.admin.yaml down
```

上述命令不带 `--volumes`，保留证书和续期状态。需要恢复公网入口时，以备份配置重新启动并验证 TLS 后恢复防火墙规则。

公网认证约定有意改变：调用方包括浏览器、API 客户端和指标采集器，原来只带 Bearer 的公网请求现在返回 `access_login_required`。迁移时先 GET `/_access/login` 获取 CSRF Cookie，再以相同 Cookie、匹配的 Origin 和表单字段 `username`、`password`、`csrf` POST 登录，保存返回的会话 Cookie；API 继续携带原 Bearer，写操作还需 Origin。会话到期后重新登录。可信宿主上的回环 API 与节点上报协议不变。回退到无外层认证的旧代理会重新暴露原登录页，应保持 443 关闭直到确认目标配置。

本地验收使用现有真实 Go 中心和隔离测试证书，不向公共 CA 申请测试证书：

```sh
uv run --locked --extra dev playwright install --with-deps chromium
RUN_CONTAINER_TESTS=1 uv run --locked --extra dev pytest tests/test_admin_gateway.py -s
```

覆盖外层页面隔离、仅持内层 Token 无法绕过、两层有效/无效认证、CSRF、内部路径和编码路径隔离、正文上限、伪造转发头的限流测试、限流后退出与 Cookie 重放拒绝，以及日志中无测试凭据和来源地址。真实 Chromium 另外验证表单来源、两层登录与退出；本地浏览器仅对隔离测试 CA 忽略证书错误，HTTP 客户端独立校验该 CA，生产浏览器不关闭证书验证。Go 测试另外覆盖会话轮换、空闲/绝对到期、门禁重启失效与不安全配置拒绝。公共证书签发与续期状态须在实际部署另外核验。
