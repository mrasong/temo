# temo

[English](./README.md) | 简体中文

**temo**（**te**mporary **me**mo / **de**mo）是一款极简临时 HTML / Markdown / JSON / 纯文本发布工具，支持**真正彻底删除**（无历史快照、禁缓存、防收录），一套 CLI 同时对接 **Cloudflare Workers + D1 Free 套餐** 和 **自建 Go Server（SQLite）**。

## 架构特点

- **零费用红线（CF Free Tier）**：仅使用 Cloudflare Workers Free + D1 Free，不含 R2，物理上不存在超额账单风险。
- **Go CLI 本地预渲染 + Gzip 透传**：Markdown 在本地用 `goldmark` 渲染为自适应深浅色的独立 HTML 并 gzip 压缩上传（HTML 跳过重复的 `raw_body` 存储，Cloudflare D1 端实际容量翻倍；`/:id.raw` 仅保留 Markdown 原始源码）。Cloudflare Worker 和自建 Go Server 都只做轻量 SQLite 读写与响应头控制。
- **共享表结构与协议**：两端共用 [sql/schema.sql](./sql/schema.sql) 和完全一致的 REST API。
- **真删除、长 Slug 与分端 Views 策略**：
  - 响应头强制附带 `Cache-Control: no-store, no-cache, must-revalidate` 与 `X-Robots-Tag: noindex, nofollow, noarchive`。
  - 默认随机 slug 为 16 位小写字母数字（`[a-z0-9]`，约 82.7 bit 熵）并采用无偏随机采样；自定义 `--slug` 支持 3–32 位。
  - 阅后即焚（`--burn` / `--max-views`）采用 SQLite 原子递增并在达标时同步 `DELETE`，同时拦截常见聊天软件预览爬虫（微信 / Telegram / Slack / Discord 等）避免误烧。
  - 普通页面（`max_views = 0`）：**自建 Go Server** 会统计 `/:id` 和 `/:id.raw` 的人工 `GET` 访问次数（过滤 `HEAD` 与预览爬虫）；**Cloudflare Worker** 保持纯读（0 次 D1 写入）以节省免费写配额。
  - 管理接口采用 **`Authorization: TEMO-Ed25519`** 多公钥请求签名认证（含 `kid`、`ts` ±300s 防重放窗口与请求体 SHA-256 哈希）。服务端只存公钥（零私钥存储、鉴权 0 次 DB / D1 查询），支持按 `owner`（`user` 或 `user/device` ClientID）多租户隔离与可选服务端 `admins` 授权（可按单设备或整用户授予）。

## 安装

### Homebrew（推荐，macOS / Linux）

```bash
brew install mrasong/tap/temo
```

### Go

```bash
go install github.com/mrasong/temo/cmd/temo@latest
```

### 预编译二进制

前往 [GitHub Releases](https://github.com/mrasong/temo/releases) 下载适用于 macOS、Linux 与 Windows（`amd64` / `arm64`）的压缩包。

### 从源码构建

```bash
git clone https://github.com/mrasong/temo.git
cd temo
just build   # 产物位于 ./bin/temo
```

## 使用方法（CLI）

```bash
# 生成 Ed25519 密钥对（加 -o 可按 0600 权限直接落盘私钥）
temo keygen
temo keygen -o ~/.config/temo/temo.key
temo keygen -i ~/.config/temo/temo.key  # 从已有私钥推导 PublicKey 与 KeyID（也可直接传 -i <PrivateKey>）

# 可选：将 OpenSSL Ed25519 PEM 转换为 43 位 base64url 格式
openssl genpkey -algorithm ED25519 -out temo.pem
temo keygen --from-pem temo.pem -o ~/.config/temo/temo.key

# 推送文件（自动识别 md / html / json；其余任意文本文件默认按 txt）
temo demo.html
temo note.md -t 24h                 # 24 小时后自动销毁
temo data.json                      # 返回 application/json 响应头
temo app.log                        # 返回 text/plain（.yaml/.yml/.toml/.sh/.jsonc 等同理）
temo doc.html -t never              # 永不过期（需服务端开启 max_ttl: "never"）
temo secret.md --burn               # 阅后即焚（防爬虫误触发）
temo demo.html --slug my-demo       # 自定义短路径（3-32 位 [a-z0-9-]）
temo untrusted.html --sandbox       # 附带 Content-Security-Policy: sandbox

# 管道输入（默认纯文本，可用 --md / --html / --json 显式指定）
git diff | temo -t 1h
cat report.md | temo --md -t 1h
echo "<h1>hello</h1>" | temo --html
echo '{"ok":true}' | temo --json

# 管理与预览
temo ls                             # 列出当前用户的存活页面（TTY 下自动着色，遵循 NO_COLOR）
temo ls -a                          # 列出所有用户的存活页面及归属 OWNER（仅管理员）
temo ls --json                      # 输出 JSON 便于搭配 jq / fzf / 脚本使用
temo update my-demo demo-v2.html    # 原链接覆盖更新，旧内容物理抹除
temo rm my-demo                     # 立即彻底删除
temo rm --all                       # 清空当前用户自己的全部页面（默认交互确认，-y 跳过）
temo rm --all --everyone            # 清空所有用户的全部页面（仅管理员，需输入 yes 或传 -y）
temo preview note.md                # 本地临时预览（与线上渲染效果一致）
```

## 多后端配置

在 `~/.config/temo/config.toml` 配置多个后端（自动按顺序探测 `config.{toml,yaml,yml,ini,json}`，或通过 `TEMO_CONFIG` 指定），用 `-p <profile>` 切换：

```toml
default = "cf"

[profiles.cf]
endpoint = "https://temo.example.com"
private_key = "<43-char-private-key>"
# 或指向存放私钥的文件：
# private_key_file = "~/.config/temo/temo.key"
default_ttl = "3d"

[profiles.nas]
endpoint = "http://127.0.0.1:5021"
private_key_file = "~/.config/temo/nas.key"
default_ttl = "30d"
```

也可以通过环境变量 `TEMO_ENDPOINT` / `TEMO_PRIVATE_KEY` / `TEMO_PRIVATE_KEY_FILE` / `TEMO_DEFAULT_TTL` 或参数 `--endpoint` / `--private-key` / `--private-key-file` 临时覆盖。

## 部署 Cloudflare Worker（Free Tier）

使用 Cloudflare 官方推荐的 [`cf`](https://developers.cloudflare.com/cf/) CLI 和类型化配置 [cloudflare.config.ts](./worker/cloudflare.config.ts)：

```bash
cd worker
npm install
cf auth login
cf d1 create --name temo-db                                    # 复制返回的 UUID
cf d1 query <database-id> --sql "$(cat ../sql/schema.sql)"     # 初始化表结构

# 公钥非机密，直接通过 TEMO_PUBLIC_KEYS 传入（支持 JSON 对象或逗号分隔的 label:<pubkey>）
TEMO_D1_DATABASE_ID=<database-id> \
TEMO_PUBLIC_KEYS='{"alice/macbook":"<pubkey1>","alice/ci":"<pubkey2>","bob":"<pubkey3>"}' \
TEMO_ADMINS='alice/macbook' \
cf deploy

# 或直接从本地 server.yaml 读取 pks 与可选 admins 字段注入（仅在本地解析，不上传配置文件本身）
TEMO_D1_DATABASE_ID=<database-id> TEMO_SERVER_CONFIG=../server.yaml cf deploy

# 可选：开启永久页面（-t never / -1）并绑定自定义域名
TEMO_D1_DATABASE_ID=<database-id> \
TEMO_DOMAIN=temo.example.com \
TEMO_MAX_TTL=never \
TEMO_PUBLIC_KEYS='{"macbook":"<pubkey1>"}' \
cf deploy
```

`worker/cloudflare.config.ts` 已配置每 6 小时执行一次的免费 Cron Trigger 自动清理过期页面，并启用了 observability 日志与 traces。

## 自建 Go Server

### 配置文件（`server.yaml`）

复制 [server.example.yaml](./server.example.yaml) 为 `server.yaml`。基于 Viper，支持 YAML / TOML / INI / JSON 以及 `${env.NAME:-default}` 占位符展开：

```yaml
addr: "0.0.0.0:${env.TEMO_PORT:-5021}"
data: "/data"
default_ttl: "3d"
max_ttl: "30d"       # 设为 "never" 或 "-1" 可允许永久页面
cleanup_interval: "1h"
max_body_bytes: 0

pks:
  alice/macbook: "<pubkey1>"
  alice/ci: "<pubkey2>"
  bob: "<pubkey3>"

# 可选：授予管理员权限（支持指定单设备 clientID 或整用户 owner，不区分大小写）
admins:
  - "alice/macbook"
```

ClientID 支持 `"user"` 或 `"user/device"` 格式——同一用户下的多个设备共享 `owner` 页面空间，非管理员越权修改或删除他人页面会返回 `403 Forbidden`。客户端只需配置自己的 `private_key`（服务端启动时自动在内存中索引 `pks` 与 `admins`）。修改 `server.yaml` 后发送 `SIGHUP`（`kill -HUP <pid>`）即可零停机热重载公钥与管理员列表。

### 直接运行

```bash
temo serve -c ./server.yaml
# 或直接通过参数传入公钥：
temo serve --addr 127.0.0.1:5021 --data ./data --public-keys "macbook:<pubkey1>"
```

### Docker Compose

下载 [docker-compose.yml](./docker-compose.yml) 与 [server.example.yaml](./server.example.yaml)，填入 `temo keygen` 生成的公钥后直接启动（无需 `.env` 或前置环境变量）：

```bash
curl -fsSLO https://raw.githubusercontent.com/mrasong/temo/main/docker-compose.yml
curl -fsSLO https://raw.githubusercontent.com/mrasong/temo/main/server.example.yaml
mv server.example.yaml server.yaml
# 编辑 server.yaml 填入 `temo keygen` 生成的公钥
docker compose up -d

# 查看日志、拉取更新、停止
docker compose logs -f
docker compose pull && docker compose up -d
docker compose down
```

Compose 默认监听端口 `5021`，并使用命名卷 `temo-data` 持久化 SQLite 数据以避免 UID `10001` 权限问题。若在 Linux 上改用宿主机目录挂载（`./data:/data`），请先执行 `chown 10001:10001 ./data`。

### Docker CLI

或使用 Docker（基于 `alpine:3.21`，多架构静态二进制无 CGO）：

```bash
docker run -d --name temo \
  -p 5021:5021 \
  -v $(pwd)/data:/data \
  -e TEMO_PUBLIC_KEYS="macbook:<pubkey1>" \
  ghcr.io/mrasong/temo:latest

# 或本地构建
docker build -t mrasong/temo:latest .
```

## License

[MIT](./LICENSE) © 2026 mrasong
