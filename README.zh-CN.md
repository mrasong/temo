# temo

[English](./README.md) | 简体中文

**temo**（**te**mporary **me**mo / **de**mo）是一款极简临时 HTML / Markdown 单页发布工具，支持**真正彻底删除**（无历史快照、禁缓存、防收录），一套 CLI 同时对接 **Cloudflare Workers + D1 Free 套餐** 和 **自建 Go Server（SQLite）**。

## 架构特点

- **零费用红线（CF Free Tier）**：仅使用 Cloudflare Workers Free + D1 Free，不含 R2，物理上不存在超额账单风险。
- **Go CLI 本地预渲染 + Gzip 透传**：Markdown 在本地用 `goldmark` 渲染为自适应深浅色的独立 HTML 并 gzip 压缩上传；Cloudflare Worker 和自建 Go Server 都只做轻量 SQLite 读写与响应头控制。
- **共享表结构与协议**：两端共用 [sql/schema.sql](./sql/schema.sql) 和完全一致的 REST API。
- **真删除、长 Slug 与分端 Views 策略**：
  - 响应头强制附带 `Cache-Control: no-store, no-cache, must-revalidate` 与 `X-Robots-Tag: noindex, nofollow, noarchive`。
  - 默认随机 slug 为 16 位小写字母数字（`[a-z0-9]`，约 82.7 bit 熵）并采用无偏随机采样；自定义 `--slug` 支持 3–32 位。
  - 阅后即焚（`--burn` / `--max-views`）采用 SQLite 原子递增并在达标时同步 `DELETE`，同时拦截常见聊天软件预览爬虫（微信 / Telegram / Slack / Discord 等）避免误烧。
  - 普通页面（`max_views = 0`）：**自建 Go Server** 会统计 `/:id` 和 `/:id.raw` 的人工 `GET` 访问次数（过滤 `HEAD` 与预览爬虫）；**Cloudflare Worker** 保持纯读（0 次 D1 写入）以节省免费写配额。
  - 管理接口统一使用 `Authorization: Bearer <token>`，避免托管 HTML 中的 XSS 窃取管理权限。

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
# 推送文件（自动识别 html / md，返回链接并复制到剪贴板）
temo demo.html
temo note.md -t 24h                 # 24 小时后自动销毁
temo secret.md --burn               # 阅后即焚（防爬虫误触发）
temo demo.html --slug my-demo       # 自定义短路径（3-32 位 [a-z0-9-]）
temo untrusted.html --sandbox       # 附带 Content-Security-Policy: sandbox

# 管道输入
cat report.md | temo --md -t 1h
echo "<h1>hello</h1>" | temo --html

# 管理与预览
temo ls                             # 列出存活页面、剩余 TTL 与访问次数
temo update my-demo demo-v2.html    # 原链接覆盖更新，旧内容物理抹除
temo rm my-demo                     # 立即彻底删除
temo rm --all                       # 一键清空全部
temo preview note.md                # 本地临时预览（与线上渲染效果一致）
```

## 多后端配置

在 `~/.config/temo/config.toml` 配置多个后端，用 `-p <profile>` 切换：

```toml
default = "cf"

[profiles.cf]
endpoint = "https://temo.example.com"
token = "your-cf-secret-token"
default_ttl = "7d"

[profiles.nas]
endpoint = "https://temo.internal.example.com"
token = "your-nas-secret-token"
default_ttl = "30d"
```

也可以通过环境变量 `TEMO_ENDPOINT` / `TEMO_TOKEN` / `TEMO_DEFAULT_TTL` 或参数 `--endpoint` / `--token` 临时覆盖。

## 部署 Cloudflare Worker（Free Tier）

使用 Cloudflare 官方推荐的 [`cf`](https://developers.cloudflare.com/cf/) CLI 和类型化配置 [cloudflare.config.ts](./worker/cloudflare.config.ts)：

```bash
cd worker
npm install
cf auth login
cf d1 create --name temo-db                                    # 复制返回的 UUID
cf d1 query <database-id> --sql "$(cat ../sql/schema.sql)"     # 初始化表结构

# 将管理 Token 写入本地 secrets 文件（已在 .gitignore 中忽略）
echo 'TEMO_TOKEN=your-secret-token' > .env.secrets
TEMO_D1_DATABASE_ID=<database-id> cf deploy --secrets-file .env.secrets

# 可选：绑定同一 Cloudflare 账号下的自定义域名
TEMO_D1_DATABASE_ID=<database-id> TEMO_DOMAIN=temo.example.com cf deploy --secrets-file .env.secrets
```

`worker/cloudflare.config.ts` 已配置每 6 小时执行一次的免费 Cron Trigger 自动清理过期页面，并启用了 observability 日志与 traces。

## 自建 Go Server

### 直接运行

首次启动自动建表：

```bash
temo serve --addr 127.0.0.1:8080 --data ./data --token "$TEMO_TOKEN"
```

### Docker Compose

下载 [docker-compose.yml](./docker-compose.yml)，将 `TEMO_TOKEN` 写入 `.env` 后启动：

```bash
curl -fsSLO https://raw.githubusercontent.com/mrasong/temo/main/docker-compose.yml
echo 'TEMO_TOKEN=your-secret-token' > .env
docker compose up -d

# 查看日志、拉取更新、停止
docker compose logs -f
docker compose pull && docker compose up -d
docker compose down
```

默认监听端口 `5021`（可通过 `TEMO_PORT` 覆盖，或在反向代理场景下改为 `127.0.0.1:5021:5021`），并使用命名卷 `temo-data` 持久化 SQLite 数据以避免 UID `10001` 权限问题。若在 Linux 上改用宿主机目录挂载（`./data:/data`），请先执行 `chown 10001:10001 ./data`。

### Docker CLI

或使用 Docker（基于 `alpine:3.21`，多架构静态二进制无 CGO）：

```bash
docker run -d --name temo \
  -p 8080:8080 \
  -v $(pwd)/data:/data \
  -e TEMO_TOKEN="your-secret-token" \
  ghcr.io/mrasong/temo:latest

# 或本地构建
docker build -t mrasong/temo:latest .
```

## License

[MIT](./LICENSE) © 2026 mrasong
