# one

[English](./README.md) | 简体中文

极简临时 HTML / Markdown 单页发布工具，支持**真正彻底删除**（无历史快照、禁缓存、防收录），一套 CLI 同时对接 **Cloudflare Workers + D1 Free 套餐** 和 **自建 Go Server（SQLite）**。

## 架构特点

- **零费用红线（CF Free Tier）**：仅使用 Cloudflare Workers Free + D1 Free，不含 R2，物理上不存在超额账单风险。
- **Go CLI 本地预渲染 + Gzip 透传**：Markdown 在本地用 `goldmark` 渲染为自适应深浅色的独立 HTML 并 gzip 压缩上传；Cloudflare Worker 和自建 Go Server 都只做轻量 SQLite 读写与响应头控制。
- **共享表结构与协议**：两端共用 [sql/schema.sql](./sql/schema.sql) 和完全一致的 REST API。
- **真删除与防误触**：
  - 响应头强制附带 `Cache-Control: no-store, no-cache, must-revalidate` 与 `X-Robots-Tag: noindex, nofollow, noarchive`。
  - 阅后即焚（`--burn` / `--max-views`）采用 SQLite 原子递增并在达标时同步 `DELETE`，同时拦截常见聊天软件预览爬虫（微信 / Telegram / Slack / Discord 等）避免误烧。
  - 管理接口统一使用 `Authorization: Bearer <token>`，避免托管 HTML 中的 XSS 窃取管理权限。

## 快速使用（CLI）

```bash
# 通过 Homebrew 安装
brew install mrasong/tap/one

# 或通过 Go 安装
go install github.com/mrasong/one/cmd/one@latest

# 或从源码构建
just build

# 推送文件（自动识别 html / md，返回链接并复制到剪贴板）
one demo.html
one note.md -t 24h                  # 24 小时后自动销毁
one secret.md --burn                # 阅后即焚（防爬虫误触发）
one demo.html --slug my-demo        # 自定义短路径（3-32 位 [a-z0-9-]）
one untrusted.html --sandbox        # 附带 Content-Security-Policy: sandbox

# 管道输入
cat report.md | one --md -t 1h
echo "<h1>hello</h1>" | one --html

# 管理与预览
one ls                              # 列出存活页面、剩余 TTL 与访问次数
one update my-demo demo-v2.html     # 原链接覆盖更新，旧内容物理抹除
one rm my-demo                      # 立即彻底删除
one rm --all                        # 一键清空全部
one preview note.md                 # 本地临时预览（与线上渲染效果一致）
```

## 多后端配置

在 `~/.config/one/config.toml` 配置多个后端，用 `-p <profile>` 切换：

```toml
default = "cf"

[profiles.cf]
endpoint = "https://one.example.com"
token = "your-cf-secret-token"
default_ttl = "7d"

[profiles.nas]
endpoint = "https://one.internal.example.com"
token = "your-nas-secret-token"
default_ttl = "30d"
```

也可以通过环境变量 `ONE_ENDPOINT` / `ONE_TOKEN` / `ONE_DEFAULT_TTL` 或参数 `--endpoint` / `--token` 临时覆盖。

## 部署 Cloudflare Worker（Free Tier）

使用 Cloudflare 官方推荐的 [`cf`](https://developers.cloudflare.com/cf/) CLI 和类型化配置 [cloudflare.config.ts](./worker/cloudflare.config.ts)：

```bash
cd worker
npm install
cf auth login
cf d1 create --name one-db                                     # 复制返回的 UUID
cf d1 query <database-id> --sql "$(cat ../sql/schema.sql)"     # 初始化表结构

# 将管理 Token 写入本地 secrets 文件（已在 .gitignore 中忽略）
echo 'ONE_TOKEN=your-secret-token' > .env.secrets
ONE_D1_DATABASE_ID=<database-id> cf deploy --secrets-file .env.secrets
```

`worker/cloudflare.config.ts` 已配置每 6 小时执行一次的免费 Cron Trigger 自动清理过期页面，并启用了 observability 日志与 traces。

## 自建 Go Server

直接运行（首次启动自动建表）：

```bash
one serve --addr 127.0.0.1:8080 --data ./data --token "$ONE_TOKEN"
```

或使用 Docker（基于 `alpine:3.21`，多架构静态二进制无 CGO）：

```bash
docker run -d --name one \
  -p 8080:8080 \
  -v $(pwd)/data:/data \
  -e ONE_TOKEN="your-secret-token" \
  ghcr.io/mrasong/one:latest

# 或本地构建
docker build -t mrasong/one:latest .
```

## License

[MIT](./LICENSE) © 2026 mrasong
