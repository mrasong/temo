# one

English | [简体中文](./README.zh-CN.md)

A minimal CLI and server for publishing temporary single-page HTML and Markdown with **true deletion** (no history snapshots, no caching, no search indexing). One CLI seamlessly targets both **Cloudflare Workers + D1 Free Tier** and a **self-hosted Go server (SQLite)**.

## Architecture Highlights

- **Zero-Cost Guarantee (CF Free Tier)**: Uses only Cloudflare Workers Free and D1 Free (no R2), so overage bills are physically impossible.
- **Local Pre-rendering & Gzip Passthrough**: Markdown is rendered locally in the Go CLI via `goldmark` into a self-contained light/dark HTML page and uploaded gzip-compressed. Both the Cloudflare Worker and the Go server remain thin SQLite read/write layers.
- **Shared Schema & Protocol**: Both backends share [sql/schema.sql](./sql/schema.sql) and expose the exact same REST API.
- **True Deletion & Burn Protection**:
  - Responses always include `Cache-Control: no-store, no-cache, must-revalidate` and `X-Robots-Tag: noindex, nofollow, noarchive`.
  - Burn-after-reading (`--burn` / `--max-views`) uses atomic SQLite increments and synchronously runs `DELETE` when the limit is reached, while filtering common chat link-preview crawlers (WeChat, Telegram, Slack, Discord, etc.) so links aren't burned before a human opens them.
  - Management endpoints require `Authorization: Bearer <token>` (never cookies), preventing XSS inside hosted HTML from stealing admin access.

## Quick Start (CLI)

```bash
# Install via Homebrew
brew install mrasong/tap/one

# Or via Go
go install github.com/mrasong/one/cmd/one@latest

# Or build from source
just build

# Publish files (auto-detects html / md, prints URL and copies to clipboard)
one demo.html
one note.md -t 24h                  # auto-delete after 24 hours
one secret.md --burn                # burn after reading (crawler-safe)
one demo.html --slug my-demo        # custom slug (3-32 chars, [a-z0-9-])
one untrusted.html --sandbox        # attach Content-Security-Policy: sandbox

# Pipe from stdin
cat report.md | one --md -t 1h
echo "<h1>hello</h1>" | one --html

# Manage & preview
one ls                              # list active pages, remaining TTL, and views
one update my-demo demo-v2.html     # overwrite in place (purges old content)
one rm my-demo                      # delete immediately
one rm --all                        # wipe all pages
one preview note.md                 # preview locally with identical rendering
```

## Multi-Backend Configuration

Configure multiple backends in `~/.config/one/config.toml` and switch with `-p <profile>`:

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

You can also override settings via `ONE_ENDPOINT` / `ONE_TOKEN` / `ONE_DEFAULT_TTL` or the `--endpoint` / `--token` flags.

## Deploy to Cloudflare Workers (Free Tier)

Uses Cloudflare's official [`cf`](https://developers.cloudflare.com/cf/) CLI with typed [cloudflare.config.ts](./worker/cloudflare.config.ts):

```bash
cd worker
npm install
cf auth login
cf d1 create --name one-db                                     # copy the returned UUID
cf d1 query <database-id> --sql "$(cat ../sql/schema.sql)"     # initialize schema

# Store your admin token in a local secrets file (gitignored)
echo 'ONE_TOKEN=your-secret-token' > .env.secrets
ONE_D1_DATABASE_ID=<database-id> cf deploy --secrets-file .env.secrets
```

`worker/cloudflare.config.ts` includes a free Cron Trigger running every 6 hours to purge expired pages, with observability logs and traces enabled.

## Self-Hosted Go Server

Run directly (auto-creates the SQLite database on first start):

```bash
one serve --addr 127.0.0.1:8080 --data ./data --token "$ONE_TOKEN"
```

Or run with Docker (`alpine:3.21`, static multi-arch binary with no CGO):

```bash
docker run -d --name one \
  -p 8080:8080 \
  -v $(pwd)/data:/data \
  -e ONE_TOKEN="your-secret-token" \
  ghcr.io/mrasong/one:latest

# Or build locally
docker build -t mrasong/one:latest .
```

## License

[MIT](./LICENSE) © 2026 mrasong
