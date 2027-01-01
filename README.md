# temo

English | [简体中文](./README.zh-CN.md)

**temo** (**te**mporary **me**mo / **de**mo) is a minimal CLI and server for publishing temporary single-page HTML, Markdown, JSON, and plain text with **true deletion** (no history snapshots, no caching, no search indexing). One CLI seamlessly targets both **Cloudflare Workers + D1 Free Tier** and a **self-hosted Go server (SQLite)**.

## Architecture Highlights

- **Zero-Cost Guarantee (CF Free Tier)**: Uses only Cloudflare Workers Free and D1 Free (no R2), so overage bills are physically impossible.
- **Local Pre-rendering & Gzip Passthrough**: Markdown is rendered locally in the Go CLI via `goldmark` into a self-contained light/dark HTML page and uploaded gzip-compressed (HTML uploads skip duplicate `raw_body` storage, doubling effective Cloudflare D1 capacity; `/:id.raw` serves original Markdown source). Both the Cloudflare Worker and the Go server remain thin SQLite read/write layers.
- **Shared Schema & Protocol**: Both backends share [sql/schema.sql](./sql/schema.sql) and expose the exact same REST API.
- **True Deletion, Long Slugs & Split View Tracking**:
  - Responses always include `Cache-Control: no-store, no-cache, must-revalidate` and `X-Robots-Tag: noindex, nofollow, noarchive`.
  - Random slugs default to 16 lowercase alphanumeric characters (`[a-z0-9]`, ~82.7 bits of entropy) with unbiased random sampling; custom `--slug` supports 3–32 characters.
  - Burn-after-reading (`--burn` / `--max-views`) uses atomic SQLite increments and synchronously runs `DELETE` when the limit is reached, while filtering common chat link-preview crawlers (WeChat, Telegram, Slack, Discord, etc.) so links aren't burned before a human opens them.
  - For normal pages (`max_views = 0`), the **self-hosted Go server** counts human `GET` views on both `/:id` and `/:id.raw` (ignoring `HEAD` and preview crawlers), while the **Cloudflare Worker** keeps normal pages read-only (0 D1 writes) to preserve the free write quota.
  - Management endpoints use **`Authorization: TEMO-Ed25519`** multi-public-key request signing (`kid`, `ts` ±300s anti-replay window, SHA-256 body hash). Servers store only public keys (zero secrets on the server, 0 DB/D1 queries on auth), isolate pages per `owner` (`user` or `user/device` ClientIDs), and support optional server-side `admins` grants (per device or whole user).

## Installation

### Homebrew (recommended, macOS / Linux)

```bash
brew install mrasong/tap/temo
```

### Go

```bash
go install github.com/mrasong/temo/cmd/temo@latest
```

### Prebuilt Binaries

Download archives for macOS, Linux, and Windows (`amd64` / `arm64`) from [GitHub Releases](https://github.com/mrasong/temo/releases).

### From Source

```bash
git clone https://github.com/mrasong/temo.git
cd temo
just build   # outputs ./bin/temo
```

## Usage (CLI)

```bash
# Generate an Ed25519 key pair (use -o to save the private key with 0600 permissions)
temo keygen
temo keygen -o ~/.config/temo/temo.key
temo keygen -i ~/.config/temo/temo.key  # derive PublicKey and KeyID from existing key (or -i <PrivateKey>)

# Optional: convert an OpenSSL Ed25519 PEM key into temo's 43-char base64url format
openssl genpkey -algorithm ED25519 -out temo.pem
temo keygen --from-pem temo.pem -o ~/.config/temo/temo.key

# Publish files (auto-detects md / html / json; all other text files default to txt)
temo demo.html
temo note.md -t 24h                 # auto-delete after 24 hours
temo data.json                      # served as application/json
temo app.log                        # served as text/plain (same for .yaml/.yml/.toml/.sh/.jsonc/etc.)
temo doc.html -t never              # never expire (requires server max_ttl: "never")
temo secret.md --burn               # burn after reading (crawler-safe)
temo demo.html --slug my-demo       # custom slug (3-32 chars, [a-z0-9-])
temo untrusted.html --sandbox       # attach Content-Security-Policy: sandbox

# Pipe from stdin (defaults to plain text; pass --md / --html / --json to override)
git diff | temo -t 1h
cat report.md | temo --md -t 1h
echo "<h1>hello</h1>" | temo --html
echo '{"ok":true}' | temo --json

# Manage & preview
temo ls                             # list your own active pages (ANSI color in TTY; respects NO_COLOR)
temo ls -a                          # list all users' active pages with OWNER (admin only)
temo ls --json                      # output as JSON for scripting (jq / fzf)
temo update my-demo demo-v2.html    # overwrite in place (purges old content)
temo rm my-demo                     # delete immediately
temo rm --all                       # wipe all of your own pages (prompts; -y to skip)
temo rm --all --everyone            # wipe pages for all users (admin only; type "yes" or -y)
temo preview note.md                # preview locally with identical rendering
```

## Multi-Backend Configuration

Configure multiple backends in `~/.config/temo/config.toml` (auto-discovers `config.{toml,yaml,yml,ini,json}`, or set `TEMO_CONFIG`) and switch with `-p <profile>`:

```toml
default = "cf"

[profiles.cf]
endpoint = "https://temo.example.com"
private_key = "<43-char-private-key>"
# Or reference a key file containing the private key:
# private_key_file = "~/.config/temo/temo.key"
default_ttl = "3d"

[profiles.nas]
endpoint = "http://127.0.0.1:5021"
private_key_file = "~/.config/temo/nas.key"
default_ttl = "30d"
```

You can also override settings via `TEMO_ENDPOINT` / `TEMO_PRIVATE_KEY` / `TEMO_PRIVATE_KEY_FILE` / `TEMO_DEFAULT_TTL` or `--endpoint` / `--private-key` / `--private-key-file`.

## Deploy to Cloudflare Workers (Free Tier)

Uses Cloudflare's official [`cf`](https://developers.cloudflare.com/cf/) CLI with typed [cloudflare.config.ts](./worker/cloudflare.config.ts):

```bash
cd worker
npm install
cf auth login
cf d1 create --name temo-db                                    # copy the returned UUID
cf d1 query <database-id> --sql "$(cat ../sql/schema.sql)"     # initialize schema

# Public keys are not secret; pass TEMO_PUBLIC_KEYS directly or reuse server.yaml via TEMO_SERVER_CONFIG
TEMO_D1_DATABASE_ID=<database-id> \
TEMO_PUBLIC_KEYS='{"alice/macbook":"<pubkey1>","alice/ci":"<pubkey2>","bob":"<pubkey3>"}' \
TEMO_ADMINS='alice/macbook' \
cf deploy

# Or sync pks (and optional admins) directly from your self-hosted server.yaml (only parsed locally)
TEMO_D1_DATABASE_ID=<database-id> TEMO_SERVER_CONFIG=../server.yaml cf deploy

# Optional: allow permanent pages (-t never / -1) and bind a custom domain
TEMO_D1_DATABASE_ID=<database-id> \
TEMO_DOMAIN=temo.example.com \
TEMO_MAX_TTL=never \
TEMO_PUBLIC_KEYS='{"macbook":"<pubkey1>"}' \
cf deploy
```

`worker/cloudflare.config.ts` includes a free Cron Trigger running every 6 hours to purge expired pages, with observability logs and traces enabled.

## Self-Hosted Go Server

### Configuration File (`server.yaml`)

Copy [server.example.yaml](./server.example.yaml) to `server.yaml`. Powered by Viper, the server supports YAML, TOML, INI, and JSON, plus `${env.NAME:-default}` placeholders:

```yaml
addr: "0.0.0.0:${env.TEMO_PORT:-5021}"
data: "/data"
default_ttl: "3d"
max_ttl: "30d"       # set to "never" or "-1" to allow permanent pages
cleanup_interval: "1h"
max_body_bytes: 0

pks:
  alice/macbook: "<pubkey1>"
  alice/ci: "<pubkey2>"
  bob: "<pubkey3>"

# Optional: grant admin access to specific client IDs or whole owners (case-insensitive)
admins:
  - "alice/macbook"
```

ClientIDs support `"user"` or `"user/device"` — devices under the same user share pages by `owner`, while other users get `403 Forbidden` when accessing or modifying pages they don't own. Clients only need their `private_key` (the server automatically indexes `pks` and `admins` in memory). Send `SIGHUP` (`kill -HUP <pid>`) to hot-reload `pks` and `admins` from `server.yaml` with zero downtime.

### Direct Binary

```bash
temo serve -c ./server.yaml
# Or pass public keys directly:
temo serve --addr 127.0.0.1:5021 --data ./data --public-keys "macbook:<pubkey1>"
```

### Docker Compose

Download [docker-compose.yml](./docker-compose.yml) and [server.example.yaml](./server.example.yaml), add your Ed25519 public keys from `temo keygen`, and start with zero extra env vars:

```bash
curl -fsSLO https://raw.githubusercontent.com/mrasong/temo/main/docker-compose.yml
curl -fsSLO https://raw.githubusercontent.com/mrasong/temo/main/server.example.yaml
mv server.example.yaml server.yaml
# edit server.yaml to add your public key(s) from `temo keygen`
docker compose up -d

# Logs, upgrade, stop
docker compose logs -f
docker compose pull && docker compose up -d
docker compose down
```

Compose listens on port `5021` and stores SQLite data in the named volume `temo-data` to avoid UID `10001` permission errors. If switching to a host bind mount (`./data:/data`) on Linux, run `chown 10001:10001 ./data` first.

### Docker CLI

Or run with Docker (`alpine:3.21`, static multi-arch binary with no CGO):

```bash
docker run -d --name temo \
  -p 5021:5021 \
  -v $(pwd)/data:/data \
  -e TEMO_PUBLIC_KEYS="macbook:<pubkey1>" \
  ghcr.io/mrasong/temo:latest

# Or build locally
docker build -t mrasong/temo:latest .
```

## License

[MIT](./LICENSE) © 2026 mrasong
