set shell := ["sh", "-eu", "-c"]

# Build the single `one` binary (CLI + self-hosted server)
build version="dev":
    go build -trimpath -ldflags="-s -w -X github.com/mrasong/one/internal/cli.Version={{version}}" -o ./bin/one ./cmd/one

# Run Go unit & integration tests
test:
    go test -v -race ./...

# Run local self-hosted server for development
serve addr="127.0.0.1:8080" data="./data" token="dev-token":
    go run ./cmd/one serve --addr {{addr}} --data {{data}} --token {{token}}

# Initialize Cloudflare D1 schema (remote)
init-cf-db:
    cd worker && npx wrangler d1 execute one-db --remote --file=../sql/schema.sql

# Type-check Cloudflare Worker
check-cf:
    cd worker && npm run typecheck

# Deploy Cloudflare Worker
deploy-cf:
    cd worker && npx wrangler deploy

# Build Docker image for self-hosted deployment
docker-build tag="mrasong/one:latest":
    docker build -t {{tag}} .

# Remove build artifacts
clean:
    rm -rf ./bin
