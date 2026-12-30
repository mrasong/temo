set shell := ["sh", "-eu", "-c"]

# Build the single `temo` binary (CLI + self-hosted server)
build version="dev":
    go build -trimpath -ldflags="-s -w -X github.com/mrasong/temo/internal/cli.Version={{version}}" -o ./bin/temo ./cmd/temo

# Run Go unit & integration tests
test:
    go test -v -race ./...

# Run local self-hosted server for development
serve addr="127.0.0.1:8080" data="./data" token="dev-token":
    go run ./cmd/temo serve --addr {{addr}} --data {{data}} --token {{token}}

# Initialize Cloudflare D1 schema (remote)
init-cf-db db_id:
    cf d1 query {{db_id}} --sql "$(cat ./sql/schema.sql)"

# Type-check and build Cloudflare Worker
check-cf:
    cd worker && npm run typecheck && npm run build

# Deploy Cloudflare Worker
deploy-cf:
    cd worker && cf deploy

# Build Docker image for self-hosted deployment
docker-build tag="mrasong/temo:latest":
    docker build -t {{tag}} .

# Remove build artifacts
clean:
    rm -rf ./bin
