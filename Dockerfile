# 构建阶段
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder
WORKDIR /src

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath \
    -ldflags="-s -w -X github.com/mrasong/one/internal/cli.Version=${VERSION}" \
    -o /out/one ./cmd/one

# 运行阶段
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -u 10001 one \
    && mkdir -p /data \
    && chown one:one /data

COPY --from=builder /out/one /usr/local/bin/one

USER one
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["one", "serve"]
CMD ["--addr", "0.0.0.0:8080", "--data", "/data"]
