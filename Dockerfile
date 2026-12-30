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
    -ldflags="-s -w -X github.com/mrasong/temo/internal/cli.Version=${VERSION}" \
    -o /out/temo ./cmd/temo

# 运行阶段
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -u 10001 temo \
    && mkdir -p /data \
    && chown temo:temo /data

COPY --from=builder /out/temo /usr/local/bin/temo

USER temo
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["temo", "serve"]
CMD ["--addr", "0.0.0.0:8080", "--data", "/data"]
