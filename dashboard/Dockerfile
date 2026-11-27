# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# Pinned to verified Go 1.24 patch release for cumulative 1xx MaxResponseHeaderBytes & MaxHeaderBytes 431 parity.
FROM --platform=$BUILDPLATFORM golang:1.24.13-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/embed.go ./web/embed.go
COPY --from=web-builder /src/web/dist ./web/dist
ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/mudi-dashboard ./cmd/mudi-dashboard

FROM alpine:3.22
RUN apk add --no-cache bash curl jq ca-certificates tzdata \
    && addgroup -g 1000 mudi \
    && adduser -D -u 1000 -G mudi mudi \
    && mkdir -p /data \
    && chown 1000:1000 /data

COPY --from=go-builder /out/mudi-dashboard /usr/local/bin/mudi-dashboard

USER 1000:1000
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080

ENV PORT=8080 \
    DATA_DIR=/data \
    LOG_LEVEL=info

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/mudi-dashboard"]
