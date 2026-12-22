# OpenChamber private relay — standalone Go binary.
#
#   docker build -t openchamber-relay-go .
#   docker run -p 8788:8788 openchamber-relay-go
#
# Encrypted shares are stored under /data/shares and the webhook mailbox under /data/hooks;
# mount a volume at /data so they survive a container replacement. RELAY_HOOKS=off turns the
# mailbox off. Optional usage accounting (SQLite) goes on the same volume:
#   docker run -p 8788:8788 -v relay-data:/data -e RELAY_USAGE_DB=/data/usage.sqlite openchamber-relay-go
#
# Terminate TLS in front of this container (Caddy/Traefik/nginx) — see deploy/docker-compose.yml.

FROM golang:1.26.12-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/openchamber-relay ./cmd/openchamber-relay

FROM alpine:3.21

RUN apk upgrade --no-cache && adduser -D -H -u 10001 relay && mkdir -p /data && chown relay:relay /data

COPY --from=builder /out/openchamber-relay /usr/local/bin/openchamber-relay

ENV PORT=8788 HOST=0.0.0.0 RELAY_SHARE_DIR=/data/shares RELAY_HOOK_DIR=/data/hooks
EXPOSE 8788

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD wget -qO- http://127.0.0.1:8788/health || exit 1

USER relay

ENTRYPOINT ["/usr/local/bin/openchamber-relay"]
