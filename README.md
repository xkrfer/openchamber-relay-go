# openchamber-relay-go

A standalone Go implementation of [openchamber/openchamber-relay](https://github.com/openchamber/openchamber-relay) — wire-compatible with OpenChamber hosts, clients, encrypted shares (`/p`), and webhook mailboxes (`/h`), compiled into a single static (`CGO_ENABLED=0`) binary with embedded viewer assets and SQLite migrations.

## Features

- **End-to-end encrypted WebSocket relay (`/ws`)**:
  - Self-certifying ECDSA P-256 host authentication (`serverId = base64url(SHA-256(canonicalJWK))`, ±5 min window, raw IEEE P1363 signatures).
  - Per-`serverId` rooms with `host-control`, `host-data`, and `client` roles, verbatim text/binary frame forwarding, pre-attach frame buffering (200 frames / 2 MiB), stuck-control reset (15s, close code `4003`), control-loss grace window (30s, close code `1012`), and abuse guards (16 concurrent clients, 60 connects/min, close code `4029`).
- **Encrypted shares (`/p/*`)**:
  - Zero-knowledge ciphertext blob storage and PIN-gated state machine (5 attempts before `423` lock, 7-day max lifetime + 7-day tombstone, atomic file writes, periodic 15-minute sweep).
  - Embedded static viewer page (14 locales, strict CSP & sandboxed `srcdoc` iframe) and live `share-state` nudges over `host-control`.
- **Webhook mailbox (`/h/*`)**:
  - Inbound webhook delivery (`POST /h/:serverId/:hookId`) encrypted on arrival to the host's ECDH P-256 public key (ephemeral ECDH P-256 + HKDF-SHA-256 + AES-256-GCM bound to `${serverId}.${hookId}.${eventId}`), stripping proxy and hop-by-hop headers.
  - Signed host endpoints (`POST /h/sync`, `POST /h/collect`, `POST /h/ack`) with monotonic timestamp replay protection, 48-hour event retention, 30-day idle cleanup, live `hook-event` nudges, relay-wide storage & memory admission caps, and disk-full (`ENOSPC`) resilience.
- **Optional SQLite usage accounting (`GET /usage/:serverId`)**:
  - Pure-Go SQLite (`modernc.org/sqlite`) with embedded SQL migrations and WAL mode; stores only coarse per-server daily counters (no IPs or payloads).

## Quick Start

### Bare Binary

Requires Go ≥ 1.26.12:

```sh
go build -o openchamber-relay ./cmd/openchamber-relay
./openchamber-relay
```

Check health:

```sh
curl http://127.0.0.1:8788/health
# {"ok":true}
```

### Docker

```sh
docker build -t openchamber-relay-go .
docker run -d -p 8788:8788 -v relay-data:/data \
  -e RELAY_USAGE_DB=/data/usage.sqlite \
  --name openchamber-relay openchamber-relay-go
```

Or deploy with automatic Let's Encrypt TLS via Caddy:

```sh
cd deploy
RELAY_DOMAIN=relay.example.com docker compose up -d
```

### Point OpenChamber at Your Relay

OpenChamber resolves the relay endpoint in the following priority order:
1. `OPENCHAMBER_RELAY_URL` environment variable (or enterprise policy file) — highest precedence
2. `~/.config/openchamber/settings.json` → `privateRelay.relayUrl`
3. Default hosted relay (`wss://relay.openchamber.dev/ws`)

#### Desktop App (recommended: persistent config)

1. Fully quit the OpenChamber desktop app (`Cmd + Q` on macOS).
2. Edit `~/.config/openchamber/settings.json` and update (or add) `privateRelay`:

```json
{
  "privateRelay": {
    "enabled": true,
    "relayUrl": "wss://relay.example.com/ws"
  }
}
```

3. Restart OpenChamber.

> **Note:** On macOS, shell profiles (`~/.zshrc`) are not inherited by GUI apps launched from Dock/Spotlight, so updating `~/.config/openchamber/settings.json` is recommended for persistent desktop use.

#### CLI / Headless Server / Temporary Override

Set `OPENCHAMBER_RELAY_URL` before starting OpenChamber:

```sh
export OPENCHAMBER_RELAY_URL="wss://relay.example.com/ws"
```

Or launch the macOS desktop app with a one-off override:

```sh
OPENCHAMBER_RELAY_URL="wss://relay.example.com/ws" open -a OpenChamber
```

#### Clients & Pairing

Clients require no manual configuration — after switching the host, open **Settings → Remote Instances** in OpenChamber and generate a new pairing QR/link (the custom relay URL is embedded automatically). Previously paired devices should re-pair once to switch to the new relay.

If another remote host is saved under `desktopHosts[].relay.relayUrl` in `settings.json`, update that entry (or re-pair) only after switching that remote host to the same relay.

## Configuration

All environment variables match the upstream Node/Docker adapter:

| Variable | Default | Description |
|---|---|---|
| `HOST` | `0.0.0.0` | Bind address |
| `PORT` | `8788` | Listen port |
| `RELAY_USAGE_DB` | *(disabled)* | Path to SQLite file to enable `/usage/:serverId` accounting |
| `RELAY_SHARE_DIR` | `./data/shares` (or `shares/` next to `RELAY_USAGE_DB`) | Directory for encrypted shares |
| `SHARE_ORIGIN` | *(request origin)* | Public origin used in generated share URLs |
| `RELAY_HOOK_DIR` | `./data/hooks` (or `hooks/` next to `RELAY_USAGE_DB`) | Directory for webhook mailbox |
| `RELAY_HOOKS` | *(enabled)* | Set to `off` (`false`/`0`/`no`/`disabled`) to disable `/h/*` (answers `404`) |
| `RELAY_HOOK_MAX_MB` | `1024` | Relay-wide mailbox disk cap in MiB |
| `RELAY_HOOK_MAX_EVENTS` | `20000` | Relay-wide waiting event cap |
| `RELAY_HOOK_MAX_MAILBOXES` | `10000` | Relay-wide host mailbox cap |
| `RELAY_HOOK_IDLE_DAYS` | `30` | Days without a sync before dropping an idle registration |
| `RELAY_HOOK_READ_TIMEOUT_SEC` | `10` | Maximum seconds to read an inbound or host webhook request body |
| `RELAY_SHARE_MAX_MB` | `1024` | Relay-wide encrypted share disk cap in MiB |
| `RELAY_SHARE_MAX_COUNT` | `1000` | Relay-wide encrypted share file count cap |
| `RELAY_MAX_WS_FRAME_MB` | `4` | Maximum WebSocket frame payload size in MiB (closes with `1009`) |
| `RELAY_MAX_CONNS` | `4096` | Global concurrent WebSocket connection cap |
| `RELAY_MAX_CONNS_PER_IP` | `64` | Per-IP concurrent WebSocket connection cap |
| `RELAY_MAX_ROOMS` | `10000` | Global active room cap |
| `RELAY_ALLOWED_ORIGINS` | *(empty = allow all)* | Optional comma-separated allowed WebSocket `Origin` values |
| `RELAY_TRUST_PROXY` | `false` | Trust `X-Real-IP` / `X-Forwarded-For` for per-IP connection limits |

## Project Structure

```text
cmd/openchamber-relay/     CLI entrypoint & graceful shutdown
internal/
  protocol/                Wire close codes, timers, and abuse-guard constants
  auth/                    ECDSA P-256 JWK, serverId derivation, raw signature verification
  wsquery/                 /ws upgrade query validation and host authentication
  usage/                   Usage delta accumulator & pure-Go SQLite store
  relay/                   RelayRoom broker & thread-safe WebSocket wrapper
  share/                   Encrypted shares state machine, embedded viewer, routes, file store
  hooks/                   Webhook mailbox crypto, state machine, routes, file store
  server/                  Unified HTTP + WebSocket server
migrations/                Embedded SQLite schema migrations
deploy/                    Production docker-compose.yml with Caddy
```

## Development & Testing

```sh
go vet ./...
go test -race ./...
CGO_ENABLED=0 go build -o openchamber-relay ./cmd/openchamber-relay
```

## License

[Functional Source License, v1.1, Apache 2.0 future](LICENSE.md) (FSL-1.1-ALv2), matching the upstream [openchamber-relay](https://github.com/openchamber/openchamber-relay) project.
