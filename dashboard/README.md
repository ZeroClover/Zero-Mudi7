# Mudi 7 Home Lab Dashboard

Standalone containerized dashboard for the **GL.iNet GL-E5800 (Mudi 7)** 5G travel router. Built as a single Go binary embedding a React + TypeScript SPA with pure-Go SQLite (`WAL` mode) and `AES-256-GCM` credential encryption.

## Features

- **Credential Vault (`/credentials`)**: Self-contained `ssh` (`sh`/`bash`/`zsh`/`fish`, TOFU/pinned host keys) and `webhook` credentials (encrypted full URLs, auth secrets, redacted `url_preview`), one-click server-side **Duplicate**, live connectivity testing, and `409` reference protection.
- **Multi-Path Router Connector (`/router`)**: Priority-ordered SSH pool (LAN / Tailscale / WAN) with Dropbear-safe keepalive, 60s standby RTT probing, automatic failover and non-blocking failback, switch-reconnect grace window, and optional multi-URL inbound SMS wakeup webhook.
- **Cellular Dashboard & Control (`/`)**: DSDS dual-SIM status, read-only Slot 2 eSIM status/profiles and physical↔eSIM mode toggle, `5QI`/`QFI`/`Session-AMBR` (`NR5G-SA`) and `QCI`/`APN-AMBR` (`LTE`/`NSA`), `PCC`/`SCC` Carrier Aggregation with configurable `gNB ID` bit-length (`22..32`), signal charts, and Failover-aware manual SIM slot switching.
- **Dual-Slot SMS Center (`/sms`)**: Idempotent `/etc/spool/sms/` sync, native `UCS2`/`UTF-8`/`ISO-8859-15` decoding, soft-delete tombstones, and same-filesystem atomic outbound spooling (`/.staging/dash_<uuid>` → `outgoing/dash_<uuid>`).
- **SMS Automation Engine (`/rules`)**: Authoritative Go RE2 `wirefilter`-style expression engine, bidirectional DNF Visual Builder & Raw Editor, Dry-Run trace simulator, `send_sms`, `switch_sim`, `stdin`-driven 3-target `exec_shell` (`router`/`container`/`external_ssh`), concurrent `webhook` fan-out, and non-content execution audit logs.

## Quick Start (Docker Compose)

`compose.yaml` references the pre-built multi-architecture (`linux/amd64`, `linux/arm64`) image `ghcr.io/zeroclover/zero-mudi7:latest` while keeping local `build:` configuration intact.

1. Ensure the host data directory is writable by UID/GID `1000:1000`:
   ```sh
   mkdir -p data && chown 1000:1000 data
   ```
2. Set `DASHBOARD_PASSWORD` (required unless running behind an authenticating reverse proxy with `AUTH_DISABLED=true`):
   ```sh
   export DASHBOARD_PASSWORD='your-strong-password'
   export APP_SECRET_KEY='optional-explicit-secret-key' # if omitted, /data/.master.key (0600) is auto-generated
   ```
3. Start the dashboard using the pre-built GHCR image or build locally from source:
   - **Pre-built GHCR image**: when package visibility is private, authenticate to GHCR first with a GitHub token holding `read:packages`:
     ```sh
     echo "$GITHUB_TOKEN" | docker login ghcr.io -u <github-username> --password-stdin
     docker compose pull && docker compose up -d
     ```
   - **Local source build**:
     ```sh
     docker compose up -d --build
     ```
4. Open `http://localhost:8080`, log in, add your router `ssh` credential(s) in `/credentials`, and assign them in `/router`.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `8080` | HTTP listening port |
| `DATA_DIR` | `/data` | Persistent directory for `mudi7.db` and `.master.key` |
| `DASHBOARD_PASSWORD` | — | Admin login password (startup fails if unset unless `AUTH_DISABLED=true`) |
| `AUTH_DISABLED` | `false` | Set `true` behind an authenticating reverse proxy (inbound webhook still requires Bearer token) |
| `APP_SECRET_KEY` | — | Optional HKDF master key input; if unset, `/data/.master.key` (`0600`) is generated |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` (secrets, subscriber IDs, phone numbers, and SMS bodies are redacted at all levels) |
| `SWITCH_RECONNECT_GRACE_SECONDS` | `60` | Reconnect/verification grace window after `MANUAL_SWITCH` or `set_slot_type` |
| `AUTOMATION_MAX_SMS_AGE` | `10m` | Maximum `Received` age for newly ingested SMS to trigger automation rules |
| `SHELL_MAX_OUTPUT_BYTES` | `65536` | Per-stream (`stdout`/`stderr`) capture cap in bytes for `exec_shell` actions (audit still records total observed byte counts) |

> **Notes on API & Switch Behavior:**
> - All mutating `/api/*` dashboard endpoints require `Content-Type: application/json` (returning HTTP `415` otherwise), even when `AUTH_DISABLED=true` or the request body is empty. (The router inbound hook `/api/webhooks/router/sms` authenticates via Bearer secret and does not require a JSON `Content-Type`.)
> - Automated `switch_sim` actions wait synchronously for the router reconnect grace window (`SWITCH_RECONNECT_GRACE_SECONDS`) before continuing rule evaluation so subsequent actions and audit logs observe the verified post-switch outcome; SMS spool ingestion pauses while that inline switch window completes.

## Local Development & Verification

Because `dashboard/web/embed.go` embeds `dashboard/web/dist/`, the repository tracks only `dashboard/web/dist/.gitkeep` and keeps build outputs/dependencies (`node_modules/`, compiled `dist/` assets, `data/`) ignored. Build the frontend before building or running full Go tests locally:

```sh
cd dashboard/web && npm ci && npm run build
cd .. && go test -race ./...
go build ./cmd/mudi-dashboard
```

## Container Images & Release Tagging

GitHub Actions (`.github/workflows/ci.yml`) publishes multi-architecture (`linux/amd64`, `linux/arm64`) images to `ghcr.io/zeroclover/zero-mudi7`:

- **`master` pushes and `master` manual dispatches**: own `:latest` and `:master`, and also publish `:sha-<short>`.
- **Semantic version release tags (`v<major>.<minor>.<patch>`, such as `v0.1.0` or `v1.2.0-rc.1`, up to 128 ASCII characters after `v`, without `+build` metadata)**: publish `:<version>` (e.g. `:0.1.0`, `:1.2.0-rc.1`) and `:sha-<short>` without modifying `:latest` or `:master`. Push at most 3 tags at a time (`<=3`) so GitHub triggers a workflow run for every tag:
  ```sh
  git tag v0.1.0
  git push origin v0.1.0
  ```
- **Non-SemVer `v*` tags**: publish `:sha-<short>` only without modifying `:latest` or `:master`.
- **Manual dispatches on non-default branches** (up to 121 ASCII characters): publish `:branch-<sanitized-branch>` and `:sha-<short>` without touching `:latest` or `:master`.

## Optional Router Inbound SMS Wakeup Hook

SSH spool polling runs automatically without touching router files. If you want instant `<1s` wakeup on inbound SMS, the `/router` page inspects `/rom/etc/forward` and `/etc/forward` over SSH (`stock`, `modified`, or `ineligible`) and directly deploys, updates, or restores `/etc/mudi7-dashboard-hook.sh` and the single `# mudi7-dashboard-hook` line in `/etc/forward` (preserving both stock `/etc/forward` and `patches/sms-email-forward-format/`, and disabling all actions whenever the device state is `ineligible`).
