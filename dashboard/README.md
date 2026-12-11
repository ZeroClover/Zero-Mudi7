# Mudi 7 Home Lab Dashboard

Standalone containerized dashboard for the **GL.iNet GL-E5800 (Mudi 7)** 5G travel router. Built as a single Go binary embedding a React + TypeScript SPA with pure-Go SQLite (`WAL` mode) and `AES-256-GCM` secret encryption.

## Features

- **Cellular Dashboard & Control (`/`)**: DSDS dual-SIM status, read-only Slot 2 eSIM status/profiles and physical↔eSIM mode toggle, `5QI`/`QFI`/`Session-AMBR` (`NR5G-SA`) and `QCI`/`APN-AMBR` (`LTE`/`NSA`), `PCC`/`SCC` Carrier Aggregation with configurable `gNB ID` bit-length (`22..32`), signal charts, active-slot **Reconnect Data Session** (`POST /api/cellular/reconnect`), and Failover-aware manual SIM slot switching.
- **Dual-Slot SMS Center (`/sms`)**: Idempotent `/etc/spool/sms/` sync, native `UCS2`/`UTF-8`/`ISO-8859-15` decoding, soft-delete tombstones, and same-filesystem atomic outbound spooling (`/.staging/dash_<uuid>` → `outgoing/dash_<uuid>`).
- **Automation Hub (`/automation`)**:
  - **Overview (`/automation`)**: Live summary of Triggered vs. Scheduled rules, Network Monitor live health counts (`total`, `enabled`, `online`, `degraded`, `offline`, `unknown`, `paused`), Outbound/Inbound webhook counts, 24-hour grouped execution metrics (`execution_id` precedence: `failed > rate_limited > success > skipped`), and latest audit activity.
  - **Rules (`/automation/rules`)**: Triggered (`Inbound SMS` / `Inbound Webhook` / `Network Monitor`) and Scheduled (5-field Extended Cron without seconds or descriptors like `@daily`, `@hourly`, `@every 1m`, minimum 1-minute interval evaluated in container `TZ`) rules using a context-scoped Go RE2 `wirefilter` DSL with cellular availability booleans (`cellular.slot{1,2}.{sim_available,registered,data_available}`, `cellular.esim.available`), `monitor.*` trigger fields (strictly scoped to `network_monitor` rules), lazy memoized Router-side (`on_router_request_*`) and Device-side (`on_device_request_*`) active HTTP probes, "Always match (`true`)", bidirectional Visual DNF ↔ Raw editor, unified **Add Action** picker (`exec_shell`, `send_sms` with optional `wait_for_sent` OTA delivery confirmation, `delay` `1..300s`, `reconnect_data`, `switch_sim`, `webhook`), explicit `rate_limit_count = 0` unlimited mode, and multi-context Dry-Run simulation (`sample`, `webhook_sample`, `monitor_sample`, and simulated probe responses).
  - **Monitors (`/automation/monitors`)**: Zero-footprint router connectivity monitors supporting `1..8` concurrent `http`, `dns`, `icmp`, and `tcp` probes per monitor, `router_cellular` (`SO_BINDTODEVICE` bound directly to the active `rmnet_data*` interface resolved dynamically via `ubus`) vs. `router_default` executors, `any_pass`/`all_pass` aggregation policies, hysteresis thresholds (`interval_sec` `5..300`, `fail_threshold`/`recover_threshold` `1..20`, `post_switch_grace_sec` `0..180`, `repeat_interval_sec` `0` or `interval_sec..86400`), two-phase post-switch grace anchoring, non-mutating **Test** (`POST /api/automation/monitors/{id}/test` and `/api/automation/monitors/test`), **Duplicate**, `409 Conflict` reference protection, **"WAN L7 Health (Recommended)"** preset, and live `"monitor.updated"` SSE updates.
  - **Webhooks (`/automation/webhooks`)**: Dedicated `AES-256-GCM` encrypted **Outbound Webhooks** (`rule_id`, write-only URL/auth/secret-headers, server-side **Duplicate**, live **Test**, and `409 Conflict` delete/expression-rename protection) and Bearer-authenticated **Inbound Webhooks** (`/api/webhooks/inbound/{rule_id}`, default-masked token reveal & rotation, enabled toggle, async HTTP `202` trigger dispatch).
  - **Audit Log (`/automation/audit`)**: Standalone filterable metadata-only execution audit log (`trigger_type` including `network_monitor`, `status`, `rule_id`, duration, exit/HTTP codes, byte counts, and structured error codes such as `skipped_overlap`, `esim_status_unavailable`, and `skipped_target_unregistered`).
- **SSH Credential Vault (`/credentials`)**: Self-contained write-only `ssh` credentials (`sh`/`bash`/`zsh`/`fish`, TOFU/pinned host keys) for the router multi-path pool and external SSH shell actions, with server-side **Duplicate**, live connectivity testing, and `409 Conflict` reference protection.
- **Settings (`/settings`)**:
  - **Router Pool**: Priority-ordered SSH endpoints (LAN / Tailscale / WAN) with Dropbear-safe keepalive, 60s standby RTT probing, automatic failover and non-blocking failback, switch-reconnect grace window, and optional multi-URL router SMS wakeup hook.
  - **Security**: Persistent Argon2id administrator password management (`PUT /api/auth/password`) with cross-session epoch revocation, active SSE stream disconnection, and `RESET_DASHBOARD_PASSWORD` override status notice.

## Quick Start (Docker Compose)

`compose.yaml` references the pre-built multi-architecture (`linux/amd64`, `linux/arm64`) image `ghcr.io/zeroclover/zero-mudi7:latest` while keeping local `build:` configuration intact.

1. Ensure the host data directory is writable by UID/GID `1000:1000`:
   ```sh
   mkdir -p data && chown 1000:1000 data
   ```
2. Set `DASHBOARD_PASSWORD` (required on first start unless running behind an authenticating reverse proxy with `AUTH_DISABLED=true`):
   ```sh
   export DASHBOARD_PASSWORD='your-strong-password'
   export APP_SECRET_KEY='optional-explicit-secret-key' # if omitted, /data/.master.key (0600) is auto-generated
   export TZ='UTC' # timezone for Scheduled Cron automation evaluation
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
4. Open `http://localhost:8080`, log in, add your router `ssh` credential(s) in `/credentials`, and assign them in `/settings` (**Router Pool** tab). To update the administrator password persistently from the UI, open `/settings` → **Security**.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `8080` | HTTP listening port |
| `DATA_DIR` | `/data` | Persistent directory for `mudi7.db` and `.master.key` |
| `TZ` | `UTC` | Container timezone used for scheduled Cron automation evaluation and next-run previews |
| `DASHBOARD_PASSWORD` | — | Initial bootstrap administrator password (persisted as an Argon2id hash in `/data/mudi7.db`; once persisted, UI password changes take precedence across restarts; startup fails if unset with no stored hash unless `AUTH_DISABLED=true`) |
| `RESET_DASHBOARD_PASSWORD` | `false` | Set `true` alongside a non-empty `DASHBOARD_PASSWORD` for one restart to overwrite a persisted password and revoke prior sessions, then unset |
| `AUTH_DISABLED` | `false` | Set `true` behind an authenticating reverse proxy (disables browser login and UI password change; inbound webhooks still require Bearer token) |
| `APP_SECRET_KEY` | — | Optional HKDF master key input; if unset, `/data/.master.key` (`0600`) is generated |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` (passwords, secrets, webhook URLs/tokens/bodies, subscriber IDs, phone numbers, and SMS bodies are redacted at all levels) |
| `SWITCH_RECONNECT_GRACE_SECONDS` | `60` | Reconnect/verification grace window after SIM slot switch (`set_feature_config`), active-slot data reconnect (`reconnect_data`), or `set_slot_type`. `reconnect_data` dispatches a detached router helper bounded to `<=34s` nominal runtime with a `40s` post-dispatch transition guard (cleared immediately on confirmed recovery); if configured below `40`, verification can report `timeout` earlier while competing mutations remain guarded (`409 Conflict` / `skipped_transition_in_progress`) and Network Monitors stay paused until the `40s` helper guard elapses |
| `AUTOMATION_MAX_SMS_AGE` | `10m` | Maximum `Received` age for newly ingested SMS to trigger automation rules |
| `SHELL_MAX_OUTPUT_BYTES` | `65536` | Per-stream (`stdout`/`stderr`) capture cap in bytes for `exec_shell` actions (audit still records total observed byte counts) |

> **Notes on API, Webhooks, Monitors & Switch Behavior:**
> - All mutating dashboard `/api/*` endpoints require `Content-Type: application/json` (returning HTTP `415` otherwise), even when `AUTH_DISABLED=true` or the request body is empty.
> - Network Monitor endpoints live at `GET/POST /api/automation/monitors`, `PUT/DELETE /api/automation/monitors/{id}`, `POST /api/automation/monitors/{id}/duplicate`, `POST /api/automation/monitors/{id}/test`, and `POST /api/automation/monitors/test`. `network_monitor` trigger rules expose all 12 read-only fields across DSL expressions, templates (`{{monitor.*}}`), and shell env vars (`$MONITOR_*` plus `$AUTOMATION_EVENT_JSON`): `monitor.rule_id`, `monitor.name`, `monitor.status` (`online`/`degraded`/`offline`), `monitor.prev_status`, `monitor.reason`, `monitor.slot`, `monitor.interface`, `monitor.consecutive_failures`, `monitor.failed_count`, `monitor.passed_count`, `monitor.latency_ms`, and `monitor.packet_loss_pct` (with default outbound webhook payload `"event": "network_monitor_event"`).
> - Network Monitor failover (`router_cellular` + `switch_sim`) requires a LAN or out-of-band SSH management path from Dashboard to Mudi 7 (e.g. LAN `192.168.42.1`). If Dashboard connects solely over cellular WAN/Tailscale, a total cellular outage disconnects SSH (`router_unreachable`) without losing failure streaks.
> - External webhook receivers (`/api/webhooks/router/sms` and `/api/webhooks/inbound/{rule_id}`) authenticate via per-endpoint `Authorization: Bearer <token>` independently of browser sessions and remain enforced even when `AUTH_DISABLED=true`. Inbound automation webhooks accept `GET`/`POST`/`PUT`/`PATCH`/`DELETE`, enforce `64 KiB` header/body caps (`431`/`413`) and an `8 KiB` query cap (`414`), strip `Authorization`/`Proxy-Authorization`/`Cookie`, and return `202 Accepted` asynchronously.
> - Automated `switch_sim` and `reconnect_data` actions wait synchronously for the router reconnect grace window (`SWITCH_RECONNECT_GRACE_SECONDS`), and `send_sms` (`wait_for_sent`) / `delay` (capped at 300s cumulative per rule) also run inline during rule evaluation (so SMS spool ingestion pauses while an `inbound_sms` recovery workflow runs). When an eligible `reconnect_data` action is preceded by `send_sms` (`wait_for_sent`) or `delay`, `router_cellular` Network Monitors pause (`cellular_recovery`) strictly across those recovery steps until handoff to `switching` / `post_switch_grace` or early failure release. If `SWITCH_RECONNECT_GRACE_SECONDS` is set below `40`, an early `reconnect_data` timeout retains the `40s` detached-helper transition guard: UI/API cellular mutation retries (`switch-sim`, `reconnect`, `slot-type`) return `409 Conflict` (and automated rules skip with `skipped_transition_in_progress`) and Network Monitors remain paused until the `40s` guard expires.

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

SSH spool polling runs automatically without touching router files. If you want instant `<1s` wakeup on inbound SMS, the `/settings` (**Router Pool** tab) page inspects `/rom/etc/forward` and `/etc/forward` over SSH (`stock`, `modified`, or `ineligible`), verifies over SSH that Mudi 7 can reach the Dashboard `/healthz` URL derived from at least one configured callback URL before mutating any router files (blocking deployment with a warning if Dashboard is unreachable, e.g., behind a 3rd-party router downstream of Mudi 7), and directly deploys, updates, or restores `/etc/mudi7-dashboard-hook.sh` and the single `# mudi7-dashboard-hook` line in `/etc/forward` (preserving both stock `/etc/forward` and `patches/sms-email-forward-format/`, and disabling all actions whenever the device state is `ineligible`).
