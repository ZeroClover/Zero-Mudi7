# Proposal

## Why

The stock GL.iNet GL-E5800 (Mudi 7) WebUI lacks deep cellular radio/QoS observability (such as carrier-assigned QCI/5QI, Session-AMBR / APN-AMBR, and clear multi-carrier aggregation views), ergonomic multi-path remote management across LAN/Tailscale/WAN, reliable multi-line SMS workflows, and programmable SMS-driven automation. Building a standalone, containerized Home Lab dashboard solves these operational gaps without modifying or bloating the router's constrained OpenWrt flash overlay.

## What Changes

- Add a standalone containerized application under `dashboard/` built as a single Go binary embedding a React + TypeScript SPA and backed by embedded SQLite (WAL mode).
- Introduce a standalone **Credential Vault** page (`/credentials`) managing self-contained, encrypted external connection profiles (`ssh` and `webhook` credentials) with one-click server-side secret-preserving **Duplicate**, connection testing, and reference protection.
- Introduce a **Multi-Path Router Connector** that binds an ordered, priority-tunable list of `ssh` credentials (e.g., LAN IP, Tailscale IP, public DDNS) to the Mudi 7 router with automatic failover, periodic higher-priority failback, serialized AT/`ubus` access, and an optional multi-URL inbound SMS wakeup webhook.
- Introduce a **Cellular Network Dashboard & Control** module displaying DSDS dual-SIM status, built-in eSIM status and read-only installed profile metadata (plus Slot 2 physical SIM vs. eSIM mode switching), SIM/traffic metrics, network/QoS parameters (`QCI`/`5QI`, `QFI`, `Session-AMBR` / `APN-AMBR`), serving cell and multi-carrier aggregation (`PCC`/`SCC`), and manual data SIM slot switching that works even while automatic Failover is enabled.
- Introduce a **Dual-Slot SMS Center** providing idempotent `/etc/spool/sms/` synchronization, native backend `UCS2`/`UTF-8`/`ISO-8859-15` decoding without router temporary files, multi-line conversation/inbox views, and concurrent SIM 1 / SIM 2 SMS sending with deterministic spool correlation and delivery tracking.
- Introduce a **Cloudflare-Style SMS Automation Engine** featuring an authoritative Go `wirefilter`-inspired expression DSL (backed by linear-time RE2 regex), a bidirectional DNF Visual Expression Builder and Raw Expression Editor, a dry-run rule tester, execution audit logs, and multi-action workflows supporting:
  - Sending templated SMS messages (with outbound rate/loop protection),
  - Switching the active data SIM slot,
  - Executing injection-safe custom Shell commands via `stdin` across the **Mudi 7 router (default)**, **inside the Docker container**, or **external SSH hosts** (`sh`, `bash`, `zsh`, or `fish`),
  - Pushing context-escaped notifications concurrently across multiple `webhook` credentials.

### Non-Goals

- Downloading, installing (SM-DP+ activation codes), editing, or deleting eSIM profiles on the router's eUICC chip.
- Multi-tenant RBAC, distributed high-availability clustering, or external database/queue dependencies beyond a single-container Home Lab deployment.
- Modifying stock router firmware files as a mandatory runtime dependency (the router-side inbound SMS webhook script is strictly optional; if enabled by the operator, appending its invocation to `/etc/forward` is documented as an explicit local overlay edit alongside `patches/sms-email-forward-format/`).

## Capabilities

### New Capabilities

- `dashboard-platform`: Containerized multi-arch single-binary runtime (`Dockerfile` and `compose.yaml`), SQLite WAL persistence with master-key verification, real-time SSE event streaming, fail-closed single-admin authentication baseline (with explicit `AUTH_DISABLED=true` reverse-proxy mode), and unconditional PII/secret redaction across logs and default UI views.
- `credential-vault`: Standalone `/credentials` management for unified self-contained `ssh` credentials (host, port, user, password/private-key/passphrase, shell type `sh|bash|zsh|fish`, and TOFU/custom host key) and `webhook` credentials (encrypted full target URL, method, auth headers/tokens, and body templates) with `AES-256-GCM` encryption at rest, write-only secret handling, server-side **Duplicate**, connectivity testing, and reference-integrity checks.
- `router-multipath-connector`: Priority-ordered multi-path SSH connection manager for the Mudi 7 router with health/RTT probing, automatic path failover and non-blocking higher-priority failback, SIM-switch disconnect tolerance, adaptive polling, serialized `ubus`/`gl_modem` command scheduling, and optional inbound multi-URL SMS wakeup webhook support.
- `cellular-dashboard-and-control`: Real-time and low-frequency cellular telemetry for DSDS dual-SIM slots, built-in eSIM read-only status/profiles and Slot 2 physical/eSIM mode switching, network/QoS (`QCI`/`5QI`, `QFI`, `Session-AMBR` / `APN-AMBR`), serving cell and multi-carrier aggregation metrics, and manual data SIM slot switching under Failover mode (with optional `slot_priority` pinning).
- `sms-center`: Idempotent dual-slot SMS spool synchronization with soft-delete tombstones, native charset decoding (`UCS2`, `UTF-8`, `ISO-8859-15`), international/alphanumeric sender normalization, search/filtering, and shell-free atomic dual-slot outbound SMS spooling with deterministic status tracking.
- `sms-automation-engine`: Authoritative Go RE2 `wirefilter`-style expression parser/evaluator, bidirectional DNF Visual Expression Builder and Raw Expression Editor, dry-run rule trace simulator, multi-action execution (`send_sms`, `switch_sim`, 3-target `stdin`-driven `exec_shell` across `router`/`container`/`external_ssh`, and context-escaped multi-channel `webhook` push), loop/stale-backlog protection, and execution audit logging.

### Modified Capabilities

<!-- None: the repository currently defines no existing OpenSpec capabilities. -->

## Impact

- **New Directory**: `dashboard/` containing the Go backend (`cmd/`, `internal/`), embedded React/TypeScript frontend (`web/`), `Dockerfile`, `compose.yaml`, and `README.md`.
- **Router Interaction**: Connects to GL-E5800 (verified against GL.iNet firmware `4.10.4` / OpenWrt `23.05.4`, Quectel `RG650V-EU`) over SSH using POSIX `sh`, `ubus`, `gl_modem`, `/etc/spool/sms/`, and router loopback `127.0.0.1:3456/sdk/v1` (when eSIM is active). Requires zero router modifications by default; documents checksum awareness when optionally hooking `/etc/forward`.
- **Dependencies**: Go `1.24+` standard library + `golang.org/x/crypto/ssh` + `golang.org/x/text` + `github.com/google/uuid` + `modernc.org/sqlite` (CGO-free SQLite); React 19, TypeScript, Vite, Tailwind CSS v4 (with lightweight custom UI primitives styled after `shadcn/ui`) on the frontend; `alpine:3.22` container base with `sh`, `bash`, `curl`, and `jq`.
