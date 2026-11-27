# router-multipath-connector Specification

## Purpose

Maintains resilient, priority-ordered multi-path SSH connectivity from the Home Lab container to the Mudi 7 router with automatic failover and non-blocking failback, adaptive polling, serialized modem bus scheduling, and optional multi-URL inbound SMS webhook wakeup.

## Requirements

### Requirement: Priority-Ordered Multi-Path Router Connection Pool
The system SHALL present Mudi 7 multi-path SSH connectivity configuration inside the **Router Pool** tab under **Settings** (`/settings`), allowing the administrator to select one or more `ssh` credentials from the Credential Vault (such as LAN IP, Tailscale IP, and public WAN/DDNS endpoints) whose `shell` is `sh` or `bash` (rejecting unsupported router shells and warning if pool entries differ between `sh` and `bash`), order them by user-tunable priority, toggle individual paths enabled or disabled, manage the optional Inbound SMS Wakeup Webhook hook, and periodically probe enabled standby paths so every enabled path displays current health status and round-trip latency (`RTT`, or `unprobed` before initial check) alongside the active path indicator.

#### Scenario: Reordering multi-path priority promotes preferred reachable path
- **WHEN** the administrator opens **Settings → Router Pool** and reorders an enabled, reachable `ssh` credential above the currently active path
- **THEN** the connector transitions active router communication to the newly highest-priority reachable path without aborting in-flight router commands

### Requirement: Automatic Path Failover and Non-Blocking Higher-Priority Failback
The system SHALL prefer the highest-priority healthy `ssh` credential in the router pool; upon transport disconnect or command/keepalive timeout on the active path (treating SSH transport errors/timeouts—not unsupported keepalive request-type rejections—as failures), the system SHALL automatically probe lower-priority enabled paths in priority order and fail over to the first reachable path, and while running on a fallback path SHALL periodically probe higher-priority enabled paths and atomically swap active traffic back once a higher-priority path is verified healthy without stalling on long-running router shell actions.

#### Scenario: Fail over from LAN path to Tailscale path when LAN becomes unreachable
- **WHEN** Priority 1 (`LAN`) loses network reachability while Priority 2 (`Tailscale`) is reachable
- **THEN** the connector detects the transport failure, connects via Priority 2 (`Tailscale`), updates the active path indicator, and resumes telemetry and SMS synchronization automatically

#### Scenario: Fail back to higher-priority LAN path upon recovery
- **WHEN** the connector is operating on Priority 2 (`Tailscale`) and periodic background probing confirms Priority 1 (`LAN`) has recovered across consecutive checks
- **THEN** the connector promotes new router commands back to Priority 1 (`LAN`) cleanly while allowing any already-running command on the previous connection to finish

### Requirement: Disconnect Tolerance and Timeout Reporting During Slot Switching
The system SHALL enter a configurable reconnection grace window (default 60 seconds) immediately after issuing a router data SIM switch or SIM/eSIM slot-type switch command so transient network disconnects caused by cellular WAN re-dialing are surfaced as expected `reconnecting_after_switch` progress rather than fatal errors, and SHALL report an explicit switch-timeout error if connectivity or target state is not confirmed before the grace window expires.

#### Scenario: Cellular uplink drops briefly during remote SIM slot switch and recovers
- **WHEN** the container is connected over a cellular-backed path (such as Tailscale or WAN) and issues a data SIM slot switch that interrupts connectivity for 25 seconds before re-dialing completes
- **THEN** the connector enters `reconnecting_after_switch`, probes configured multi-path endpoints until reconnection succeeds, and confirms `cm_get_status = 7` on the target data slot

#### Scenario: Switch fails to reach expected target state within grace window
- **WHEN** a SIM switch command is issued to an unregistered or non-dialing SIM slot and the reconnection/verification grace window expires without confirming the target state
- **THEN** the system exits `reconnecting_after_switch` and surfaces a switch-timeout failure status in the UI and audit log

### Requirement: Serialized Modem Bus Scheduling and Adaptive Telemetry Cadence
The system SHALL serialize `gl_modem` AT command executions and mutating cellular operations through a concurrency guard with bounded command timeouts, separating `ubus` state polling from lower-frequency `gl_modem` AT queries and relaxing background `ubus` telemetry cadence when no browser clients are subscribed or when operating over a fallback path.

#### Scenario: Concurrent manual refresh and background QoS poll do not overlap AT commands
- **WHEN** a user triggers an on-demand cellular telemetry refresh while a scheduled AT QoS query is already executing
- **THEN** the connector queues or coalesces the request rather than invoking concurrent `gl_modem` AT processes on the router

### Requirement: Optional Multi-URL Inbound SMS Wakeup Webhook
The system SHALL manage a rotatable Bearer token for `POST /api/webhooks/router/sms` that triggers an immediate incremental SMS spool synchronization, and SHALL inspect `/rom/etc/forward`, `/etc/forward`, `/etc/forward.pre-mudi-dashboard`, and `/etc/mudi7-dashboard-hook.sh` over SSH to classify the target router as `stock`, `modified`, or `ineligible`. Before deploying or updating the router hook script over SSH, the system SHALL derive the Dashboard `/healthz` URL from each configured callback URL (preserving any reverse-proxy path prefix before `/api/webhooks/router/sms`), probe each derived `/healthz` URL directly from the Mudi 7 router over SSH using `stdin`-piped `curl` configuration (requiring HTTP `200` with Dashboard JSON `{"status":"ok"}`), and expose a read-only reachability check endpoint (`POST /api/router/webhook/check`). If zero configured callback URLs are reachable from the router, the system SHALL abort deployment without mutating router files and return a structured reachability warning (`HTTP 422`); if at least one callback URL is reachable, for `stock` routers (matching either the expected stock or `sms-email-forward-format` baseline) the system SHALL deploy the optional detached POSIX `sh` router hook script (`RECEIVED` events only, stdio redirected to `/dev/null`, ordered short-timeout callback URLs) over SSH, and for `modified` routers the system SHALL update the hook script (while continuing to allow surgical restoration of `/etc/forward` to its exact pre-hook baseline without requiring callback reachability); for `ineligible` routers (e.g., firmware updates, different devices, or unrecognized edits), the system SHALL display the status without showing any deployment or restoration action buttons and SHALL refuse mutating requests.

#### Scenario: Inbound webhook triggers immediate spool sync
- **WHEN** the router hook sends a valid Bearer-authenticated request to `POST /api/webhooks/router/sms` via any reachable callback URL upon receiving an SMS
- **THEN** the system returns HTTP `200` and triggers an immediate incremental SMS spool synchronization within 1 second

#### Scenario: Pre-deploy healthz check blocks deployment when router cannot reach Dashboard
- **WHEN** the Dashboard sits downstream behind a 3rd-party router (`Client <-- 3rd-party Router <-- Mudi 7`) and the administrator attempts to deploy or update the hook using only an unreachable LAN callback URL
- **THEN** the router-side SSH `/healthz` probe fails for all configured callback URLs, deployment aborts with HTTP `422` without creating or modifying router files, and the UI displays a reachability warning advising a router-reachable address such as a Tailscale IP

#### Scenario: Pre-deploy healthz check succeeds when at least one callback URL is reachable from router
- **WHEN** the administrator configures a callback URL whose derived `/healthz` endpoint is reachable from Mudi 7 over SSH (such as a Tailscale IP, either alone or alongside a fallback LAN URL) and triggers deploy or update
- **THEN** the router-side SSH probe verifies HTTP `200` with `{"status":"ok"}`, deployment proceeds to install or update `/etc/mudi7-dashboard-hook.sh`, and the UI reports per-URL reachability results

#### Scenario: SMS delivery and `smsd` remain unblocked when all callback URLs are unreachable
- **WHEN** all configured inbound webhook URLs are unreachable from the router when a new SMS arrives
- **THEN** the detached router hook exits without holding `smsd` file descriptors open or blocking `/etc/forward`, and the container's active multi-path SSH spool syncer ingests the SMS on its next scheduled sync cycle

### Requirement: Secret-Safe Router-Side Active HTTP Request Execution
The system SHALL support executing Outbound Webhook HTTP requests directly from the Mudi 7 router over the active multi-path SSH connection on behalf of `on_router_request_*` automation conditions so probe traffic traverses the router's own cellular and network stack. The system SHALL execute each probe as a single non-retried SSH `exec` request (never replaying non-idempotent probes across failover retries) streaming the decrypted target URL, HTTP method, request headers (including `Content-Type: application/json` for non-`GET` requests unless overridden case-insensitively), authentication material, and request body (`data-raw = ""` for empty non-`GET` probes so `Content-Length: 0` framing matches local execution) strictly over `stdin` (never interpolating URLs, tokens, credentials, headers, or payloads into remote SSH command arguments and never writing temporary files on the router), disable automatic redirect following, URL globbing, and implicit `Accept-Encoding: gzip` negotiation on both router and device executors so responses match identically, decode `Content-Encoding: gzip` bodies in Go through the same shared bounded stream helper (`64 KiB` raw wire limit and `64 KiB` decoded limit) on both executors so gzip-encoded responses match regex predicates identically without relying on router `curl --compressed`, enforce a bounded router-side HTTP timeout shorter than the SSH session context deadline (preventing slow probe targets from tearing down the shared router SSH connection), enforce an identical cumulative `64 KiB` response-header limit across all leading non-`101` `1xx` provisional blocks plus the final response header block and an independent `64 KiB` response-body capture limit across both router and device executors (parsing only the leading HTTP header blocks in a forward single pass so response body text cannot spoof the status code, and closing the SSH probe session early once the `64 KiB` body limit is reached to cancel large upstream downloads via `SIGPIPE` without tearing down the shared SSH connection), accept the parsed status code and capped body only when the HTTP client exits cleanly OR has already captured the full `64 KiB` body cap, and return HTTP status `0` with an empty response body whenever the router is disconnected, cumulative response headers exceed `64 KiB`, `gzip` decoding fails on corrupt data, the HTTP client times out before delivering the capped body, or the HTTP transport fails.

#### Scenario: Router-side active HTTP probe keeps secrets off command arguments and matches device executor semantics
- **WHEN** an automation rule evaluates `on_router_request_status.health` or `on_router_request_body.health` for an Outbound Webhook with an encrypted token-bearing URL and secret header targeting an endpoint that returns HTTP `302`, HTTP `200` with `Content-Encoding: gzip` JSON, HTTP `200` with `60 KiB` of headers and a `> 1 MiB` body, HTTP `200` with `70 KiB` of headers or `40 KiB` `103 Early Hints` plus `40 KiB` final headers (`> 64 KiB` cumulative header limit), or HTTP `500` whose body contains `HTTP/1.1 200 OK`
- **THEN** the connector invokes `/usr/bin/curl` once over SSH passing all URL, header, auth, and body parameters via `stdin` only, does not follow the `302` redirect, decodes the `Content-Encoding: gzip` JSON body identically to `on_device_request_*`, captures `{200, first 64 KiB body}` for the `60 KiB`-header / `> 1 MiB`-body target while closing the SSH probe session early to cancel the upstream transfer, returns `{0, ""}` for both `> 64 KiB` header-overflow cases identically to `on_device_request_*`, returns `500` (not `200`) for the `500` response whose body contains a fake status line, and never exposes secrets in process arguments or logs

#### Scenario: Router probe returns status 0 on outage, keeps shared SSH on HTTP timeout, and fails over dead SSH
- **WHEN** an automation rule evaluates `on_router_request_status.health` while no healthy router SSH path is connected, the remote HTTP target hangs past the 10-second probe timeout before sending headers or after sending only partial (`< 64 KiB`) body bytes (while SSH stays responsive), or the underlying SSH transport silently blackholes mid-response past the 15-second SSH probe deadline
- **THEN** the connector returns HTTP status `0` and an empty body `""` within the bounded deadline (without blocking the caller on replacement-path dialing)—keeping the active router SSH connection intact when only the HTTP target times out, and tearing down the dead SSH transport with asynchronous multi-path failover and zero leaked reader goroutines when SSH itself stops replying
