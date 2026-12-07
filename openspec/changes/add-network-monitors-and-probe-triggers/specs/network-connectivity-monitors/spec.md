# Spec Delta: network-connectivity-monitors

## Purpose

Provides Dashboard-managed multi-protocol (`http`, `dns`, `icmp`, `tcp`) network connectivity monitors that execute `SO_BINDTODEVICE`-bound batched probes over the existing Mudi 7 multi-path SSH connection, maintain deterministic hysteresis state machines with switch-grace and transport-failure isolation, emit edge and optional sustained-offline connectivity events to the automation engine, and expose real-time status, on-demand testing, and CRUD management under **Automation → Monitors**.

## ADDED Requirements

### Requirement: Network Monitor CRUD, Validation Bounds, and Live Telemetry
The system SHALL manage Network Monitors under **Automation → Monitors** (`/automation/monitors`, `/api/automation/monitors`) with unique `name`, unique `rule_id` (`^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$`, 1–64 chars), `enabled`, `executor` (`router_cellular`, `router_default`), `policy` (`any_pass`, `all_pass`), `1..8` probes, and live REST/SSE (`monitor.updated`) status. It SHALL support Duplicate (`{name, rule_id}`) and non-mutating **Test** for saved and draft configs.

#### Scenario: Create and test a recommended L7 failover Monitor
- **WHEN** the user creates a Monitor with `name = "WAN Health"`, `rule_id = "wan_health"`, `executor = "router_cellular"`, `policy = "any_pass"`, `interval_sec = 10`, `fail_threshold = 3`, `recover_threshold = 2`, `post_switch_grace_sec = 15`, `repeat_interval_sec = 60`, and two `http` probes (`https://cp.cloudflare.com/generate_204` and `http://connectivitycheck.gstatic.com/generate_204` expecting `[204]`), then clicks **Test**
- **THEN** the system persists the Monitor, executes one live round bound to the live cellular L3 device, returns per-probe pass/fail, latency, status, resolved slot, and interface name, and does NOT mutate runtime state or dispatch rules

#### Scenario: Reject out-of-range Monitor parameters and invalid cross-field combinations
- **WHEN** a caller submits a Monitor violating `interval_sec` (`5..300`, default `10`), `fail_threshold` (`1..20`, default `3`), `recover_threshold` (`1..20`, default `2`), `post_switch_grace_sec` (`0..180`, default `15`), `repeat_interval_sec` (`0` disabled, or `interval_sec..86400`), `probes` count (`1..8`), `rule_id` syntax, or `dns.server = "carrier"` on `router_default`
- **THEN** the system rejects the request with HTTP `400 Bad Request` identifying the invalid parameter and allowed range

### Requirement: Monitor Reference Protection and Stock Failover Conflict Warning
The system SHALL display referencing automation rules for each Monitor, reject deleting any referenced Monitor (`network_monitor_id` binding or `monitor.rule_id` expression literal) with HTTP `409 Conflict`, and reject mutating `rule_id` while referenced in any rule expression with HTTP `409 Conflict`. When an enabled `router_cellular` Monitor coexists with router stock `cellular.failover_enabled = true`, the UI SHALL display a non-blocking conflict warning.

#### Scenario: Block delete and expression-referenced rule_id rename with 409 Conflict
- **WHEN** a caller attempts to delete a Monitor bound by an automation rule, OR attempts to rename `rule_id` of a Monitor referenced in `monitor.rule_id eq "wan_health"`
- **THEN** the system rejects both mutations with HTTP `409 Conflict` listing the referencing rules

#### Scenario: Warn when stock router failover is enabled alongside cellular monitors
- **WHEN** the user opens **Automation → Monitors** with an enabled `router_cellular` monitor while live cellular telemetry reports `failover.enable_switch = true`
- **THEN** the UI displays a non-blocking banner warning that stock GL.iNet failover may race with custom failover rules

### Requirement: Multi-Protocol Probe Definitions and Target Safety
The system SHALL support `http`, `dns`, `icmp`, and `tcp` probes (`max_latency_ms` `0..60000`) with grammar-specific validation (RFC 3986 `http`/`https` URLs allowing IPv6 literals and query strings, rejecting userinfo/control chars/whitespace; RFC 1035 hostnames or IPs for `dns`/`icmp`/`tcp`): `http` (`GET`/`HEAD`, `1..16` codes, `1..15s`, no redirects), `dns` (`A`/`AAAA`, `carrier`/IP, `udp`/`tcp`, `1..10s`), `icmp` (`1..5`, `1..10s`, `0..99%`), `tcp` (`1..65535`, `1..10s`).

#### Scenario: HTTP probe accepts IPv6 literals and query strings, rejects redirects, and UDP DNS forbids TCP fallback
- **WHEN** an `http` probe targets `https://[2606:4700:4700::1111]/generate_204?src=mudi` expecting `[200, 204]` (receiving `302` or timing out under L7 DPI drop), OR a `dns` probe (`NOERROR` + >=1 answer required) with `transport = "udp"` receives a truncated (`TC=1`) response
- **THEN** the IPv6/query URL passes validation safely, `http` does not follow `302` (failing as `status_mismatch`) and reports `timeout` with `http_status = 0` on drop, and `dns` fails the truncated UDP query rather than retrying over TCP

#### Scenario: Multi-protocol probes distinguish L7 DPI drop from TCP SYN-ACK reachability
- **WHEN** a `router_cellular` Monitor runs on a quota-exhausted SIM where the carrier permits TCP `SYN-ACK` while silently dropping HTTP, TLS, DNS, and ICMP
- **THEN** `tcp` passes L4 handshake while `http`, `dns`, and `icmp` each fail independently; an `all_pass` monitor containing `http` + `tcp` classifies the round as `failed` (transitioning to `offline`), and the recommended HTTP-only `any_pass` failover preset classifies the round as `failed` (transitioning to `offline`)

### Requirement: Zero-Footprint Batched Router Execution and Strict Cellular Binding
The system SHALL run all probes of a round concurrently inside one bounded SSH session without writing router files, skipping overlapping ticks per monitor and sizing batch timeout from the maximum per-probe budget. For `router_cellular`, every packet—including hostname DNS lookups—SHALL bind to live `modem_cpu` `l3_device` via kernel `SO_BINDTODEVICE`, failing immediately as `interface_down` when `modem_cpu` authoritatively reports down or lacks an IP.

#### Scenario: Router cellular monitor dynamically follows l3_device and prevents multi-WAN leakage
- **WHEN** the active SIM switches from Slot 2 (`rmnet_data0`) to Slot 1 (`rmnet_data1`) while Ethernet or Wi-Fi WAN is also active, and a `router_cellular` Monitor executes `http`, `dns`, `icmp`, and `tcp` probes (including hostname targets)
- **THEN** every probe—including its hostname DNS lookup via `modem_cpu`'s family-matched carrier DNS—binds to `rmnet_data1` via `SO_BINDTODEVICE`, writes zero files on the router, and finishes within its bounded per-probe budget even under 100% ICMP drop (`count = 5`)

#### Scenario: Authoritative down interface fails as interface_down without WAN leak
- **WHEN** `ubus call network.interface.modem_cpu status` succeeds and reports `up = false` or no assigned IP on a `router_cellular` Monitor
- **THEN** the round immediately records `reason = "interface_down"` without sending probe packets over Ethernet or Wi-Fi WAN routes

### Requirement: Deterministic Aggregation and Round Metric Reductions
Per probe, reachability failure is `fail`, threshold breach (`max_latency_ms`/`max_loss_pct`) is `degraded`, else `pass`. `any_pass` classifies rounds as `healthy` (>=1 `pass`), `degraded` (0 `pass`, >=1 `degraded`), or `failed` (all `fail`); `all_pass` classifies `healthy` (all `pass`), `degraded` (0 `fail`, >=1 `degraded`), or `failed` (>=1 `fail`). Metrics SHALL compute `passed_count` (`pass`+`degraded`), `failed_count` (`fail`), max `latency_ms` (`0` if none), and max ICMP `packet_loss_pct`.

#### Scenario: Max latency reduction aligns round latency_ms with per-probe thresholds
- **WHEN** a 2-probe `all_pass` round records one `pass` probe at `50 ms` and one `degraded` probe at `950 ms` (`max_latency_ms = 800`)
- **THEN** the round classifies as `degraded` with `reason = "high_latency"`, `passed_count = 2`, `failed_count = 0`, and `latency_ms = 950`

### Requirement: Deterministic Hysteresis State Machine and Event Re-Emission
Each Monitor SHALL track `status` (`unknown`, `online`, `degraded`, `offline`) and deterministic counters (`consecutive_failures`, `consecutive_unhealthy`, `consecutive_degraded_recovery`, `consecutive_successes`) with `fail_threshold` and `recover_threshold`. Initial `unknown -> online` and switch/slot resets to `unknown` SHALL be silent; other transitions SHALL emit one event, and `repeat_interval_sec > 0` SHALL re-emit on any non-paused round while `offline` (`prev_status = "offline"`).

#### Scenario: Hysteresis handles failures, degraded rounds, mixed sequences, recovery, and repeats
- **WHEN** a Monitor (`fail_threshold = 3`, `recover_threshold = 2`, `repeat_interval_sec = 60`) runs: (a) from `unknown` with 2 `healthy` rounds; (b) from `online` with mixed `failed, failed, degraded` rounds; (c) from `degraded` with 3 `failed` rounds; (d) sustained `offline` for 60 s; and (e) from `offline` with 2 `degraded` rounds followed by 2 `healthy` rounds
- **THEN** (a) silently enters `online` without emitting an event; (b) `consecutive_unhealthy` reaches 3 and transitions `online -> degraded` (emitting an event with `consecutive_failures = 0`); (c) transitions `degraded -> offline` (`consecutive_failures = 3`); (d) re-emits `offline` (`prev_status = "offline"`); and (e) transitions `offline -> degraded` then `degraded -> online` emitting each transition

### Requirement: Failure Isolation and Switch-Grace Anchoring
SSH (`router_unreachable`) and `router_cellular` `ubus` (`telemetry_unavailable`) errors SHALL pause without advancing counters or emitting `offline`. During `reconnecting_after_switch`, monitors SHALL pause (`switching`), reset to `unknown`, clear counters/pending events, and keep `last_slot`. On `router_cellular`, after successful switch or external slot change, a bounded bearer-IP wait (default 60 s) SHALL precede `post_switch_grace_sec`; timeout skips grace.

#### Scenario: SSH outage and ubus telemetry failure do not advance cellular outage counters
- **WHEN** all router SSH paths disconnect OR `ubus call network.interface.modem_cpu status` fails (or returns malformed/incomplete metadata) on an `online` Monitor
- **THEN** the Monitor marks `paused_reason = "router_unreachable"` or `"telemetry_unavailable"`, retains its prior `status` and `consecutive_failures = 0`, and emits zero `network_monitor` events

#### Scenario: Post-switch grace starts after bearer IP readiness and bounded bearer wait prevents deadlock
- **WHEN** (a) a Dashboard or external SIM switch transitions to Slot 2 and `modem_cpu` obtains an IP 20 s later on a `router_cellular` Monitor (`post_switch_grace_sec = 15`), and (b) an external switch selects a Slot 1 SIM with a broken APN that never obtains an IP within the 60 s bearer-wait cap
- **THEN** in (a) the Monitor pauses as `switching` until `modem_cpu` is `up` with an IP, anchors the 15 s `post_switch_grace` timer only after IP readiness, and keeps initial `unknown -> online` silent; in (b) the Monitor pauses during the 60 s wait without premature failures, then clears `switching` on expiry (skipping grace) so subsequent `interface_down` rounds count toward `offline` failover

### Requirement: Coalesced Global Event Dispatch and Stale-Slot Suppression
Monitor event delivery SHALL serialize globally across monitors, retain the latest pending transition per monitor in a size-1 slot preserving the true baseline `prev_status` (updated on silent `unknown -> online` and reset on switch, slot change, or monitor config edit/disable/delete), invalidate pending events on switch, slot change, disable, edit, or delete, and drop stale-slot `router_cellular` events before rule evaluation.

#### Scenario: Slow dispatch preserves latest offline edge and drops stale-slot events after switch
- **WHEN** while a slow `exec_shell` runs for Monitor A's `online -> degraded` event, Monitor A transitions `degraded -> offline` with `repeat_interval_sec = 0`, AND when a separate SIM switch changes the active slot while another Slot 1 monitor event is queued
- **THEN** Monitor A's pending `offline` transition is retained in its size-1 slot with `prev_status = "degraded"` and delivered immediately once the in-flight dispatch completes, whereas any queued Slot 1 `router_cellular` event is dropped once the active slot changes
