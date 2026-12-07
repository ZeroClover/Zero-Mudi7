# Design

## Context

See `proposal.md` for motivation and live Mudi 7 quota-exhausted SIM findings. Today `dashboard/` already operates a persistent multi-path SSH connector (`internal/router/connector.go`), active HTTP probe session boundary (`internal/router/http_probe.go`), serialized modem scheduler (`internal/router/scheduler.go`), cellular telemetry collector and switch controller (`internal/cellular/collector.go`, `internal/cellular/control.go`), encrypted webhook inventory (`internal/webhooks/`), authoritative per-field constrained Wirefilter DSL (`internal/rules/dsl/schema.go` mirrored in `web/src/lib/rule-field-constraints.json`), rule execution engine (`internal/rules/engine.go`), SSE hub (`internal/events/broker.go`, `web/src/lib/sse.ts`), and SQLite persistence (`internal/db/migrations.go`, currently `user_version = 2`).

Key observed runtime constraints verified on live GL-E5800 hardware (`4.10.4`, OpenWrt `23.05.4`, `aarch64_cortex-a53`, probed `2026-12-06` and `2026-12-07`):
- Active cellular interface `network.interface.modem_cpu` dynamically alternates `l3_device` (`rmnet_data0` / `rmnet_data1`) across SIM switches.
- `ip rule show` contains **no** source-IP policy routing table for `rmnet_data*` interfaces; therefore source-IP binding alone (`dig -b <ip>` or `sock:bind(<ip>, 0)`) would follow the main routing table and leak over Ethernet/Wi-Fi WAN under multi-WAN.
- Pre-installed `/usr/bin/curl` `8.7.1` (OpenSSL `3.0.14`) is compiled **without** `--connect-only` and **without** `--dns-interface` (`rc=2`). In `-K -` config mode (`-q --noproxy '*'`), `nobody` fails (`rc=26`), whereas **`head`** succeeds (`code=204`, `rc=0`) alongside `interface = "<l3_device>"` and (for hostnames only) `resolve = "<host>:<port>:<ip>"`.
- Pre-installed `/usr/bin/lua` `5.1.5` with `nixio` and `socket` (`3.0.0`) supports real kernel **`SO_BINDTODEVICE`** (`sock:setsockopt("socket", "bindtodevice", DEV)`) returning `true` for both TCP (`stream`) and UDP (`dgram`) sockets, guaranteeing kernel-level cellular interface egress independent of the main routing table.
- Pre-installed BusyBox `/bin/ping` & `/bin/ping6` (`-I <dev> -c -W -w -q`), `/bin/ubus`, `/usr/bin/jsonfilter`, and `/usr/bin/timeout` are available; BusyBox `nc` lacks `-z`, `-w`, and interface binding.
- `dashboard/Dockerfile` isolates `web-builder` (`dashboard/web/`) from `go-builder` (`cmd/`, `internal/`, `web/embed.go`, `web/dist`), and `go test` enforces exact JSON parity between `dsl.ExportFieldConstraints()` and `dashboard/web/src/lib/rule-field-constraints.json`.

> **Hardware Verification Boundary (Unverified Until Testable)**: Live Mudi 7 SIMs currently hold IPv4-only PDNs, and LAN SSH testing occurred without simultaneous Ethernet WAN active. IPv6-only cellular PDN probing (`ping6 -I`, Lua `inet6` `SO_BINDTODEVICE`, carrier IPv6 DNS) and concurrent multi-WAN Ethernet+cellular leak verification are designed from verified `nixio`/`ping6` capabilities and MUST be treated as unverified until exercised on an IPv6 PDN / multi-WAN setup.

## Goals / Non-Goals

**Goals:**
- Deliver sub-minute (`5..300s`) multi-protocol (`http`, `dns`, `icmp`, `tcp`) network health monitoring scheduled from Dashboard and executed on Mudi 7 over the existing persistent SSH pool (`router_cellular` default for cellular SIM failover; optional `router_default` secondary mode for monitoring overall multi-WAN/default-route egress without `SO_BINDTODEVICE`), creating zero files on the router.
- Guarantee strict cellular-path egress on `router_cellular` monitors via kernel `SO_BINDTODEVICE` for every protocol—including hostname DNS resolution for `http`, `tcp`, and `icmp`—dynamically following `modem_cpu` `l3_device` (`rmnet_data0`/`rmnet_data1`) without multi-WAN leakage.
- Eliminate false failovers and dropped transitions through deterministic aggregation (`any_pass` vs. strict `all_pass`), a complete hysteresis state machine, strict separation of SSH loss (`router_unreachable`) and `ubus` failures (`telemetry_unavailable`), switch-completion-anchored `post_switch_grace_sec`, size-1 pending transition coalescing, and global cross-monitor dispatch serialization with stale-slot suppression.
- Integrate `network_monitor` cleanly as the third Triggered rule source with 12 strictly constrained `monitor.*` Wirefilter fields (zero naming collision with existing `on_router_request_*` active HTTP probes), backend/frontend constraint parity, Visual/Raw editor support, Dry-Run simulation, template/shell variables, reference-protected CRUD (`409 Conflict`), live SSE (`monitor.updated`), and Audit Log filtering.

**Non-Goals:**
- Installing or managing an on-router `procd` autonomous failover daemon (preserves zero router footprint; out-of-band/LAN Dashboard-to-router SSH is assumed for Dashboard-driven failover).
- Mutating Mudi 7's UCI `kmwan` or `/etc/config/cellular/network_check.json` files automatically (Dashboard displays a non-blocking warning when stock `cellular.failover_enabled = true`, leaving router config edits under explicit operator control).
- Adding a Dashboard-local (`device`) Monitor executor (not requested; avoids hand-written Go RFC 1035 DNS client, rootless container ICMP socket restrictions, host-OS `ping` flag divergence, and mid-switch device-monitor races; local HTTP watchdogs continue using existing `on_device_request_*`).
- Adding new Wirefilter active-probe function families (`on_router_icmp_*`, `on_router_dns_*`, etc.); multi-protocol probes live inside Monitor configs and drive `network_monitor` events.
- Persisting long-term time-series probe history in SQLite (monitors retain live runtime status and last-round per-probe telemetry in memory, broadcast via SSE `monitor.updated`).

## Decisions

### 1. Shared Router & Cellular Integration Contracts + Zero-Footprint Batched Execution

- **New `Connector.RunProbeBatch` (`dashboard/internal/router/probe_batch.go`)**:
  - Add a dedicated, non-retried, fail-fast SSH execution helper reusing `http_probe.go`'s `acquireActiveConn()`, `ssh.Session`, and `DefaultProbeCloseGrace` (`500ms`) along with `connector.go`'s `cappedBuffer`:
    ```go
    type ProbeBatchResult struct {
        Stdout    []byte
        Truncated bool
    }
    func (c *Connector) RunProbeBatch(
        ctx context.Context,
        script string,
        deadline time.Duration,
        maxOutputBytes int,
    ) (ProbeBatchResult, error)
    ```
  - Invokes bare `sh -s` on the active SSH connection and streams `script` exclusively over `stdin` (never interpolating untrusted inputs into SSH command arguments). Caps `stdout` at `maxOutputBytes` (`64 KiB`, far above `META` + 8 probes × `<512 B` pipe-atomic `< PIPE_BUF` lines) and caps/discards `stderr`.
  - Never retries across failover and never tears down healthy SSH sessions when external probe targets time out inside the script; only SSH session setup/transport errors or expiry of `deadline` return a typed transport error (`ErrProbeTransport` / `ErrNoRouterEndpoint`) and trigger asynchronous path failover.
- **New `Collector.AddSwitchLifecycleListener` (`dashboard/internal/cellular/collector.go`, `control.go`)**:
  - Add a multi-subscriber lifecycle hook alongside existing `SetSwitchAuditHook`, an internal `pollFast(ctx context.Context, emitExternal bool) (*Snapshot, error)` helper (public `PollFast(ctx)` calls `pollFast(ctx, true)`), `switchEpoch uint64` (incremented at switch start and before post-switch polling so any stale `PollFast` whose SSH read began before the switch cannot commit old SIM state or emit `"bearer_ready"`), `switchReconnecting int` (cleared right after `pollFast(ctx, false)` completes and before `"completed"` notification, exposed via `IsSwitchReconnecting()`), and `switchInFlight int` (incremented before `EnterSwitchWindow` and decremented after `"completed"` listeners return; only counter reads/writes lock `Collector.mu`, never held across `EnterSwitchWindow`, `pollFast`, or listener callbacks). Suppressed external `PollFast` calls while `switchInFlight > 0` do not consume `lastSlot` or `lastBearerReady`, and `onComplete` emits a catch-up `"bearer_ready"` event right after decrementing `switchInFlight` if a concurrent post-switch `PollFast` observed IP readiness before `"completed"` listeners finished; `"completed"` emits 1:1 with `"started"` (`Superseded: true/false`) so `Manager.activeSwitches` balances cleanly across overlapping switches:
    ```go
    type SwitchLifecycleEvent struct {
        Phase       string // "started" | "completed" | "slot_changed" | "bearer_ready"
        Kind        string // router.SwitchKindManual | router.SwitchKindSlotType | "external" | "poll_fast"
        Slot        int    // observed active data slot (1 or 2; 0 if unconfirmed)
        PrevSlot    int    // previous active slot if known
        BearerReady bool   // true iff modem_cpu is up with an assigned IPv4 or IPv6 address
        OK          bool   // true when Dashboard switch completed successfully
        Superseded  bool   // true when superseded by a newer switch
    }
    func (c *Collector) AddSwitchLifecycleListener(fn func(SwitchLifecycleEvent))
    ```
  - Emission points:
    1. `startSwitchDataSIM`: increments `switchInFlight`, `switchReconnecting`, and `switchEpoch` (under `Collector.mu`) and emits `"started"` when entering `EnterSwitchWindow`. Inside `onComplete`, increments `switchEpoch`, calls `snap, err := c.pollFast(context.Background(), false)`, determines `observedSlot` (`snap.CurrentSimSlot` when `err == nil && snap != nil`, else `req.TargetSlot` when `ok && !superseded`), decrements `switchReconnecting`, checks whether `c.snapshot` was concurrently updated with ready IP, updates `c.lastSlot` / `c.lastBearerReady`, emits `"completed"` (with `Superseded: superseded`), then decrements `switchInFlight` (emitting catch-up `"bearer_ready"` if needed).
    2. `SetSlotType`: increments `switchInFlight`, `switchReconnecting`, and `switchEpoch` (under `Collector.mu`) and emits `"started"` when entering `EnterSwitchWindow`. Inside `onComplete`, increments `switchEpoch`, calls `snap, err := c.pollFast(context.Background(), false)`, sets `Slot` strictly to the **observed active data slot** (`snap.CurrentSimSlot` if `err == nil && snap != nil`, else `0` — NEVER writing dormant target slot `2` when Slot 1 holds active data!), computes `BearerReady` from `snap.Network`, decrements `switchReconnecting`, emits `"completed"` (with `Superseded: superseded`), then decrements `switchInFlight` (emitting catch-up `"bearer_ready"` if needed). All monitors pause cleanly during any `reconnecting_after_switch` window without relying on unverified radio assumptions about dormant Slot 2 toggles.
    3. `PollFast` (`emitExternal == true`): when `c.switchInFlight == 0` and `connector.Status().SwitchStatus.State != router.SwitchReconnecting`, emits `"slot_changed"` (`Kind = "external"`) when `c.lastSlot != 0 && c.lastSlot != snap.CurrentSimSlot`, or `"bearer_ready"` (`Kind = "poll_fast"`) on same-slot transition `!lastBearerReady -> bearerReady`.
- **Per-Probe Effective Budgets, Metadata Headroom, Round Timeout, and Overlap Lock**:
  - Every probe runs in a concurrent background subshell whose network operations are bounded by `/usr/bin/timeout` and prints one `< 512 B` pipe-atomic line (`PROBE|<idx>|...`) to `stdout` — **zero router files (not even `/tmp`)**.
  - Per-probe `effective_budget_sec`:
    - `http`: `timeout_sec + 2` (hostname resolution + HTTP connect/transfer share `timeout_sec`).
    - `dns`: `timeout_sec + 2`.
    - `tcp`: `timeout_sec + 2` (hostname resolution + non-blocking TCP connect share `timeout_sec`).
    - `icmp`: `(count - 1) + timeout_sec + dns_budget + 2`, where `dns_budget = timeout_sec` when `executor == "router_cellular"` and `target` is a hostname (else `0`). On `router_default`, the entire `ping` command is wrapped in `/usr/bin/timeout <effective_budget_sec>`; on `router_cellular` hostname probes, the Lua `SO_BINDTODEVICE` resolver (`DNS_BUDGET = timeout_sec + 2`) and `/bin/ping`/`/bin/ping6` (`PING_BUDGET = (count - 1) + timeout_sec + 2`, with `-w $(( (count - 1) + timeout_sec + 1 ))`) are each bounded independently, staying within `round_timeout` (`effective_budget_sec + 7s`).
  - Batch timeout layering (accounting for two bounded `ubus` metadata calls of at most `3s` each):
    - Router script wait ceiling: `round_timeout = max(effective_budget_sec across probes) + 7s`.
    - Go SSH deadline (`Connector.RunProbeBatch`): `ssh_deadline = round_timeout + 5s`.
  - Per-monitor single-round overlap guard: each monitor scheduler tracks an active-round flag (`roundInFlight`) and skips overlapping timer ticks until the current round completes, preventing SSH channel pile-up when `interval_sec = 5` and a probe has `timeout_sec = 15`.
  - Missing `PROBE|<idx>|...` lines on a cleanly exited SSH session (for instance, when `/usr/bin/timeout` kills a hung subshell) are classified by Go as that individual probe failing with `timeout`, NOT `router_unreachable`.

### 2. Verified Router-Side Multi-Protocol Probe Implementations (`SO_BINDTODEVICE`)

- **Grammar-Specific Target Validation & Escaping**:
  - `http.url`: validated via `net/url.Parse` requiring scheme `http` or `https`, non-empty valid hostname or bracketed RFC 3986 IPv6 literal (`netip.ParseAddr(u.Hostname())`), no userinfo (`u.User == nil`), and zero CR/LF/NUL/control characters or whitespace (query strings `?a=1&b=2` and IPv6 `[...]` brackets are allowed). Safety across the shell and `curl -K -` boundary is guaranteed by `curlConfigEscape` (escaping `\` and `"`), `globoff`, and POSIX single-quoting (`shellSingleQuote`).
  - `dns.query_name`: strict RFC 1035 hostname (`1..253` chars, labels `[A-Za-z0-9-]`, no shell metacharacters, whitespace, quotes, or control chars).
  - `dns.server`: literal `"carrier"` (`router_cellular` only) or strict `netip.ParseAddr` IPv4/IPv6 literal.
  - `icmp.target` and `tcp.host`: strict `netip.ParseAddr` IPv4/IPv6 literal or RFC 1035 hostname (rejecting CR/LF/NUL, whitespace, quotes, and shell metacharacters).
  - Every dynamic parameter passed into the generated `sh` script is POSIX single-quoted (`shellSingleQuote`), inline Lua scripts receive dynamic inputs strictly via `arg[1..N]` (never interpolating user strings into Lua source), and `curl -K -` config lines are piped via `printf '%s\n' ... | /usr/bin/curl ... -K -` (never single-quoted `<<'EOF'`, which blocks `$DEV` expansion).
- **Dynamic Cellular Metadata & Strict `ubus` Failure Separation**:
  - For `router_cellular`: at batch start, wrap both metadata queries with explicit short timeouts so a stalled `ubus` call never trips `ssh_deadline` and force-closes the shared SSH connection:
    - `/usr/bin/timeout 3 /bin/ubus -t 2 call cellular.modem status '{}'`
    - `/usr/bin/timeout 3 /bin/ubus -t 2 call network.interface.modem_cpu status '{}'`
    Validate both exit codes AND typed JSON fields (`jsonfilter`): `up` MUST explicitly parse to `"true"` or `"false"` and `current_sim_slot` MUST parse to `"int"` (Mudi 7 BusyBox `jsonfilter -t` emits `"int"`) with value `1` or `2`. If either `ubus` call fails/times out, returns non-JSON, lacks `up`, or lacks a valid slot, emit `META_ERR|ubus_failed` (or `META_ERR|ubus_timeout`) and exit `0`. Go also treats any missing/malformed `META` line (or `slot ∉ {1, 2}` on `router_cellular`) identically as `paused_reason = "telemetry_unavailable"` (retaining prior `status` and failure counters, emitting zero events, and NEVER triggering `interface_down` or `slot_changed`).
  - For `router_default`: does NOT query `network.interface.modem_cpu status` and never pauses for `telemetry_unavailable`; performs a best-effort `/usr/bin/timeout 3 /bin/ubus -t 2 call cellular.modem status '{}'` solely to populate `slot` (`1`/`2`, defaulting to `0` if unavailable), always emits `META|<slot>|default|||||`, sets `interface = ""`, and runs probes via the router's default routing table.
  - Otherwise (`router_cellular`) emit `META|<slot>|<up>|<l3_device>|<ipv4>|<ipv6>|<dns_v4>|<dns_v6>` (extracting the first IPv4 and first IPv6 address from `dns-server[*]`, and independently falling back to `@.inactive["dns-server"][*]` for `DNS_V4` or `DNS_V6` whenever either family is empty).
  - On `router_cellular`, only when `META` is valid and explicitly reports `up == "false"` OR `l3_device == ""` OR (`ipv4 == ""` AND `ipv6 == ""`), exit `0` immediately without launching probe subshells; Go classifies every probe as `fail` (`interface_down`) and the round as `failed` (`reason = "interface_down"`).
- **Shared Lua `nixio` `SO_BINDTODEVICE` Cellular Hostname Resolver**:
  - Used by `router_cellular` `http`, `tcp`, and hostname `icmp` probes so DNS resolution itself traverses `$DEV` (`rmnet_data*`) rather than leaking via `dnsmasq`/Ethernet WAN:
    - **Carrier DNS transport selection (dual-stack aware)**: chooses `(dns_v4, "inet")` when `ipv4 != "" && dns_v4 != ""`; else `(dns_v6, "inet6")` when `ipv6 != "" && dns_v6 != ""`; fails immediately with `dns_server_unavailable` if no usable family-matched carrier DNS exists.
    - **Query record selection (dual-stack A→AAAA fallback)**: if `ipv4 != ""` and `ipv6 != ""`, queries `A` first (using the selected carrier DNS transport, which can answer both `A` and `AAAA`) and falls back to `AAAA` whenever the `A` response yields zero usable `A` address records (including empty `NOERROR` and CNAME-only responses, within the shared `timeout_sec` budget); if IPv4-only, queries `A`; if IPv6-only, queries `AAAA`.
    - Pure-Lua RFC 1035 encoder/decoder (kept cleanly modular for live Mudi 7 Lua 5.1.5 codec verification covering `NOERROR`, `NXDOMAIN`, CNAME-before-A, CNAME-only-A fallback, DNS name compression pointers, ID mismatch, and `TC=1` truncation) creates a `dgram` socket, calls `sock:setsockopt("socket", "bindtodevice", DEV)`, polls within remaining `timeout_sec`, and returns the first matching IP + elapsed ms.
- **Per-Protocol Execution Details**:
  - **`http`**:
    - On `router_cellular`: if URL host is a hostname, resolve it first via the `SO_BINDTODEVICE` Lua helper within the shared `timeout_sec` budget; if an IP literal (IPv4 or bracketed IPv6), verify address family matches `modem_cpu`'s `ipv4`/`ipv6` (failing immediately with `address_family_unavailable` on mismatch). Compute remaining timeout `rem = max(0.2, timeout_sec - resolve_sec)` (or fail `timeout` if budget exhausted).
    - Pipe config via `printf` into `/usr/bin/timeout <budget> /usr/bin/curl -q --noproxy '*' -sS -o /dev/null --connect-timeout <rem> --max-time <rem> -w '%{http_code} %{time_total}' -K -`:
      - `globoff`
      - `url = "<curl_escaped_url>"`
      - `head` (when `method == "HEAD"`; verified working on Mudi 7 `curl 8.7.1`, whereas `nobody` fails with `rc=26`)
      - `interface = "<l3_device>"` (when `router_cellular`)
      - When URL host is a hostname (omitted for IPv4/IPv6 literals, since Mudi 7 `curl 8.7.1` rejects IPv6-literal `resolve` entries with `rc=49`): `resolve = "<host>:<port>:<resolved_ip>"` (or `resolve = "<host>:<port>:[<resolved_ip>]"` when `<resolved_ip>` is IPv6, with `<port>` defaulting explicitly to `80` for `http` and `443` for `https` when omitted from URL — preserves TLS SNI and `Host:` header while keeping DNS 100% inside `SO_BINDTODEVICE`)
      - Never enables `--location` (redirects disabled).
    - Map `curl` exit codes (`6`→`dns`, `7`→`connect`, `28`→`timeout`, `35`/`56`→`tls`, HTTP status not in `expected_statuses`→`status_mismatch`); total `latency_ms` = `resolve_ms + curl_time_total_ms`.
  - **`dns`**:
    - Inline `/usr/bin/lua` (`nixio` + `socket.gettime()`) wrapped in `/usr/bin/timeout <timeout_sec + 2>`.
    - Supports `record_type` (`A` / `AAAA`) and `transport` (`udp` / `tcp` with 2-byte RFC 1035 length prefix).
    - On `router_cellular`: when `server == "carrier"`, picks `dns_v4` if `ipv4 != "" && dns_v4 != ""`, else `dns_v6` if `ipv6 != "" && dns_v6 != ""` (failing `dns_server_unavailable` if neither is usable); when `server` is a literal IP, verifies family matches `modem_cpu` (failing `address_family_unavailable` if mismatched); binds via `sock:setsockopt("socket", "bindtodevice", DEV)`.
    - **Strict UDP without TCP fallback**: when `transport == "udp"`, never retries over TCP; if the DNS header sets `TC=1` (truncated), fails cleanly as `dns_truncated`.
    - Validates response transaction ID, parses `RCODE` and `ANCOUNT`, and passes reachability strictly when `RCODE == 0 (NOERROR)` AND `ANCOUNT >= 1`.
  - **`icmp`**:
    - On `router_default`, wrapped in `/usr/bin/timeout <effective_budget_sec>`; on `router_cellular` hostname lookups, DNS resolution (`/usr/bin/timeout $((timeout_sec + 2))` around Lua `SO_BINDTODEVICE`) and `/bin/ping`/`/bin/ping6` (`/usr/bin/timeout $(( (count - 1) + timeout_sec + 2 ))`) run in bounded sequence inside the `round_timeout` ceiling.
    - On `router_cellular`: if `target` is a hostname, resolves via the `SO_BINDTODEVICE` Lua helper first so hostname lookup cannot leak over non-cellular WAN; if an IP literal, checks family compatibility against `modem_cpu` (`address_family_unavailable` on mismatch).
    - Runs `/bin/ping` (or `/bin/ping6` for IPv6) with `-I "$DEV"` (when `router_cellular`), `-c <count> -W <timeout_sec> -w $(( (count - 1) + timeout_sec + 1 )) -q <resolved_ip_or_target>`.
    - Parses `<loss>% packet loss` and `min/avg/max = <min>/<avg>/<max> ms` (BusyBox `ping` filters Echo Replies by own PID). Passes reachability when `loss_pct < 100`; breaches threshold (`degraded`) when `loss_pct > max_loss_pct` or `max_latency_ms > 0 && avg_rtt_ms > max_latency_ms`.
  - **`tcp`**:
    - Inline `/usr/bin/lua` (`nixio` + `socket.gettime()`) wrapped in `/usr/bin/timeout <timeout_sec + 2>`.
    - On `router_cellular`: resolves hostname via the `SO_BINDTODEVICE` Lua helper within the shared `timeout_sec` budget (or validates literal IP family against `modem_cpu`), opens a non-blocking `stream` socket (`inet` / `inet6`), calls `sock:setsockopt("socket", "bindtodevice", DEV)`, initiates `sock:connect(ip, port)`, polls for writability with remaining `timeout_ms` via `nixio.poll({{fd=sock, events=nixio.poll_flags("out")}}, rem_ms)`, and verifies `sock:getopt("socket", "error") == 0`.
    - On `router_default`: resolves via `nixio.getaddrinfo` and connects without `SO_BINDTODEVICE`.

### 3. Aggregation, Hysteresis State Machine, Switch-Grace Anchoring & Coalesced Dispatch

- **Per-Probe Classification**:
  - `fail`: reachability/protocol check failed (`status_mismatch`, `timeout`, `dns`, `dns_truncated`, `dns_server_unavailable`, `address_family_unavailable`, `connect`, `tls`, `100%` ICMP loss, or `interface_down`).
  - `degraded`: reachability succeeded, but (`max_latency_ms > 0 && latency_ms > max_latency_ms`) OR (`type == "icmp" && loss_pct > max_loss_pct`).
  - `pass`: reachability succeeded and within all thresholds.
- **Round Classification (`any_pass` vs. strict `all_pass`)**:

  | Condition | `any_pass` Round Outcome | `all_pass` Round Outcome |
  | --- | --- | --- |
  | `interface_down` | `failed` (`interface_down`) | `failed` (`interface_down`) |
  | All probes `pass` | `healthy` (`none`) | `healthy` (`none`) |
  | `>= 1` `pass`, remaining `degraded`/`fail` | `healthy` (`none`) | If any `fail` → `failed`; else `degraded` |
  | `0` `pass`, `>= 1` `degraded`, `0` `fail` | `degraded` | `degraded` |
  | `0` `pass`, `>= 1` `degraded`, `>= 1` `fail` | `degraded` | `failed` |
  | All probes `fail` | `failed` | `failed` |

- **Deterministic `reason` Assignment**:
  - `healthy` → `"none"`.
  - `failed` → `"interface_down"` if interface down; else if all `fail` probes share one protocol type → `"http_failed"` / `"dns_failed"` / `"icmp_failed"` / `"tcp_failed"`; else → `"multi_failed"`.
  - `degraded` → if any `degraded` `icmp` probe breached `max_loss_pct` → `"packet_loss"`; else → `"high_latency"`.
- **Deterministic Round Metric Reductions**:
  - `passed_count`: number of probes with `state ∈ {pass, degraded}` (reachable probes).
  - `failed_count`: number of probes with `state == fail` (`passed_count + failed_count == len(probes)`).
  - `latency_ms`: **maximum** rounded integer `latency_ms` across all responding probes (`state ∈ {pass, degraded}`); `0` if no probe responded.
  - `packet_loss_pct`: **maximum** `loss_pct` across configured `icmp` probes (`100` on `interface_down` when >= 1 `icmp` probe is configured; `0` if no `icmp` probe is configured).
- **Complete Deterministic Hysteresis State Machine**:
  - Per-monitor runtime state: `status ∈ {unknown, online, degraded, offline}` (initial `unknown`), `baselineStatus ∈ {unknown, online, degraded, offline}` (initial `unknown`), `configEpoch uint64`, `consecutive_failures`, `consecutive_unhealthy`, `consecutive_degraded_recovery`, `consecutive_successes`, `last_emitted_at`, `grace_until`, `awaiting_bearer_for_grace`, `bearer_wait_until`, `last_slot`, `paused_reason ∈ {"", "router_unreachable", "telemetry_unavailable", "switching", "post_switch_grace"}`.
  - On each completed non-paused round:
    1. **`healthy`**: `consecutive_successes++`, `consecutive_failures = 0`, `consecutive_unhealthy = 0`, `consecutive_degraded_recovery = 0`.
       - If `status != "online"` and `consecutive_successes >= recover_threshold`: transition `prev -> online`; if `prev == "unknown"`, keep silent and set `baselineStatus = "online"`; else enqueue transition event (`emitted = true`).
    2. **`degraded`**: `consecutive_unhealthy++`, `consecutive_failures = 0`, `consecutive_successes = 0`.
       - If `status == "offline"`: `consecutive_degraded_recovery++`. If `consecutive_degraded_recovery >= recover_threshold`: transition `offline -> degraded`, reset `consecutive_degraded_recovery = 0`, enqueue transition event (`emitted = true`).
       - Else if `status != "degraded"` and `consecutive_unhealthy >= fail_threshold`: transition `status -> degraded`, enqueue transition event (`emitted = true`).
    3. **`failed`**: `consecutive_failures++`, `consecutive_unhealthy++`, `consecutive_successes = 0`, `consecutive_degraded_recovery = 0`.
       - If `status != "offline"` and `consecutive_failures >= fail_threshold`: transition `status -> offline`, set `last_emitted_at = now`, enqueue transition event (`emitted = true`).
       - Else if `status != "offline"` and `status != "degraded"` and `consecutive_unhealthy >= fail_threshold`: (mixed `failed`/`degraded` sequences such as `failed, degraded, failed` with `fail_threshold = 3`) transition `status -> degraded`, enqueue transition event (`emitted = true`).
    4. **Sustained-offline repeat check (runs after steps 1–3 on EVERY non-paused round, including non-recovering `healthy` or `degraded` rounds)**:
       - If `!emitted && status == "offline" && repeat_interval_sec > 0 && now.Sub(last_emitted_at) >= repeat_interval_sec`: update `last_emitted_at = now` and enqueue repeat event (`prev_status = "offline"`, `status = "offline"`, `isRepeat = true`).
- **Transport/Telemetry Isolation, First-Slot Seeding & Two-Phase Switch-Grace Anchoring**:
  - **First-sample slot seeding (`router_cellular`)**: On the first valid `META` received while `last_slot == 0`, initialize `last_slot = meta.Slot` immediately without resetting status or entering switch grace, letting that very first round evaluate normally (preventing stale-slot drop on fresh monitors or after Dashboard restart).
  - `ErrProbeTransport` / `ErrNoRouterEndpoint` → set `paused_reason = "router_unreachable"`; do NOT mutate `status` or any failure counters; emit zero events.
  - `META_ERR` or missing/invalid `META` on `router_cellular` → set `paused_reason = "telemetry_unavailable"`; do NOT mutate `status` or any failure counters; emit zero events.
  - On `SwitchLifecycleEvent{Phase: "started"}` or `Manager.activeSwitches > 0` / `Collector.IsSwitchReconnecting()` / `connector.Status().SwitchStatus.State == router.SwitchReconnecting`:
    - Discard any in-flight round result, bump `configEpoch++`, set `paused_reason = "switching"`, reset `status = "unknown"`, `baselineStatus = "unknown"`, zero all counters, clear `pendingEvent = nil`, clear `awaiting_bearer_for_grace = false`, **preserve `last_slot`**. (Switch/slot resets to `unknown` are silent.)
  - **Unified Two-Phase Post-Switch Helper (`router_cellular` only)**:
    - **Phase A (Bounded Bearer-IP Wait)**: entered when bearer is not yet ready (`up != true` or no IP) after a successful Dashboard switch (`ev.OK && !ev.BearerReady`) OR after an externally observed slot change, **regardless of whether `post_switch_grace_sec` is `0` or `> 0`** (`post_switch_grace_sec = 0` disables only Phase B stabilization, never waiting for initial dial-up IP). Sets `awaiting_bearer_for_grace = true`, `bearer_wait_until = now + SwitchReconnectGraceSeconds` (default `60s`), `paused_reason = "switching"`. Discards rounds while `now < bearer_wait_until`. Upon first `META` / `PollFast` (`"bearer_ready"`) / `LiveSnapshot` reporting `up == true` with IP on the current slot **strictly before `bearer_wait_until`**, clears `awaiting_bearer_for_grace` and enters Phase B. Upon expiry (`now >= bearer_wait_until`) across any path (`"bearer_ready"`, `LiveSnapshot`, `slot_changed`, or `META` round), clears `awaiting_bearer_for_grace` and `paused_reason = ""` (skipping Phase B even if IP arrived after expiry) so subsequent rounds evaluate immediately toward failover out of a broken APN.
    - **Phase B (Post-IP Stabilization Grace)**: entered upon timely bearer IP readiness (`ev.BearerReady == true` or pre-expiry Phase A transition). Bumps `configEpoch++` so any pre-readiness in-flight round started during Phase A is discarded on return. If `post_switch_grace_sec > 0`, anchors `grace_until = now + post_switch_grace_sec` and sets `paused_reason = "post_switch_grace"`; if `post_switch_grace_sec == 0`, sets `paused_reason = ""` and resumes probing immediately.
  - On `SwitchLifecycleEvent{Phase: "completed"}`:
    - Decrement `Manager.activeSwitches` (both `Superseded: true` and `Superseded: false`). When `Superseded: true`, clear any transient `paused_reason == "switching"` (`!awaitingBearerForGrace`) if `activeSwitches` reaches `0`, and return without erasing any surviving Phase A/B wait or resetting runtimes.
    - When `Superseded: false`: clear `paused_reason = ""`, bump `configEpoch++`, reset `status = "unknown"`, `baselineStatus = "unknown"`, zero counters, clear `pendingEvent = nil`, clear `awaiting_bearer_for_grace = false`.
    - Update `last_slot = ev.Slot` **only when `ev.OK && ev.Slot > 0`** (for `SetSlotType`, `ev.Slot` is observed `snap.CurrentSimSlot` or `0` on poll failure, never dormant target `2`; timed-out switches never overwrite `last_slot`).
    - For `router_default` OR when `!ev.OK` (switch timed out): `paused_reason` stays `""` (skipping Phase A and Phase B) so normal probing resumes immediately.
    - For `router_cellular` when `ev.OK`: if `ev.BearerReady` enter Phase B; else enter Phase A (and immediately promote if `LiveSnapshot` already shows the IP ready).
  - On externally observed slot change (`SwitchLifecycleEvent{Phase: "slot_changed"}` or valid `META` with `last_slot != 0 && meta.Slot != last_slot`, `router_cellular` ONLY — never pausing `router_default`):
    - If `slot_changed` arrives with `ev.Slot == last_slot` (`META` already observed the switch first), deduplicate without re-resetting counters/epoch (only promoting active unexpired Phase A -> Phase B if `ev.BearerReady`).
    - Otherwise update `last_slot = newSlot`, bump `configEpoch++`, reset `status = "unknown"`, `baselineStatus = "unknown"`, zero counters, clear `pendingEvent = nil`; discard the triggering `META` round, and enter Phase B if bearer ready else Phase A.
- **Coalesced Pending Slot, Config-Epoch Invalidation, Global Serialization & Package Wiring**:
  - **Rationale for global serialization**: Travel routers typically run 1–3 monitors and switch speed is explicitly not the primary metric; a single global dispatch worker (`Manager.dispatchLoop`) guarantees two monitors detecting the same Slot 1 outage cannot concurrently evaluate `cellular.active_slot eq 1` and race two `switch_sim` calls before the first switch's `"started"` event resets the second monitor.
  - **Coalescing rule (`pendingEvent *MonitorEvent`)**:
    - Every queued event tags the monitor's current `configEpoch`.
    - When enqueueing `ev` into `pendingEvent` under `Manager.mu`:
      - If `pendingEvent == nil`: set `ev.PrevStatus = "offline"` when `ev.isRepeat`, else `ev.PrevStatus = baselineStatus` (which reflects silent `unknown -> online` as `"online"`, popped in-flight dispatches as their committed `Status`, and resets as `"unknown"`), and store `pendingEvent = &ev`.
      - If `pendingEvent != nil`: if `ev.isRepeat`, refresh metrics while preserving `Status = "offline"` and `pendingEvent.PrevStatus` (never overwriting an earlier un-dispatched `online -> offline` edge); if `!ev.isRepeat`:
        - If `baselineStatus == "unknown" && ev.Status == "online"`: set `baselineStatus = "online"` and drop `pendingEvent = nil` (silent startup flap).
        - Else if `ev.Status == baselineStatus`: drop `pendingEvent = nil` (net no-op back to committed baseline).
        - Else replace `pendingEvent` with `ev` keeping `ev.PrevStatus = baselineStatus`.
  - **CRUD invalidation & runtime reset**: Disabling, re-enabling, editing, or deleting a monitor bumps `configEpoch++`, resets its runtime status/counters (`status = "unknown"`, all counters zeroed, `baselineStatus = "unknown"`), and clears `pendingEvent = nil` so a stale queued event can never fire and a post-edit recovery stays silent (`unknown -> online`) rather than emitting a spurious edge; on an enabled `router_cellular` edit (keeping `executor == "router_cellular"`), preserve any still-active `bearer_wait_until` / `grace_until` timer (and corresponding `paused_reason`) so editing a monitor shortly after a SIM switch does not drop active post-switch protection.
  - **Lock-free dispatch with commit-on-pop baseline & import-cycle-free wiring**:
    - Following the existing `webhooks.SetOnInboundTrigger` precedent, `monitors` owns `MonitorEvent` and `SetOnMonitorEvent(func(ctx context.Context, ev MonitorEvent))` wired in `main.go` to `ruleEngine.OnNetworkMonitor`; `rules` depends only on a narrow `MonitorLookup` interface (zero Go import cycle).
    - `Manager.dispatchLoop` pops the next pending event under `Manager.mu`, verifies `ev.Epoch == monitor.configEpoch && monitor.Enabled`, and (for `router_cellular`) verifies no active switch is underway and `ev.Slot == monitor.last_slot` (and matches `cellCollector.LiveSnapshot(5 * time.Second)` when available). **Immediately upon passing these checks — BEFORE releasing `Manager.mu` — set `monitor.baselineStatus = ev.Status`** so any subsequent transition on the same monitor while `onMonitorEvent` runs compares against the committed in-flight status (e.g., `online -> degraded` in flight followed by `degraded -> offline` queues `prev_status = "degraded"`, and `offline -> online` in flight followed by `online -> degraded -> offline` is never dropped). Then release `Manager.mu` and invoke `onMonitorEvent(ctx, ev)` (preventing deadlock when `switch_sim` → `SwitchDataSIMAndWait` synchronously fires `SwitchLifecycleListener("started")`, which cleanly resets `baselineStatus = "unknown"`).
- **Recommended L7 Failover Preset**:
  - Built-in UI preset **"WAN L7 Health (Recommended)"**: `name = "WAN Health"`, `rule_id = "wan_health"`, `executor = "router_cellular"`, `policy = "any_pass"`, `interval_sec = 10`, `fail_threshold = 3`, `recover_threshold = 2`, `post_switch_grace_sec = 15`, `repeat_interval_sec = 60`, probes: `HEAD https://cp.cloudflare.com/generate_204` (`[204]`, `5s`) + `HEAD http://connectivitycheck.gstatic.com/generate_204` (`[204]`, `5s`).
  - Companion rule pattern: `monitor.status eq "offline" and monitor.slot eq 1 and cellular.active_slot eq 1 and cellular.slot2.registered` → `switch_sim(slot_2)` + `webhook(alert)` (`stop_on_match = true`, `rate_limit = 2 / 300s`).
  - TCP L4 caution: under carrier L7 DPI blocking, `tcp` still passes `SYN-ACK`; therefore never pair `tcp` with `http` under `any_pass` for quota-exhaustion failover (under strict `all_pass`, `http` failure still classifies the round as `failed`).

### 4. Validation Bounds, SQLite Schema Migration (`user_version = 3`) & Reference Integrity

- **Explicit Validation Bounds & Defaults**:

  | Field | Allowed Range / Values | Default |
  | --- | --- | --- |
  | `name` | 1–128 trimmed chars, unique | — |
  | `rule_id` | `^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$`, 1–64 chars, unique | — |
  | `executor` | `router_cellular`, `router_default` | `router_cellular` |
  | `policy` | `any_pass`, `all_pass` | `any_pass` |
  | `interval_sec` | `5..300` | `10` |
  | `fail_threshold` | `1..20` | `3` |
  | `recover_threshold` | `1..20` | `2` |
  | `post_switch_grace_sec` | `0..180` | `15` |
  | `repeat_interval_sec` | `0` (disabled) or `interval_sec..86400` | `0` |
  | `probes` | `1..8` entries | — |
  | `*.max_latency_ms` | `0..60000` (`0` disabled) | `0` |
  | `http.method` | `GET`, `HEAD` | `HEAD` |
  | `http.expected_statuses` | `1..16` unique ints in `100..599` | `[200, 204]` |
  | `http.timeout_sec` | `1..15` | `5` |
  | `dns.record_type` | `A`, `AAAA` | `A` |
  | `dns.server` | `"carrier"` (`router_cellular` only) or IP literal | `"carrier"` |
  | `dns.transport` | `udp`, `tcp` | `udp` |
  | `dns.timeout_sec` | `1..10` | `3` |
  | `icmp.count` | `1..5` | `3` |
  | `icmp.timeout_sec` | `1..10` | `2` |
  | `icmp.max_loss_pct` | `0..99` | `99` |
  | `tcp.port` | `1..65535` | — |
  | `tcp.timeout_sec` | `1..10` | `3` |

- **SQLite Migration (`dashboard/internal/db/migrations.go`)**: Upgrade `user_version = 2 → 3` inside a transaction:
  ```sql
  CREATE TABLE IF NOT EXISTS network_monitors (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    rule_id TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1,
    config_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  ```
  Plus `addColumnIfMissing(tx, "automation_rules", "network_monitor_id", "TEXT NOT NULL DEFAULT ''")`.
- **Reference Integrity (`refMutationMu`)**:
  - Share `refMutationMu` in `main.go` across `credSvc`, `webhooksSvc`, `monitorsSvc`, and `ruleHandler`.
  - `Store.MonitorReferences()` scans all persisted rules returning:
    - `bindingRefs`: `map[monitorUUID][]Reference` (`kind = "trigger"`, `trigger_source = "network_monitor"`, `network_monitor_id != ""`).
    - `exprRefs`: `map[monitorRuleID][]Reference` extracted from AST comparison nodes on `monitor.rule_id` (both forward `monitor.rule_id eq "x"` / `in {"x" "y"}` and reversed `"x" eq monitor.rule_id`), with a multi-token lexical fallback `dsl.ExtractMonitorRuleIDLiteralsLexical(expr)` when a persisted expression fails parsing (handling forward/reversed comparisons, optional parentheses around operands, `eq`/`==`/`ne`/`!=` string literals, and `in`/`not in` `{ ... }` multi-item string sets).
  - `monitorsSvc.Delete(id)` rejects with `409 Conflict` if `bindingRefs[id]` or `exprRefs[cur.RuleID]` is non-empty.
  - `monitorsSvc.Update(id, ...)` rejects mutating `rule_id` with `409 Conflict` if `exprRefs[cur.RuleID]` is non-empty (UUID-only bindings allow renaming `rule_id`).

### 5. Wirefilter DSL Registry Parity & Rule Engine Integration

- **DSL Constants (`dashboard/internal/rules/dsl/ast.go`)**: Add `TriggerSourceNetworkMonitor = "network_monitor"`.
- **Authoritative Constraints (`dashboard/internal/rules/dsl/schema.go` & `dashboard/web/src/lib/rule-field-constraints.json`)**:
  - Register all 12 static `monitor.*` fields with `Category: "network_monitor"`:
    - `monitor.rule_id` (`String`; `eq`, `ne`, `in`, `!in`; `AllowTransforms: false`)
    - `monitor.name` (`String`; `eq`, `ne`, `contains`, `!contains`, `in`, `!in`; `AllowTransforms: false`)
    - `monitor.status` (`String`; `eq`, `ne`, `in`, `!in`; `AllowTransforms: false`; enum `["online", "degraded", "offline"]`)
    - `monitor.prev_status` (`String`; `eq`, `ne`, `in`, `!in`; `AllowTransforms: false`; enum `["unknown", "online", "degraded", "offline"]`)
    - `monitor.reason` (`String`; `eq`, `ne`, `in`, `!in`; `AllowTransforms: false`; enum `["none", "interface_down", "http_failed", "dns_failed", "icmp_failed", "tcp_failed", "high_latency", "packet_loss", "multi_failed"]`)
    - `monitor.slot` (`Int`; `eq`; `AllowTransforms: false`; enum `[1, 2]`; runtime value `0` when slot is unavailable so `eq 1`/`eq 2` never false-matches)
    - `monitor.interface` (`String`; `eq`, `ne`, `in`, `!in`; `AllowTransforms: false`; `""` for `router_default`)
    - `monitor.consecutive_failures`, `monitor.failed_count`, `monitor.passed_count`, `monitor.latency_ms`, `monitor.packet_loss_pct` (`Int`; `gt`, `ge`, `lt`, `le`, `eq`, `ne`; `AllowTransforms: false`)
  - Context scoping in `parser.go`: allow `Category == "network_monitor"` strictly when `Kind == KindTrigger && TriggerSource == TriggerSourceNetworkMonitor`; forbid in `inbound_sms`, `inbound_webhook`, and `schedule`.
  - Existing `TestFieldConstraintsParityWithFrontend` enforces 1-to-1 JSON parity between `schema.go` and `rule-field-constraints.json`, and TypeScript's `StaticFieldName` enforces compile-time coverage in `rules.ts`.
- **Engine, Templates, ShellRunner, DryRun, Audit**:
  - Add `TriggerTypeNetworkMonitor = "network_monitor"` in `store.go` and `Engine.OnNetworkMonitor(ctx, ev)` evaluating matching enabled rules (`network_monitor_id == "" || network_monitor_id == ev.MonitorID`) in priority order with `stop_on_match` and `rate_limit`.
  - Add `Monitor*` fields to `dsl.EvalContext`, `rules.EventValues`, `rules.DryRunRequest` (`MonitorSample`), `template.go` (`{{monitor.*}}` + default webhook JSON event `"network_monitor_event"`), and `shellrunner.go` (`MONITOR_*` vars + `AUTOMATION_EVENT_JSON` `"monitor"` object).
  - Reject `send_sms` with `slot_mode = "same_as_incoming"` in `network_monitor` rules (`400 Bad Request`).
  - Audit Log records `trigger_type = "network_monitor"`, `trigger_ref = "<monitor_rule_id>:<event_id>"`, sharing `execution_id` across all actions of one rule match.

### 6. REST API, Overview Counts, SSE, and UI Integration

- **REST endpoints** (all under protected `/api/`, mutating endpoints enforcing `Content-Type: application/json`):
  - `GET /api/automation/monitors` → `{ "monitors": [MonitorView...] }` (config + live runtime snapshot + referencing rules)
  - `POST /api/automation/monitors` → create monitor (`201`), reloads scheduler
  - `PUT /api/automation/monitors/{id}` → update monitor (`200`, `409` on referenced `rule_id` change), reloads scheduler
  - `POST /api/automation/monitors/{id}/duplicate` → accepts `{"name": "...", "rule_id": "..."}` (validates syntax & uniqueness; `201`, `400`, or `409`), reloads scheduler
  - `DELETE /api/automation/monitors/{id}` → delete (`200`, `409` if referenced), stops scheduler goroutine
  - `POST /api/automation/monitors/{id}/test` and `POST /api/automation/monitors/test` → non-mutating single-round test execution (`200`)
  - `GET /api/automation/overview` → add `"monitors": { "total", "enabled", "online", "degraded", "offline", "unknown", "paused" }` where every enabled monitor is placed in exactly one live bucket (`paused` when `paused_reason != ""`, otherwise its `status` bucket `online`/`degraded`/`offline`/`unknown`, guaranteeing `enabled == online + degraded + offline + unknown + paused`).
- **SSE (`internal/events`, `web/src/lib/sse.ts`)**:
  - Broadcast `"monitor.updated"` whenever a monitor completes a round, changes status/paused state, or is added/updated/deleted.
  - Register `"monitor.updated"` in `dashboard/web/src/lib/sse.ts` `eventTypes` so `App.tsx` propagates live monitor refreshes to `/automation/monitors` and `/automation` Overview without page reload.
- **Frontend Modules (`dashboard/web/src/`)**:
  - `lib/format.ts`: add `network_monitor: "Network Monitor"` to `TRIGGER_TYPE_LABELS` and humanizers for monitor status/paused/reason tokens.
  - `lib/rules.ts`: add `"network_monitor"` to `TriggerSource` and `"Network Monitor"` to `FieldCategory` (matching existing display-label categories `"SMS"`, `"Inbound Webhook"`, `"Cellular"`, `"Router HTTP Probe"`, `"Device HTTP Probe"`), update `getAvailableFieldsForContext` and `resolveFieldInContext` so `monitor.*` fields are strictly filtered to `kind === "trigger" && triggerSource === "network_monitor"`, add `network_monitor_id` to `AutomationRule`, add `"monitor"` field prefix to `FIELD_PREFIX_RE` / `tokenizeExpression` / cursor-aware operator filtering, and add `monitor.*` entries to `RULE_FIELDS`, `STATIC_FIELD_ORDER`, `STATIC_FIELD_UI_META`, Quick Picks, and `makeDefaultExpressionForContext` / `makeDefaultDNFForContext`.
  - `components/AutomationLayout.tsx` & `App.tsx`: add **Monitors** (`/automation/monitors`) tab/route and primary **Automation** nav active highlight.
  - `pages/AutomationOverviewPage.tsx`: add Monitor health summary card displaying `total`, `enabled`, `online`, `degraded`, `offline`, `unknown`, and `paused`.
  - `lib/monitors.ts` & `pages/AutomationMonitorsPage.tsx`: full CRUD, built-in **"WAN L7 Health (Recommended)"** preset, inline TCP L4-only caution notice, non-blocking stock `cellular.failover_enabled` conflict banner, live per-probe diagnostics, referencing rules, Duplicate (`name` + `rule_id` modal), and non-mutating Test.
  - `components/rules/{RuleEditor,ExpressionEditor}.tsx`, `pages/RulesPage.tsx`, `pages/AutomationAuditPage.tsx`: add `network_monitor` trigger source, optional Monitor dropdown selector, `network_monitor_id` preservation in `saveRule` / `openEditRule` / `toggleRuleEnabled`, Visual Builder `monitor.*` rows + dynamic Monitor `rule_id`/`name` presets, Dry-Run `monitor_sample` inputs, `{{monitor.*}}` / `$MONITOR_*` hints, and `network_monitor` audit filter.

## Risks / Trade-offs

- **[Router SSH connection required for Dashboard-driven failover]** → Works reliably whenever Dashboard has an out-of-band/LAN path to Mudi 7 (e.g., LAN IP `192.168.42.1`). If Dashboard reaches Mudi 7 exclusively over cellular WAN/Tailscale, a total cellular outage disconnects SSH (`router_unreachable`) and prevents remote SIM switching. Mitigation: document topology requirement clearly in UI and `dashboard/README.md`, and isolate `router_unreachable` from cellular failure counters.
- **[Race with stock GL.iNet `NOD` / `kmwan`]** → Stock `enable_switch = true` may trigger vendor failover in parallel with custom rules, and even with `enable_switch = false`, stock `NOD` may run `cm_dial_restore` on total packet loss. Mitigation: surface a non-blocking warning banner when `cellular.failover_enabled = true`, pause/reset cleanly on `reconnecting_after_switch` and external slot switches, and document `kmwan`/`network_check.json` behavior in `docs/sim-switching.md` without modifying router files.
- **[Frequent sub-minute SSH polling load on Mudi 7]** → Mitigation: enforce `interval_sec >= 5`, run all `1..8` probes of a monitor concurrently inside one SSH session, create zero router files, bound every probe with `/usr/bin/timeout`, and skip overlapping ticks per monitor.
- **[IPv6-only PDN and concurrent multi-WAN hardware verification gap]** → Mitigation: explicitly mark IPv6-only cellular probing and multi-WAN egress isolation in `tasks.md` for live verification when an IPv6 PDN / multi-WAN setup is available, and cover IPv6/multi-WAN script generation and parser paths thoroughly with unit tests.
- **[Stale events across slow `switch_sim` or concurrent monitors]** → Mitigation: size-1 latest-pending slot per monitor + global cross-monitor dispatch serialization + pre-dispatch stale-slot check + clearing pending events on switch start / slot change.

## Migration Plan

1. SQLite migration in `dashboard/internal/db/migrations.go` automatically upgrades `user_version = 2` → `3` on startup (`CREATE TABLE network_monitors` + `ALTER TABLE automation_rules ADD COLUMN network_monitor_id`), preserving all existing rules, webhooks, credentials, SMS, and audit logs.
2. Existing rules remain untouched (`network_monitor_id = ""`); zero files are modified on Mudi 7, so rollback is simply reverting the container image (while retaining the additive schema or restoring a pre-upgrade DB backup).
