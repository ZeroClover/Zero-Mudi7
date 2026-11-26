# router-multipath-connector Specification

## Purpose

Maintains resilient, priority-ordered multi-path SSH connectivity from the Home Lab container to the Mudi 7 router with automatic failover and non-blocking failback, adaptive polling, serialized modem bus scheduling, and optional multi-URL inbound SMS webhook wakeup.

## Requirements

### Requirement: Priority-Ordered Multi-Path Router Connection Pool
The system SHALL allow configuring connectivity to the Mudi 7 router by selecting one or more `ssh` credentials from the Credential Vault (such as LAN IP, Tailscale IP, and public WAN/DDNS endpoints) whose `shell` is `sh` or `bash` (rejecting unsupported router shells and warning if pool entries differ between `sh` and `bash`), ordering them by user-tunable priority, toggling individual paths enabled or disabled, and periodically probing enabled standby paths so every enabled path displays current health status and round-trip latency (`RTT`, or `unprobed` before initial check) alongside the active path indicator.

#### Scenario: Reordering multi-path priority promotes preferred reachable path
- **WHEN** the administrator reorders an enabled, reachable `ssh` credential above the currently active path in the router multi-path configuration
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
The system SHALL manage a rotatable Bearer token for `POST /api/webhooks/router/sms` that triggers an immediate incremental SMS spool synchronization, and SHALL inspect `/rom/etc/forward`, `/etc/forward`, `/etc/forward.pre-mudi-dashboard`, and `/etc/mudi7-dashboard-hook.sh` over SSH to classify the target router as `stock`, `modified`, or `ineligible`. For `stock` routers (matching either the expected stock or `sms-email-forward-format` baseline), the system SHALL allow deploying the optional detached POSIX `sh` router hook script (`RECEIVED` events only, stdio redirected to `/dev/null`, ordered short-timeout callback URLs) over SSH; for `modified` routers, the system SHALL allow updating the hook script or surgically restoring `/etc/forward` to its exact pre-hook baseline; for `ineligible` routers (e.g., firmware updates, different devices, or unrecognized edits), the system SHALL display the status without showing any deployment or restoration action buttons and SHALL refuse mutating requests.

#### Scenario: Inbound webhook triggers immediate spool sync
- **WHEN** the router hook sends a valid Bearer-authenticated request to `POST /api/webhooks/router/sms` via any reachable callback URL upon receiving an SMS
- **THEN** the system returns HTTP `200` and triggers an immediate incremental SMS spool synchronization within 1 second

#### Scenario: SMS delivery and `smsd` remain unblocked when all callback URLs are unreachable
- **WHEN** all configured inbound webhook URLs are unreachable from the router when a new SMS arrives
- **THEN** the detached router hook exits without holding `smsd` file descriptors open or blocking `/etc/forward`, and the container's active multi-path SSH spool syncer ingests the SMS on its next scheduled sync cycle
