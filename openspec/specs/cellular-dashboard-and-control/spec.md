# cellular-dashboard-and-control Specification

## Purpose

Displays dual-SIM DSDS state, built-in eSIM read-only metadata and slot-type mode, subscriber and traffic metrics, cellular network/QoS parameters, and serving/aggregated cell-tower telemetry for the Mudi 7, and enables manual SIM slot switching even when Failover is active.

## Requirements

### Requirement: Dual-SIM DSDS and Subscriber Information Display
The system SHALL display real-time status for both `Slot 1` and `Slot 2` under DSDS (`standby_type`), showing for each slot its active data vs. standby role, physical SIM vs. built-in eSIM mode, SIM friendly name, carrier/PLMN (`MCC`-`MNC`), registration state, `MSISDN`, `ICCID`, `IMSI`, `IMEI`, per-slot cumulative traffic bytes, and live cellular WAN upload/download speed.

#### Scenario: Both physical SIMs registered under DSDS
- **WHEN** `Slot 2` holds the active cellular data session (`cm_get_status = 7`) and `Slot 1` is registered in DSDS standby (`cm_get_status = 8`)
- **THEN** the dashboard renders `Slot 2` as the Active Data SIM with live WAN throughput and IP session details and renders `Slot 1` as Standby Registered with its own carrier, signal, and cumulative traffic metrics

### Requirement: Built-In eSIM Read-Only Status and Slot Mode Toggle
The system SHALL display built-in eSIM support and current slot mode (`Physical SIM` vs. `eSIM`) on the eSIM-capable slot (`Slot 2`); when `Slot 2` operates in `eSIM` mode, the system SHALL display read-only eUICC information (`EID`, read-only installed/seed profile names, ICCIDs, and enabled status, plus available eUICC memory when reported by the router LPA), SHALL allow toggling `Slot 2` between `Physical SIM` (`type = 0`) and `Built-In eSIM` (`type = 1`) after explicit user confirmation, and SHALL NOT expose eSIM profile download, installation, editing, or deletion controls.

#### Scenario: Switch standby Slot 2 between Physical SIM and Built-In eSIM while Slot 1 carries data
- **WHEN** `Slot 1` carries the active data session (`cm_get_status = 7`) and the user confirms toggling standby `Slot 2` from `Physical SIM` (`type = 0`) to `Built-In eSIM` (`type = 1`)
- **THEN** the system invokes the slot-type switch for `Slot 2`, marks completion as soon as failover configuration confirms `Slot 2` `type = 1` without requiring `Slot 2` to become the active data bearer, and refreshes `Slot 2` read-only eSIM metadata

#### Scenario: Slot 2 operating in Built-In eSIM mode displays read-only profiles
- **WHEN** `Slot 2` is configured with `type = 1` (`esim2_enable = true`)
- **THEN** the dashboard displays the eUICC `EID`, read-only installed profile list, and available eUICC memory (or `Unavailable` if unreported by the router LPA) without offering profile add/edit/delete actions

### Requirement: Network Session and Carrier QoS Telemetry Display
The system SHALL display the active data session's Radio Access Technology (`NR5G-SA`, `NR5G-NSA`, `LTE`), duplex mode (`TDD`/`FDD`), active `APN`, L3 network device (e.g., `rmnet_data1`), IPv4/IPv6 addresses, gateways, DNS servers, session uptime, and RAT-appropriate carrier QoS parameters (`5QI`, `QFI`, and decoded `Session-AMBR` on `NR5G-SA`; `QCI` and `APN-AMBR` on `LTE` / `NR5G-NSA`).

#### Scenario: Active 5G SA session displays decoded 5QI, QFI, and Session-AMBR
- **WHEN** the active data SIM slot is connected on `NR5G-SA` and `AT+QNWCFG` returns `nr5g_qos` (`qfi = 1, 5qi = 8`) and `nr5g_ambr` (`unit = 6, val = 4000`)
- **THEN** the dashboard displays `RAT = NR5G-SA`, `QFI = 1`, `5QI = 8`, and decoded downlink/uplink `Session-AMBR = 4000 Mbps`

#### Scenario: Active LTE or 5G NSA session labels AMBR as APN-AMBR
- **WHEN** the active data SIM slot is connected on `LTE` or `NR5G-NSA` and `AT+QNWCFG` returns `lte_qos` and `lte_ambr`
- **THEN** the dashboard displays the `QCI` value and labels the bandwidth limit as `APN-AMBR` rather than 5G `Session-AMBR`

### Requirement: Serving Cell and Multi-Carrier Aggregation Display
The system SHALL display serving cell and all aggregated component carriers (`PCC` and `SCC` entries) for registered SIM slots—including operating band, channel bandwidth, `ARFCN`/`EARFCN`, `PCI`, `TAC`, full `Cell ID` (`NCI`/`ECI`) with derived LTE `eNB ID` + sector ID (fixed 20/8-bit split) or 5G NR `gNB ID` + cell ID (using a configurable `22..32` bit split, defaulting to 24 bits and labeled in the UI), and radio signal metrics (`RSRP`, `RSRQ`, `SINR`, `RSSI`) with recent time-series history—and SHALL render firmware sentinel values (`-32768`) as `N/A`.

#### Scenario: Three-carrier 5G SA aggregation with sentinel values on secondary carriers
- **WHEN** `cellular.network cell_info` reports `ca = 0` (`n41`, `60 MHz`, `sinr = 18`, `rssi = -32768`) and secondary carriers `ca = 1` (`n28`, `30 MHz`, `sinr = -32768`) and `ca = 2` (`n41`, `100 MHz`, `sinr = -32768`)
- **THEN** the dashboard displays `PCC` (`n41 60 MHz`) and both `SCC` legs (`n28 30 MHz`, `n41 100 MHz`) with total aggregated bandwidth (`190 MHz`) and renders every `-32768` metric field as `N/A`

### Requirement: Manual Data SIM Slot Switching Under Failover Mode
The system SHALL display current Failover configuration (`enable_switch` and `slot_priority`), warn the user before switching if the target slot is unregistered or missing a SIM, and allow manually switching the active data session between `Slot 1` and `Slot 2` regardless of whether automatic Failover (`enable_switch`) is enabled or disabled—deep-merging only `data.failover.current_sim` via `cellular.modem set_feature_config` (using the dynamically discovered modem `location_id`, preserving `enable_switch`, `esim2_enable`, `slot_type`, and timing settings, because `cellular.failover switch_event` `MANUAL_SWITCH` rejects requests with `failed to push event` whenever `enable_switch = false`)—with an option to simultaneously update `slot_priority` to make the target slot primary, gated by explicit user confirmation in the UI.

#### Scenario: Manual switch to standby SIM while Failover is enabled without changing priority
- **WHEN** automatic Failover is enabled (`enable_switch = true`) with `slot_priority = [2, 1]` on active `Slot 2`, and the user confirms switching to registered `Slot 1` without pinning priority
- **THEN** the system dispatches `cellular.modem set_feature_config` updating only `failover.current_sim = 1`, displays live dial transition states until `Slot 1` becomes active (`cm_get_status = 7`), and preserves `enable_switch = true`, `slot_priority = [2, 1]`, and existing `esim2_enable` / `slot_type` settings

#### Scenario: Manual switch to standby SIM while Failover is disabled
- **WHEN** automatic Failover is disabled (`enable_switch = false`) on active `Slot 2`, and the user confirms switching to registered `Slot 1`
- **THEN** the system dispatches `cellular.modem set_feature_config` updating only `failover.current_sim = 1`, displays live dial transition states until `Slot 1` becomes active (`cm_get_status = 7`), and preserves `enable_switch = false` and existing `esim2_enable` / `slot_type` settings

#### Scenario: Manual switch with priority pinning updates primary slot order
- **WHEN** automatic Failover is enabled with `slot_priority = [2, 1]` and the user confirms switching to `Slot 1` with priority pinning selected
- **THEN** the system updates `slot_priority` to `[1, 2]`, dispatches `cellular.modem set_feature_config` (`failover.current_sim = 1`) if not already switched by priority update, and verifies `Slot 1` becomes the active data slot

### Requirement: Active-Slot Cellular Data Session Reconnect
The system SHALL allow manually reconnecting the active cellular 3GPP/QMAP PDU data session on the active SIM slot (`POST /api/cellular/reconnect` and a confirmation-gated **Reconnect Data Session** control on the active SIM card of `/`) without switching SIM slots, modifying `slot_map.json` failover configuration, or detaching radio registration (`AT+CFUN`). When an optional `slot` is provided and does not match the router's live `current_sim_slot`, or when another SIM switch or data reconnect is already in progress, the system SHALL reject the request with HTTP `409 Conflict` without mutating router state; likewise, while a data reconnect or its bounded post-dispatch helper lifetime guard (`40s` default, cleared immediately on confirmed recovery and retained after an early grace-window timeout) is active, concurrent `POST /api/cellular/switch-sim`, `POST /api/cellular/reconnect`, and `POST /api/cellular/slot-type` requests SHALL be rejected atomically with HTTP `409 Conflict` and Network Monitors SHALL remain paused until expiry. When confirmed on the active slot, the system SHALL dispatch a detached POSIX/BusyBox `ash` router-side atomic `modem.disconnect` → wait `cm_get_dial_runtime_status` `phase == 0` (`IDLE`) → signal-safe `EXIT`-trap-guaranteed unconditional `modem.set_connect` sequence, enter the connector reconnect grace window (`kind = "reconnect_data"`) before releasing the modem mutex, require positive parsed session-transition telemetry with explicit JSON field presence (`epoch`/`dial_start_sec` change, interface `uptime` reset, or disconnected/down phase — never an SSH error, unparsed section, or partial JSON omitting fields, and rejecting unchanged pre-disconnect `(epoch, dial_start_sec)` or empty IP entries lacking a non-empty `address`) before confirming `cm_get_status = 7` with an assigned IPv4/IPv6 address, clear cached QoS and bump `bearerEpoch` so `PollSlowQoS` refreshes `5QI`/`QCI`/`AMBR` on the new session, emit `SwitchLifecycleEvent` notifications so Network Monitors pause and anchor `post_switch_grace_sec`, and record a `manual_control` audit entry (`action_type = "reconnect_data"`).

#### Scenario: Confirm active-slot data session reconnect refreshes PDU session without switching SIMs
- **WHEN** `Slot 2` holds the active cellular data session and the user confirms **Reconnect Data Session** on `Slot 2`
- **THEN** `POST /api/cellular/reconnect` returns HTTP `202 Accepted`, the router tears down and re-dials the QMAP PDU session on `Slot 2` without touching `Slot 1` or `failover.current_sim`, the grace window waits for a fresh session transition and L3 IP readiness, cached QoS is refreshed on the new session, and a `manual_control` `reconnect_data` audit entry is recorded

#### Scenario: Reconnect targeting an inactive SIM slot rejected without disrupting active data
- **WHEN** `Slot 2` holds active data and a caller submits `POST /api/cellular/reconnect` with `{"slot": 1, "confirmed": true}`
- **THEN** the system returns HTTP `409 Conflict` without disconnecting `Slot 2`
