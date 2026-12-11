# SIM Switching & DSDS Reference

Operational reference for inspecting dual-SIM state and switching active data slots on the GL-E5800. Always query live device state before switching.

## Live Inspection (Read-Only)

```sh
# Modem capabilities (standby_type, sim_slot_num, slot_support_esim) and active slot
ubus call cellular.modem info '{}'
ubus call cellular.modem status '{}'

# Per-SIM registration, carrier, signal, and friendly name
ubus call cellular.sim status '{"bus":"cpu"}'

# Connection manager state per slot (7 = active dial, 8 = standby)
ubus call cellular.cm cm_get_status '{"bus":"cpu","slot":1}'
ubus call cellular.cm cm_get_status '{"bus":"cpu","slot":2}'

# Failover switch settings and slot priority
ubus call cellular.modem get_slot_priority_config '{"bus":"cpu"}'
ubus call cellular.modem get_all_config '{"bus":"cpu"}'
```

Interpreting live output:
- `standby_type: 1` indicates **DSDS (Dual SIM Dual Standby)**: both slots remain registered simultaneously for SMS and signal monitoring, while one slot holds the active data bearer (`modem_cpu` / `rmnet_data*`). `standby_type: 0` indicates single standby.
- `type: 0` denotes physical SIM; `type: 1` denotes eSIM (supported on slots listed in `slot_support_esim`).

## Switching SIM Slots

Use `cellular.modem set_feature_config` to deep-merge only `failover.current_sim` into `/etc/config/cellular/slot_map.json`. This works identically whether automatic failover (`enable_switch`) is enabled or disabled, keeps the stock GL.iNet WebUI in sync, and leaves `enable_switch`, `esim2_enable`, `slot_type`, and timing settings untouched.

1. Read the bus-level `location_id` (the key under `slot_feature` starting with `bcpu_` that contains `"failover"`, e.g. `bcpu_p0133_v2c7c`) from `cellular.modem get_all_config`:

```sh
ubus call cellular.modem get_all_config '{"bus":"cpu"}'
# Redacted excerpt showing where location_id appears:
# {
#   "slot_feature": {
#     "s1_bcpu_p0133_v2c7c": { "network_mode": "NR5G", ... },
#     "s2_bcpu_p0133_v2c7c": { "network_mode": "NR5G", ... },
#     "bcpu_p0133_v2c7c": { "failover": { "enable_switch": false, "current_sim": 1, ... } }
#   }
# }
```

2. Switch the active data slot (replace `<location_id>` with the key from step 1, and `<slot>` with `1` or `2`):

```sh
ubus call cellular.modem set_feature_config '{"location_id":"<location_id>","bus":"cpu","data":{"failover":{"current_sim":<slot>}}}'
```

Adjust preferred slot order or toggle automatic failover if needed:

```sh
# Adjust failover priority order
ubus call cellular.modem set_slot_priority_config '{"bus":"cpu","slot_priority":[1,2]}'

# Disable automatic failover without changing the active slot or eSIM mode
# First read current esim2_enable from get_slot_failover_config and pass the same boolean (false or true),
# because modem.set_slot_failover_config resets omitted esim2_enable to false in libcm_modem.so.
ubus call gl-session call '{"module":"modem","func":"set_slot_failover_config","params":{"bus":"cpu","enable_switch":false,"esim2_enable":<current_bool>}}'
```

## Reconnecting Active Data Session (Same Slot)

On firmware `4.10.4` (`libcmcm.so`), carrier quota exhaustion can leave the 3GPP PDU session and `rmnet_data*` interface connected (`cm_get_status = 7`, `phase = 7 CONNECTED`) while L7 traffic is blocked. After activating a top-up plan (such as sending `BAYDATA`), re-dialing the QMAP/3GPP PDU session on the active slot tears down and re-establishes the session (observed modem dial duration `last_dial_elapsed_sec: 4` seconds, excluding upstream SMS delivery and carrier policy activation delay) without switching SIM slots or toggling airplane mode (`AT+CFUN`):

```sh
# 1. Inspect runtime dial state (read-only)
ubus call cellular.cm cm_get_dial_runtime_status '{"bus":"cpu","slot":<active_slot>}'

# 2. Disconnect active slot (sets source=0 USER MANUAL and tears down QMAP PDU session)
ubus call gl-session call '{"module":"modem","func":"disconnect","params":{"bus":"cpu","slot":<active_slot>}}'

# 3. Poll until phase == 0 (IDLE), then reconnect the same slot
ubus call gl-session call '{"module":"modem","func":"set_connect","params":{"bus":"cpu","slot":<active_slot>}}'
```

Firmware `4.10.4` details (read-only observations and expected transition invariants):
- Verified in `libcmcm.so`: `cellular.cm cm_dial_restore` is a no-op when `phase == 7` (`current bus cpu slot X is connected, stop restore dialing`), and `ifdown/ifup modem_cpu` alone does not tear down the baseband QMAP session.
- Verified read-only in steady state via `cm_get_dial_runtime_status`: `exists: true`, `phase: 7` (`CONNECTED`) or `0` (`IDLE`), `active_req_type: 0` (`NONE`), and constant per-session `epoch` and `dial_start_sec` values (expected to advance on a new dial; confirm on the first live reconnect).
- `modem.disconnect` leaves the slot manually disconnected until `modem.set_connect` runs; automated scripts must guard `modem.set_connect` with a signal-safe `EXIT` trap and serialize against concurrent SIM slot / slot-type changes (`409 Conflict` while a data reconnect is in flight).

## Caveats

- Switching disconnects the active cellular data session and re-dials on the target slot.
- Inspect `failover.enable_switch` and `slot_priority` in live config first: when automatic failover is enabled, a subsequent link failure can switch back to the higher-priority slot.
- **Dashboard Network Monitors vs. Stock `NOD` / `kmwan`**: Stock GL.iNet failover (`cellular.failover` / `NOD` / `/etc/config/kmwan` / `/etc/config/cellular/network_check.json`) runs independently inside router firmware when `enable_switch` is `true`, and `NOD` may run `cm_dial_restore` on total cellular packet loss even when `enable_switch` is `false`. The Dashboard intentionally leaves stock firmware configs untouched: if you drive failover via Dashboard Network Monitors (`router_cellular` `SO_BINDTODEVICE` on dynamic `rmnet_data*` interfaces + `network_monitor` rules), inspect or disable stock `enable_switch` explicitly on `/`, and ensure Dashboard reaches Mudi 7 over LAN/out-of-band SSH (not exclusively over cellular WAN) so a carrier outage does not drop SSH (`router_unreachable`) before switching.
- `cellular.modem set_feature_config` returns `{"ok": true, "changed": false}` as a no-op when `/etc/config/cellular/slot_map.json` already has `failover.current_sim == <slot>` (for example, on a same-slot request or while an earlier switch to `<slot>` is still dialing). Normal firmware transitions keep `slot_map.json` and `current_sim_slot` synchronized via `_switch_sim_slot`.
- `cellular.failover switch_event` (`MANUAL_SWITCH`) only works while `enable_switch` is `true`; when `enable_switch` is `false`, `cellular.failover` stops its event queue and returns exit code `0` with `{"error": "failed to push event"}`.
- Calling `gl-session` `modem.set_slot_failover_config` without `esim2_enable` resets `esim2_enable` to `false` in `libcm_modem.so`; always pass the current `esim2_enable` value when toggling failover, and prefer `cellular.modem set_feature_config` for slot switching.
- `AT+QUIMSLOT` is not used on this DSDS multi-sub modem (`-U 1` / `-U 2`); use `cellular.modem set_feature_config` instead.
