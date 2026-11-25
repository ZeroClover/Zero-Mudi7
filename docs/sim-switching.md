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

Manual slot switching is handled by `cellular.failover` (`libcmfailover.so`):

```sh
# Switch active data session to SIM 1
ubus call cellular.failover switch_event '{"event":"MANUAL_SWITCH","slot":1,"bus":"cpu"}'

# Switch active data session to SIM 2
ubus call cellular.failover switch_event '{"event":"MANUAL_SWITCH","slot":2,"bus":"cpu"}'
```

Adjust preferred slot order if needed:

```sh
ubus call cellular.modem set_slot_priority_config '{"bus":"cpu","slot_priority":[1,2]}'
```

## Caveats

- Switching disconnects the active cellular data session and re-dials on the target slot.
- Inspect `failover.enable_switch` and `slot_priority` in live config first: when automatic failover is enabled, a subsequent link failure can switch back to the higher-priority slot.
- `AT+QUIMSLOT` is not used on this DSDS multi-sub modem (`-U 1` / `-U 2`); use `cellular.failover` instead.
