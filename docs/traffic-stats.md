# Built-in Traffic Statistics Reference

Query interfaces for built-in traffic counters on the GL-E5800. Inspect live device configuration and outputs to confirm which collectors are enabled on the target router.

## 1. Per-SIM Cellular Counters (`cellular.collect`)

Maintained by `libcmcollect.so` using the modem's configured `traffic_stat_method` (check `ubus call cellular.modem get_modem_info '{"bus":"cpu"}'`).

```sh
# Cumulative bytes per slot and SIM type (0 = physical SIM, 1 = eSIM)
ubus call cellular.collect get_traffic '{"bus":"cpu"}'

# Inspect quota/flash-sync configuration
cat /etc/config/traffic.json
```

Backing files:
- RAM (live): `/tmp/gl_modem_traffic/cpu/total_sim1`, `total_sim2`, `total_5g`
- Flash (persisted): `/etc/gl_modem_traffic/cpu/total_sim1`, `total_sim2`, `total_5g`
- Rollback log: `/etc/gl_modem_traffic/cpu/anomaly.log`
- Reset via `ubus`: `cellular.collect clean_traffic` (Web RPC: `modem` `get_traffic_config` / `set_traffic_config`)

For separate TX / RX bytes in the current modem session:

```sh
gl_modem -B cpu -U <slot> AT "AT+QGDNRCNT?"   # 5G: +QGDNRCNT: <tx_bytes>,<rx_bytes>
gl_modem -B cpu -U <slot> AT "AT+QGDCNT?"     # 4G: +QGDCNT: <tx_bytes>,<rx_bytes>
```

## 2. Real-Time WAN Speed & Per-Client Totals (`gl-clients`)

```sh
# Current WAN RX/TX bytes per second
ubus call gl-clients get_wan_speed '{}'

# Per-client total_rx, total_tx, live rx/tx, and recent rate samples
ubus call gl-clients list '{}'
```

## 3. Kernel Interface Counters (Current Session)

Resolve the active L3 cellular interface first instead of assuming a device name:

```sh
ubus call network.interface.modem_cpu status   # check l3_device (e.g. rmnet_data1)
ubus call network.device status '{"name":"<l3_device>"}'
ip -s link show <l3_device>
```

## 4. DPI Application-Level Statistics (`flow_statistics`)

Inspect live enablement and database presence before querying:

```sh
uci show gl_dpi_flow_statistics
ls -lh /tmp/traffic_data.db 2>/dev/null || true
```

When enabled, app/category upload and download bytes are recorded in `/tmp/traffic_data.db` (`raw_traffic_data` table) and exposed via `oui-httpd` `flow_statistics` RPC (`get_flow_statistics`, `get_app_flow_statistics`, `get_top_app_flow_statistics`, `clear_statistics`, `get_statistics_rule`, `set_statistics_rule`).
