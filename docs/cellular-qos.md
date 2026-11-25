# Cellular QoS (QCI / 5QI & AMBR) Reference

Read-only reference for querying carrier-assigned QCI (4G LTE / 5G NSA), 5QI/QFI (5G SA), and session AMBR on the GL-E5800 (Quectel `RG650V` / SDX75). Always inspect the live active SIM slot and RAT before interpreting empty outputs.

## Live Inspection (Read-Only)

1. Identify the active data slot and current RAT:

```sh
# Active data slot (current_sim_slot)
ubus call cellular.modem status '{}'

# Active RAT and serving cell on <slot> (1 or 2)
gl_modem -B cpu -U <slot> AT "AT+QNWINFO"
gl_modem -B cpu -U <slot> AT 'AT+QENG="servingcell"'
```

2. Query QoS and AMBR matching the current RAT (read-only; takes no extra parameters):

```sh
# 5G SA (NR5G-SA)
gl_modem -B cpu -U <slot> AT 'AT+QNWCFG="nr5g_qos"'
gl_modem -B cpu -U <slot> AT 'AT+QNWCFG="nr5g_ambr"'

# 4G LTE / 5G NSA
gl_modem -B cpu -U <slot> AT 'AT+QNWCFG="lte_qos"'
gl_modem -B cpu -U <slot> AT 'AT+QNWCFG="lte_ambr"'
```

Verify command support on unfamiliar firmware versions with:

```sh
gl_modem -B cpu -U <slot> AT 'AT+QNWCFG=?' | grep -E 'qos|ambr'
```

## Output Formats & Decoding

Format strings observed in modem firmware (`/firmware/image/modem.b24`):

| Command | Firmware format | Field decoding |
| --- | --- | --- |
| `AT+QNWCFG="nr5g_qos"` | `+QNWCFG: "nr5g_qos",%d,"%s",%d,%d` | `<idx>,"<apn>",<qfi>,<5qi>` — `<qfi>` is the QoS Flow ID (typically `1` for default flow); `<5qi>` is the 5G QoS Identifier (5QI 1–9 map 1:1 to LTE QCI 1–9, e.g., `8`/`9` for non-GBR internet data). `<idx>` is a session/instance index not explicitly named in public Quectel manuals. |
| `AT+QNWCFG="lte_qos"` | `+QNWCFG: "lte_qos",%d,"%s",%d` | `<idx>,"<apn>",<qci>` — trailing integer is the LTE QCI. |
| `AT+QNWCFG="nr5g_ambr"` | `+QNWCFG: "nr5g_ambr","%s",%d,%d,%d,%d` | `"<apn>",<dl_unit>,<dl_val>,<ul_unit>,<ul_val>` — 3GPP TS 24.501 Session-AMBR encoding (see unit table below). |
| `AT+QNWCFG="lte_ambr"` | `+QNWCFG: "lte_ambr","%s",%d,%d` | `"<apn>",<dl_ambr>,<ul_ambr>` — APN-AMBR on LTE / 5G NSA. |

### `nr5g_ambr` Unit Codes (3GPP TS 24.501 Table 9.11.4.14.1)

Multiply `<val>` by the unit corresponding to `<unit>`:

| Unit code | Multiplier |
| --- | --- |
| `1` | 1 Kbps |
| `2` | 4 Kbps |
| `3` | 16 Kbps |
| `4` | 64 Kbps |
| `5` | 256 Kbps |
| `6` | 1 Mbps (e.g., `6,4000` = 4000 Mbps) |
| `7` | 4 Mbps |
| `8` | 16 Mbps |
| `9` | 64 Mbps |
| `10` | 256 Mbps |
| `11` | 1 Gbps |

## Caveats & Non-Working Paths

- **Standard 3GPP AT commands do not return 5G SA QoS**: On this firmware, `AT+CGEQOSRDP` (with or without `<cid>`) returns an empty `OK`, and `AT+C5GQOSRDP` returns `ERROR`. Use `AT+QNWCFG` instead.
- **RAT-scoped responses**: `lte_qos` / `lte_ambr` return empty `OK` while camped on NR5G-SA, and `nr5g_qos` / `nr5g_ambr` return empty `OK` while on LTE / NSA.
- **Standby SIM under DSDS**: A standby SIM slot without an active internet data PDU session returns empty `OK` even when an `ims` context is active (`AT+CGCONTRDP`). Measuring the standby slot requires switching the active data slot first (confirm with the user; see [`docs/sim-switching.md`](sim-switching.md)).
- **No positional arguments**: Passing a CID or index (e.g. `AT+QNWCFG="nr5g_qos",1`) returns `ERROR`.
- **Not exposed via `ubus` / WebUI**: `cellular.network` (`info`, `daig_info`, `cell_info`) does not surface QCI/5QI fields. Avoid calling `cellular.network debug_at_info` casually when inspecting QoS—its response bundle includes `AT+CIMI` (IMSI) and `AT+GSN` (IMEI).
