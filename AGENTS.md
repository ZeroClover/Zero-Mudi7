# Zero-Mudi7

Operational reference and device patches for the **GL.iNet GL-E5800 (Mudi 7)** 5G travel router.

## Hard Rules

- **Inspect live device state**: Never assume firmware version, active SIM slot, failover settings, enabled features, or patch state from docs. Run read-only probes on the target router first (`/etc/glversion`, `/etc/openwrt_release`, `ubus`, `uci`, `sha256sum`).
- **Confirm before mutating**: Read-only inspection is safe. Confirm with the user before sending SMS, switching SIM slots, writing SIM EF files, reloading the modem, or modifying router files.
- **Verify baseline before patching**: Compare `/rom` originals and active files on the target device against a patch's `checksums.sha256`. On any mismatch, stop, inspect upstream changes, and confirm with the user before adapting.
- **Protect secrets and personal data**: Never print, commit, or echo real phone numbers, ICCIDs, IMSIs, IMEIs, credentials (`/etc/ssmtp/ssmtp.conf`, `/etc/tailscale/tailscaled.state`), or private SMS contents.
- **Shell environment**: Expect BusyBox `ash` (commonly lacks `patch`, `diff`, `nl`, `iconv`; `grep -E` caps `{m,n}` at 255). Verify available utilities on the device before relying on them.

## Documentation Index

Load only the document required for the current task:

| Topic | Entry | Read when |
| --- | --- | --- |
| SMS & `EF_MSISDN` | [`docs/sms.md`](docs/sms.md) | Reading/sending SMS, decoding UCS2, or writing SIM own numbers |
| SIM switching & DSDS | [`docs/sim-switching.md`](docs/sim-switching.md) | Inspecting dual-SIM state, switching SIM 1/2, or checking failover |
| Cellular QoS (QCI / 5QI & AMBR) | [`docs/cellular-qos.md`](docs/cellular-qos.md) | Querying carrier QCI/5QI, QFI, or session AMBR on active cellular sessions |
| Traffic statistics | [`docs/traffic-stats.md`](docs/traffic-stats.md) | Querying cellular, client, interface, or DPI traffic counters |
| Tailscale | [`docs/tailscale.md`](docs/tailscale.md) | Inspecting Tailscale packaging/origin, upgrading binaries, or rolling back |
| Patches | [`docs/patches.md`](docs/patches.md) | Applying, verifying, adapting, or rolling back device patches |
