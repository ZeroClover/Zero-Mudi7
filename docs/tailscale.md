# Tailscale Reference

Operational reference for inspecting, upgrading, and rolling back Tailscale on the GL-E5800. Always inspect live device state before upgrading or restarting Tailscale.

## Live Inspection (Read-Only)

Check running versions, binary origin (`/rom` vs `/overlay`), `opkg` feed state, disk headroom, and daemon status before acting:

```sh
# Client and daemon versions, architecture, and overlay headroom
tailscale version --daemon
uname -m; grep -E '^(OPENWRT_ARCH|VERSION_ID)=' /etc/os-release 2>/dev/null || true
df -h /overlay

# Binary origin (/rom stock vs /overlay override) and dynamic/static linkage
ls -la /rom/usr/sbin/tailscale* /overlay/rootfs-upper/usr/sbin/tailscale* /usr/sbin/tailscale* 2>/dev/null || true
ldd /usr/sbin/tailscaled 2>&1 || true

# Installed opkg metadata vs configured feed versions
opkg list-installed | grep -i tailscale
opkg info tailscale

# Live daemon state and GL.iNet config (never inspect or print /etc/tailscale/tailscaled.state)
ps w | grep tailscaled | grep -v grep
tailscale status --json | jsonfilter -e 'Version=@.Version' -e 'BackendState=@.BackendState' -e 'Online=@.Self.Online' -e 'Health=@.Health'
uci show tailscale
```

Interpreting binary origin:
- **Firmware ROM stock**: `/usr/sbin/tailscale` symlinks to `/usr/sbin/tailscaled` in read-only `/rom/usr/sbin/` (no `/overlay/rootfs-upper/usr/sbin/tailscale*` overrides), dynamically linked against musl (`ld-musl-aarch64.so.1`, `libgcc_s.so.1`) and packaged as an OpenWrt combined binary.
- **Official static override**: Separate static binaries (`ldd` reports not a valid dynamic program) exist in `/overlay/rootfs-upper/usr/sbin/tailscale` and `/overlay/rootfs-upper/usr/sbin/tailscaled`.

## Packaging & GL.iNet Integration

GL.iNet ships `tailscale` in firmware `/rom` alongside two integration packages (`gl-sdk4-tailscale` and `gl-sdk4-ui-tailscaleview`):
- `/etc/init.d/tailscale` — procd service invoking `/usr/sbin/tailscaled` with `TS_DEBUG_FIREWALL_MODE=auto`, `--port`, and `--state` from UCI `tailscale.settings`.
- `/usr/bin/gl_tailscale` — restart orchestrator that invokes `/etc/init.d/tailscale restart`, applies `/etc/firewall.tailscale.sh`, manages policy routing (table `52` and `100.64.0.0/10` on `tailscale0`), configures `dnsmasq` for MagicDNS, and runs `/usr/sbin/tailscale up --reset --accept-routes ... --accept-dns=false`.
- `/usr/lib/oui-httpd/rpc/tailscale` — Web UI RPC calling `/usr/sbin/tailscale status --json` and `/usr/bin/gl_tailscale restart`.
- `/etc/hotplug.d/iface/19-tailscale-iface` and `/etc/hotplug.d/net/19-tailscale-net` — interface hotplug hooks calling `/usr/bin/gl_tailscale`.

Because all GL.iNet entry points invoke `/usr/sbin/tailscale` and `/usr/sbin/tailscaled` via fixed paths and standard subcommands, replacing those two binaries with official static `arm64` builds preserves Web UI and routing integration.

> **Do not upgrade via `opkg` without comparing versions first.** The configured GL.iNet feed (`glinet_gli_pub`) and upstream OpenWrt release feeds can carry older `tailscale` packages than what is pre-baked in `/rom`; running `opkg install` or `opkg upgrade tailscale` can downgrade the binary.

## Upgrading

Because OpenWrt lacks `apt`, `dnf`, `yum`, and `apk`, built-in `tailscale update` falls back to Tailscale's official static tarball path (`pkgs.tailscale.com`, `arm64`), verifies the `.tgz.sig` signature, and replaces `/usr/sbin/tailscale` and `/usr/sbin/tailscaled` in `/overlay`.

1. **Check available release (read-only)**:
   ```sh
   tailscale update --dry-run
   ```
   > **Never combine `--dry-run` with `--yes`.** In Tailscale's CLI (`confirmUpdate`), `--yes` is evaluated before `--dry-run` and causes an immediate download and overwrite.

2. **Confirm `/overlay` space** (ensure ample headroom for both static binaries plus extraction cache, typically >100 MB free), confirm with the user, then upgrade and restart through the GL.iNet entry point:
   ```sh
   tailscale update --yes
   /usr/bin/gl_tailscale restart
   ```
   Use `/usr/bin/gl_tailscale restart` rather than only `/etc/init.d/tailscale restart` so policy routes, firewall rules, and DNS hooks are re-applied. If you are connected over Tailscale itself, prefer a local LAN/management SSH session when restarting `tailscaled`.

## Verification

`gl_tailscale restart` runs `tailscale up --timeout 3s` immediately after daemon start, which can emit a transient timeout warning before the daemon finishes coming online. Wait a few seconds and verify live state explicitly:

```sh
tailscale version --daemon
tailscale status --json | jsonfilter -e 'Version=@.Version' -e 'BackendState=@.BackendState' -e 'Online=@.Self.Online' -e 'Health=@.Health'
tailscale debug prefs | jsonfilter -e 'WantRunning=@.WantRunning' -e 'RouteAll=@.RouteAll' -e 'CorpDNS=@.CorpDNS'
ip route show dev tailscale0
ip rule | grep -E 'lookup 52|100\.100\.100\.100'
df -h /overlay
```

Confirm client and daemon versions match, `BackendState` is `Running`, `Online` is `1`, `Health` is empty, and `tailscale0` / table `52` rules are present.

## Rollback & Caveats

- **Rollback to `/rom` stock**: Do **not** run `rm /usr/sbin/tailscale*` directly on the merged root (OverlayFS creates whiteouts that hide `/rom`). Remove the upper-layer files, remount `/`, and restart:
  ```sh
  rm -f /overlay/rootfs-upper/usr/sbin/tailscale /overlay/rootfs-upper/usr/sbin/tailscaled
  rm -rf /root/.cache/tailscale-update
  mount -o remount /
  /usr/bin/gl_tailscale restart
  ```
- **`opkg` database drift**: After `tailscale update`, `opkg list-installed` continues reporting the original ROM package version. This is expected; avoid managing `tailscale` through `opkg` afterward.
- **Firmware upgrades (`sysupgrade`)**: `/lib/upgrade/keep.d/tailscale` preserves `/etc/config/tailscale` and `/etc/tailscale/`, not `/usr/sbin/tailscale*`. Firmware upgrades revert the binaries to the new ROM version; re-inspect and re-run `tailscale update` afterward if needed.
- **Secrets**: Never read, print, or commit `/etc/tailscale/tailscaled.state`, auth keys, or private tailnet addresses/hostnames.
