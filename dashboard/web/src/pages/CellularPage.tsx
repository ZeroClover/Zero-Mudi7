import { useState } from "react";
import { ArrowLeftRight, Cpu, RefreshCw, RotateCw, ShieldAlert, Signal } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { formatSwitchState, switchStateBannerVariant } from "@/lib/format";
import { refreshLiveInitialState, useLiveSelector } from "@/lib/liveStore";
import { MaskedValue } from "@/components/MaskedValue";
import { SignalChart, type SignalSample } from "@/components/SignalChart";
import { AlertBanner } from "@/components/ui/alert-banner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Select } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const EMPTY_SAMPLES: SignalSample[] = [];

export interface CellComponent {
  ca: number;
  role: string;
  network_type: number;
  network_type_label: string;
  band: number;
  band_label: string;
  bandwidth: number;
  pci: number;
  earfcn: number;
  rsrp: number | null;
  rsrq: number | null;
  rssi: number | null;
  sinr: number | null;
  strength: number | null;
}

export interface DerivedCellID {
  technology: string;
  cell_id_hex: string;
  cell_id_dec: number;
  enb_id?: number;
  sector_id?: number;
  gnb_id_bits?: number;
  gnb_id?: number;
  nr_cell_id?: number;
}

export interface SIMSlotSnapshot {
  slot: number;
  active_data: boolean;
  role_label: string;
  type: number;
  type_label: string;
  esim_supported: boolean;
  registered: boolean;
  cm_status: number;
  sim_status: number;
  carrier: string;
  mcc: string;
  mnc: string;
  friendly_name: string;
  iccid: string;
  imsi: string;
  imei: string;
  msisdn: string;
  apn: string;
  strength: number;
  technology_label: string;
  traffic_total_bytes: number;
  tac_hex: string;
  cell_id_hex: string;
  derived_cell_id?: DerivedCellID;
  components: CellComponent[];
  total_bandwidth_mhz: number;
}

export interface CellularSnapshot {
  available: boolean;
  updated_at: string;
  modem_name: string;
  modem_version: string;
  standby_type: number;
  current_sim_slot: number;
  slot_switch_enable: boolean;
  wan_speed_rx_bps: number;
  wan_speed_tx_bps: number;
  network?: {
    l3_device: string;
    proto: string;
    up: boolean;
    uptime: number;
    ipv4: string[];
    ipv6: string[];
    gateway: string;
    gateways?: string[];
    dns: string[];
  };
  failover?: {
    enable_switch: boolean;
    failover_interval: number;
    esim2_enable: boolean;
    current_sim: number;
    slot_priority: number[];
    slot_type: Record<number, number>;
  };
  slots: SIMSlotSnapshot[];
  qos?: {
    rat: string;
    duplex?: string;
    plmn?: string;
    band?: string;
    arfcn?: number;
    apn?: string;
    qfi?: number;
    five_qi?: number;
    qci?: number;
    ambr_label?: string;
    ambr_download?: string;
    ambr_upload?: string;
  };
  esim?: {
    supported: boolean;
    enabled: boolean;
    eid?: string;
    active_iccid?: string;
    free_memory_display: string;
    profiles: { name: string; iccid: string; state: number; enabled: boolean }[];
    seed_profiles: { name: string; iccid: string; state: number; enabled: boolean }[];
  };
  signal_history: Record<number, SignalSample[]>;
  gnb_id_bits: number;
}

function formatBytes(b: number): string {
  if (!b) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let val = b;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
}

function formatSpeed(bps: number): string {
  return `${formatBytes(bps)}/s`;
}

function formatUptime(seconds?: number): string {
  if (!seconds || seconds <= 0) return "—";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  return `${m}m ${s}s`;
}

function computeClientNR(hex: string, bits: number): { gnb: string; cell: string } {
  if (!hex) return { gnb: "—", cell: "—" };
  try {
    const val = BigInt("0x" + hex);
    const cellBits = BigInt(36 - bits);
    const gnb = val >> cellBits;
    const mask = (1n << cellBits) - 1n;
    const cell = val & mask;
    return { gnb: gnb.toString(10), cell: cell.toString(10) };
  } catch {
    return { gnb: "—", cell: "—" };
  }
}

export function CellularPage() {
  const snapshot = useLiveSelector((s) => s.cellularSnap);
  const poolStatus = useLiveSelector((s) => s.poolStatus);
  const [gnbBits, setGnbBits] = useState(24);
  const [refreshing, setRefreshing] = useState(false);
  const [actionError, setActionError] = useState("");

  // Switch SIM modal
  const [switchModalOpen, setSwitchModalOpen] = useState(false);
  const [switchTarget, setSwitchTarget] = useState<1 | 2>(1);
  const [pinPriority, setPinPriority] = useState(false);
  const [switching, setSwitching] = useState(false);

  // Reconnect active data session modal
  const [reconnectModalOpen, setReconnectModalOpen] = useState(false);
  const [reconnectSlot, setReconnectSlot] = useState<1 | 2>(1);
  const [reconnecting, setReconnecting] = useState(false);

  // Slot 2 eSIM mode toggle modal
  const [slotTypeModalOpen, setSlotTypeModalOpen] = useState(false);
  const [targetSlotType, setTargetSlotType] = useState<0 | 1>(1);
  const [togglingType, setTogglingType] = useState(false);

  const handleRefresh = async () => {
    setRefreshing(true);
    setActionError("");
    try {
      await apiFetch("/api/cellular/refresh", { method: "POST" });
      void refreshLiveInitialState();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Refresh failed");
    } finally {
      setRefreshing(false);
    }
  };

  const openSwitchModal = (target: 1 | 2) => {
    setSwitchTarget(target);
    setPinPriority(false);
    setSwitchModalOpen(true);
  };

  const confirmSwitch = async () => {
    setSwitching(true);
    setActionError("");
    try {
      await apiFetch("/api/cellular/switch-sim", {
        method: "POST",
        body: JSON.stringify({ target_slot: switchTarget, pin_priority: pinPriority, confirmed: true }),
      });
      setSwitchModalOpen(false);
      void refreshLiveInitialState();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Switch SIM failed");
    } finally {
      setSwitching(false);
    }
  };

  const openReconnectModal = (slot: 1 | 2) => {
    setReconnectSlot(slot);
    setReconnectModalOpen(true);
  };

  const confirmReconnect = async () => {
    setReconnecting(true);
    setActionError("");
    try {
      await apiFetch("/api/cellular/reconnect", {
        method: "POST",
        body: JSON.stringify({ slot: reconnectSlot, confirmed: true }),
      });
      setReconnectModalOpen(false);
      void refreshLiveInitialState();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Reconnect data session failed");
    } finally {
      setReconnecting(false);
    }
  };

  const openSlotTypeModal = (nextType: 0 | 1) => {
    setTargetSlotType(nextType);
    setSlotTypeModalOpen(true);
  };

  const confirmSlotType = async () => {
    setTogglingType(true);
    setActionError("");
    try {
      await apiFetch("/api/cellular/slot-type", {
        method: "POST",
        body: JSON.stringify({ slot: 2, type: targetSlotType, confirmed: true }),
      });
      setSlotTypeModalOpen(false);
      void refreshLiveInitialState();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Slot type change failed");
    } finally {
      setTogglingType(false);
    }
  };

  const slots = snapshot?.slots || [];
  const slot1 = slots.find((s) => s.slot === 1);
  const slot2 = slots.find((s) => s.slot === 2);
  const targetSlotSnap = slots.find((s) => s.slot === switchTarget);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Cellular Network & Dual-SIM Control</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {snapshot?.available
              ? `${snapshot.modem_name} • ${snapshot.standby_type === 1 ? "DSDS Dual Standby" : "Single Standby"} • Updated ${new Date(snapshot.updated_at).toLocaleTimeString()}`
              : "Configure a router SSH path in Router Pool to begin cellular polling."}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" size="sm" onClick={handleRefresh} disabled={refreshing}>
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            Refresh Telemetry
          </Button>
        </div>
      </div>

      {poolStatus?.switch_status?.state && poolStatus.switch_status.state !== "idle" && (
        <AlertBanner variant={switchStateBannerVariant(poolStatus.switch_status.state)}>
          {poolStatus.switch_status.kind === "reconnect_data"
            ? "Data Reconnect State:"
            : "Slot Transition State:"}{" "}
          <strong>{formatSwitchState(poolStatus.switch_status.state)}</strong>
          {poolStatus.switch_status.last_error ? ` — ${poolStatus.switch_status.last_error}` : ""}
        </AlertBanner>
      )}

      {actionError && (
        <AlertBanner icon={<ShieldAlert className="h-4 w-4 shrink-0" />}>{actionError}</AlertBanner>
      )}

      {/* Dual-SIM DSDS Cards */}
      <div className="grid gap-4 md:grid-cols-2">
        {[slot1, slot2].map((sl, idx) => {
          const slotNum = (idx + 1) as 1 | 2;
          if (!sl) {
            return (
              <Card key={slotNum}>
                <CardHeader>
                  <CardTitle>SIM Slot {slotNum}</CardTitle>
                  <CardDescription>Awaiting telemetry...</CardDescription>
                </CardHeader>
              </Card>
            );
          }
          return (
            <Card
              key={sl.slot}
              className={sl.active_data ? "border-blue-400/80 ring-1 ring-blue-500/15 dark:border-blue-500/40 dark:ring-0" : ""}
            >
              <CardHeader className="pb-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <CardTitle>
                      SIM {sl.slot} {sl.friendly_name ? `— ${sl.friendly_name}` : ""}
                    </CardTitle>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Badge variant={sl.active_data ? "default" : sl.registered ? "success" : "secondary"}>
                      {sl.role_label}
                    </Badge>
                    <Badge variant="outline">{sl.type_label}</Badge>
                  </div>
                </div>
                <CardDescription>
                  {sl.carrier || "No Carrier"} {sl.mcc ? `(${sl.mcc}-${sl.mnc})` : ""} • {sl.technology_label || "—"}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-x-4 gap-y-2 rounded-lg border border-slate-200/80 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                  <div>
                    <div className="text-slate-500 dark:text-slate-400">ICCID</div>
                    <MaskedValue value={sl.iccid} />
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-slate-400">IMSI</div>
                    <MaskedValue value={sl.imsi} />
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-slate-400">IMEI</div>
                    <MaskedValue value={sl.imei} />
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-slate-400">MSISDN</div>
                    <MaskedValue value={sl.msisdn} kind="phone" emptyText="Unset" />
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-slate-700 dark:text-slate-300">
                  <div>
                    Traffic: <strong className="font-mono">{formatBytes(sl.traffic_total_bytes)}</strong>
                  </div>
                  {sl.active_data && snapshot && (
                    <div className="font-mono text-emerald-700 dark:text-emerald-300">
                      ↓ {formatSpeed(snapshot.wan_speed_rx_bps)} • ↑ {formatSpeed(snapshot.wan_speed_tx_bps)}
                    </div>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-1">
                  {sl.active_data ? (
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={poolStatus?.switch_status?.state === "reconnecting_after_switch"}
                      onClick={() => openReconnectModal(slotNum)}
                    >
                      <RotateCw className="h-3.5 w-3.5" />
                      Reconnect Data Session
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={poolStatus?.switch_status?.state === "reconnecting_after_switch"}
                      onClick={() => openSwitchModal(slotNum)}
                    >
                      <ArrowLeftRight className="h-3.5 w-3.5" />
                      Switch Active Data to Slot {sl.slot}
                    </Button>
                  )}
                  {sl.slot === 2 && sl.esim_supported && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={poolStatus?.switch_status?.state === "reconnecting_after_switch"}
                      onClick={() => openSlotTypeModal(sl.type === 1 ? 0 : 1)}
                    >
                      Switch to {sl.type === 1 ? "Physical SIM" : "Built-In eSIM"}
                    </Button>
                  )}
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>

      {/* Failover + Network Session + QoS */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Cpu className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              Network Session & Failover
            </CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 text-xs">
            <div>
              <div className="text-slate-500 dark:text-slate-400">L3 Interface / Protocol</div>
              <div className="font-mono">
                {snapshot?.network?.l3_device || "—"} ({snapshot?.network?.proto || "—"})
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">Active APN</div>
              <div className="font-mono">
                {slots.find((s) => s.active_data)?.apn || snapshot?.qos?.apn || "—"}
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">IPv4 / Gateways</div>
              <div className="font-mono">
                {snapshot?.network?.ipv4?.join(", ") || "—"} /{" "}
                {(snapshot?.network?.gateways?.length
                  ? snapshot.network.gateways.join(", ")
                  : snapshot?.network?.gateway) || "—"}
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">IPv6 Addresses</div>
              <div className="font-mono break-all">
                {snapshot?.network?.ipv6?.length ? snapshot.network.ipv6.join(", ") : "—"}
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">DNS Servers</div>
              <div className="font-mono">{snapshot?.network?.dns?.join(", ") || "—"}</div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">Session Uptime</div>
              <div className="font-mono">
                {snapshot?.network?.up ? formatUptime(snapshot.network.uptime) : "Down"}
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">Failover Mode</div>
              <div>
                {snapshot?.failover?.enable_switch
                  ? `Enabled (every ${snapshot.failover.failover_interval}s)`
                  : "Disabled"}
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">Slot Priority</div>
              <div className="font-mono">
                {snapshot?.failover?.slot_priority?.length
                  ? snapshot.failover.slot_priority.map((s) => `Slot ${s}`).join(" → ")
                  : "—"}
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Signal className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              Carrier QoS & AMBR
            </CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 text-xs">
            <div>
              <div className="text-slate-500 dark:text-slate-400">RAT / Duplex / Band</div>
              <div className="font-mono">
                {snapshot?.qos?.rat || "—"} / {snapshot?.qos?.duplex || "—"} / {snapshot?.qos?.band || "—"}
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">PLMN / ARFCN</div>
              <div className="font-mono">
                {snapshot?.qos?.plmn || "—"} / {snapshot?.qos?.arfcn || "—"}
              </div>
            </div>
            {snapshot?.qos?.rat === "NR5G-SA" ? (
              <>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">5QI / QFI</div>
                  <div className="font-mono text-sm font-semibold text-emerald-700 dark:text-emerald-300">
                    5QI {snapshot?.qos?.five_qi ?? "—"} / QFI {snapshot?.qos?.qfi ?? "—"}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">{snapshot?.qos?.ambr_label || "Session-AMBR"}</div>
                  <div className="font-mono text-sm font-semibold text-blue-700 dark:text-blue-300">
                    DL {snapshot?.qos?.ambr_download || "—"} / UL {snapshot?.qos?.ambr_upload || "—"}
                  </div>
                </div>
              </>
            ) : (
              <>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">QCI</div>
                  <div className="font-mono text-sm font-semibold text-emerald-700 dark:text-emerald-300">
                    QCI {snapshot?.qos?.qci ?? "—"}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">{snapshot?.qos?.ambr_label || "APN-AMBR"}</div>
                  <div className="font-mono text-sm font-semibold text-blue-700 dark:text-blue-300">
                    DL {snapshot?.qos?.ambr_download || "—"} / UL {snapshot?.qos?.ambr_upload || "—"}
                  </div>
                </div>
              </>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Read-Only Built-In eSIM Status Panel (when Slot 2 is in eSIM mode) */}
      {(slot2?.type === 1 || snapshot?.failover?.esim2_enable) && (
        <Card>
          <CardHeader>
            <CardTitle>Slot 2 Built-In eSIM (Read-Only Inventory)</CardTitle>
            <CardDescription>
              Displays eUICC status and installed profiles only; profile provisioning/editing is intentionally disabled.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="flex flex-wrap gap-6">
              <div>
                <div className="text-slate-500 dark:text-slate-400">eUICC EID</div>
                <MaskedValue value={snapshot?.esim?.eid} />
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">Available eUICC Memory</div>
                <div className="font-mono">{snapshot?.esim?.free_memory_display || "Unavailable"}</div>
              </div>
            </div>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Profile Name</TableHead>
                  <TableHead>Type</TableHead>
                  <TableHead>ICCID</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(snapshot?.esim?.profiles || []).length === 0 && (snapshot?.esim?.seed_profiles || []).length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={4} className="text-slate-500">
                      No installed or seed eSIM profiles reported.
                    </TableCell>
                  </TableRow>
                ) : (
                  [
                    ...(snapshot?.esim?.profiles || []).map((p) => ({ ...p, kindLabel: "Installed" })),
                    ...(snapshot?.esim?.seed_profiles || []).map((p) => ({ ...p, kindLabel: "Seed" })),
                  ].map((p, idx) => (
                    <TableRow key={`${p.kindLabel}-${idx}`}>
                      <TableCell>{p.name || "Unnamed Profile"}</TableCell>
                      <TableCell>
                        <Badge variant="outline">{p.kindLabel}</Badge>
                      </TableCell>
                      <TableCell>
                        <MaskedValue value={p.iccid} />
                      </TableCell>
                      <TableCell>
                        <Badge variant={p.enabled ? "success" : "secondary"}>
                          {p.enabled ? "Enabled" : "Disabled"}
                        </Badge>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {/* Serving Cell & Carrier Aggregation Table */}
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3">
          <div>
            <CardTitle>Serving Cell & Carrier Aggregation</CardTitle>
            <CardDescription>Sentinel values (-32768) render as N/A.</CardDescription>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <span className="text-slate-500 dark:text-slate-400">NR gNB ID Bits:</span>
            <Select
              value={String(gnbBits)}
              onChange={(e) => setGnbBits(Number(e.target.value))}
              className="h-8 w-24 text-xs"
            >
              {Array.from({ length: 11 }, (_, i) => 22 + i).map((b) => (
                <option key={b} value={b}>
                  {b} bits
                </option>
              ))}
            </Select>
          </div>
        </CardHeader>
        <CardContent className="space-y-6">
          {slots
            .filter((sl) => sl.components.length > 0)
            .map((sl) => {
              const isNR = sl.components[0]?.network_type === 5 || sl.cell_id_hex.length >= 8;
              const nrCalc = isNR ? computeClientNR(sl.cell_id_hex, gnbBits) : null;
              return (
                <div key={sl.slot} className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex flex-wrap items-center gap-3">
                      <Badge variant={sl.active_data ? "default" : "secondary"}>Slot {sl.slot}</Badge>
                      <span>
                        TAC: <strong className="font-mono">{sl.tac_hex || "—"}</strong>
                      </span>
                      <span>
                        Cell ID: <strong className="font-mono">{sl.cell_id_hex || "—"}</strong>
                      </span>
                      {isNR && nrCalc ? (
                        <span>
                          gNB ID ({gnbBits}-bit): <strong className="font-mono">{nrCalc.gnb}</strong> • Cell:{" "}
                          <strong className="font-mono">{nrCalc.cell}</strong>
                        </span>
                      ) : sl.derived_cell_id?.enb_id !== undefined ? (
                        <span>
                          eNB ID (20/8): <strong className="font-mono">{sl.derived_cell_id.enb_id}</strong> • Sector:{" "}
                          <strong className="font-mono">{sl.derived_cell_id.sector_id}</strong>
                        </span>
                      ) : null}
                    </div>
                    <Badge variant="outline">Aggregated BW: {sl.total_bandwidth_mhz} MHz</Badge>
                  </div>

                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Role</TableHead>
                        <TableHead>RAT / Band</TableHead>
                        <TableHead>Bandwidth</TableHead>
                        <TableHead>PCI</TableHead>
                        <TableHead>ARFCN</TableHead>
                        <TableHead>RSRP</TableHead>
                        <TableHead>RSRQ</TableHead>
                        <TableHead>SINR</TableHead>
                        <TableHead>RSSI</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {sl.components.map((c) => (
                        <TableRow key={c.ca}>
                          <TableCell>
                            <Badge variant={c.role === "PCC" ? "default" : "secondary"}>{c.role}</Badge>
                          </TableCell>
                          <TableCell className="font-mono">
                            {c.network_type_label} {c.band_label}
                          </TableCell>
                          <TableCell className="font-mono">{c.bandwidth} MHz</TableCell>
                          <TableCell className="font-mono">{c.pci}</TableCell>
                          <TableCell className="font-mono">{c.earfcn}</TableCell>
                          <TableCell className="font-mono">{c.rsrp ?? "N/A"}</TableCell>
                          <TableCell className="font-mono">{c.rsrq ?? "N/A"}</TableCell>
                          <TableCell className="font-mono">{c.sinr ?? "N/A"}</TableCell>
                          <TableCell className="font-mono">{c.rssi ?? "N/A"}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              );
            })}
        </CardContent>
      </Card>

      {/* Signal History Charts */}
      <div className="grid gap-4 md:grid-cols-2">
        <SignalChart samples={snapshot?.signal_history?.[1] || EMPTY_SAMPLES} title="Slot 1 Radio History" />
        <SignalChart samples={snapshot?.signal_history?.[2] || EMPTY_SAMPLES} title="Slot 2 Radio History" />
      </div>

      {/* Confirm Manual SIM Switch */}
      <Dialog
        open={switchModalOpen}
        onOpenChange={setSwitchModalOpen}
        title={`Switch Active Data to SIM Slot ${switchTarget}`}
        description="Switching active data disconnects the current cellular WAN session and re-dials on the target slot."
      >
        <div className="space-y-4 text-xs">
          {targetSlotSnap && !targetSlotSnap.registered && (
            <AlertBanner variant="warning" className="rounded-md p-3">
              Warning: Slot {switchTarget} does not appear registered (ICCID empty or status {targetSlotSnap.sim_status}). Switching may time out.
            </AlertBanner>
          )}

          {snapshot?.failover?.enable_switch && (
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-slate-700 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
              Automatic failover is currently <strong>enabled</strong> (priority:{" "}
              {snapshot.failover.slot_priority?.length
                ? snapshot.failover.slot_priority.map((s) => `Slot ${s}`).join(" → ")
                : "—"}
              ).
              <label className="mt-2 flex items-center gap-2">
                <input type="checkbox" checked={pinPriority} onChange={(e) => setPinPriority(e.target.checked)} />
                <span>Pin Slot {switchTarget} as primary in slot priority</span>
              </label>
            </div>
          )}

          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setSwitchModalOpen(false)}>
              Cancel
            </Button>
            <Button onClick={confirmSwitch} disabled={switching || poolStatus?.switch_status?.state === "reconnecting_after_switch"}>
              {switching ? "Switching..." : `Confirm Switch to Slot ${switchTarget}`}
            </Button>
          </div>
        </div>
      </Dialog>

      {/* Confirm Reconnect Cellular Data Session */}
      <Dialog
        open={reconnectModalOpen}
        onOpenChange={setReconnectModalOpen}
        title={`Reconnect Cellular Data Session on SIM Slot ${reconnectSlot}`}
        description="Tears down and re-establishes the active 3GPP/QMAP PDU data session on this slot without switching SIM slots or detaching radio registration."
      >
        <div className="space-y-4 text-xs">
          <p className="text-slate-700 dark:text-slate-300">
            Active WAN traffic on <strong>SIM Slot {reconnectSlot}</strong> will pause briefly (typically 4–8 seconds)
            while the modem disconnects and re-dials a fresh PDU session.
          </p>
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setReconnectModalOpen(false)}>
              Cancel
            </Button>
            <Button onClick={confirmReconnect} disabled={reconnecting || poolStatus?.switch_status?.state === "reconnecting_after_switch"}>
              {reconnecting ? "Reconnecting..." : `Confirm Reconnect Slot ${reconnectSlot}`}
            </Button>
          </div>
        </div>
      </Dialog>

      {/* Confirm Slot 2 Mode Toggle */}
      <Dialog
        open={slotTypeModalOpen}
        onOpenChange={setSlotTypeModalOpen}
        title={`Switch Slot 2 to ${targetSlotType === 1 ? "Built-In eSIM" : "Physical SIM"}`}
        description="Reconfigures Slot 2 hardware SIM interface."
      >
        <div className="space-y-4 text-xs">
          <p className="text-slate-700 dark:text-slate-300">
            Are you sure you want to change Slot 2 to{" "}
            <strong>{targetSlotType === 1 ? "Built-In eSIM" : "Physical SIM"}</strong>?
          </p>
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setSlotTypeModalOpen(false)}>
              Cancel
            </Button>
            <Button onClick={confirmSlotType} disabled={togglingType || poolStatus?.switch_status?.state === "reconnecting_after_switch"}>
              {togglingType ? "Applying..." : "Confirm Mode Switch"}
            </Button>
          </div>
        </div>
      </Dialog>
    </div>
  );
}
