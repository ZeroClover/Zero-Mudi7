import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Copy,
  Info,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Trash2,
} from "lucide-react";
import { ApiError } from "@/lib/api";
import {
  formatMonitorPausedReason,
  formatMonitorReason,
  formatMonitorStatus,
} from "@/lib/format";
import {
  createEmptyProbe,
  createMonitor,
  deleteMonitor,
  duplicateMonitor,
  listMonitors,
  testDraftMonitor,
  testSavedMonitor,
  updateMonitor,
  WAN_L7_PRESET,
  type MonitorExecutor,
  type MonitorPolicy,
  type MonitorReference,
  type MonitorSavePayload,
  type MonitorTestResult,
  type NetworkMonitorView,
  type ProbeDiagnostic,
  type ProbeInput,
  type ProbeType,
} from "@/lib/monitors";
import { makeCopyRuleID, slugifyRuleID } from "@/lib/webhooks";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Input, Select } from "@/components/ui/input";
import { Switch } from "@/components/ui/table";
import type { CellularSnapshot } from "./CellularPage";

interface AutomationMonitorsPageProps {
  cellularSnapshot: CellularSnapshot | null;
  refreshNonce: number;
}

function statusBadgeVariant(status: string): "success" | "warning" | "destructive" | "secondary" {
  switch (status) {
    case "online":
    case "healthy":
    case "pass":
      return "success";
    case "degraded":
      return "warning";
    case "offline":
    case "failed":
    case "fail":
    case "interface_down":
      return "destructive";
    default:
      return "secondary";
  }
}

type DraftProbe = ProbeInput & {
  expectedStatusesText?: string;
};

type MonitorDraftState = Omit<MonitorSavePayload, "probes"> & {
  probes: DraftProbe[];
};

function withProbeStatusText(p: ProbeInput): DraftProbe {
  if (p.type !== "http") {
    return { ...p };
  }
  const codes = p.expected_statuses && p.expected_statuses.length > 0 ? p.expected_statuses : [200, 204];
  return {
    ...p,
    expected_statuses: codes,
    expectedStatusesText: codes.join(", "),
  };
}

function emptyDraft(): MonitorDraftState {
  return {
    name: "",
    rule_id: "",
    enabled: true,
    executor: "router_cellular",
    policy: "any_pass",
    interval_sec: 10,
    fail_threshold: 3,
    recover_threshold: 2,
    post_switch_grace_sec: 15,
    repeat_interval_sec: 0,
    probes: [withProbeStatusText(createEmptyProbe("http", "router_cellular"))],
  };
}

function viewToDraft(v: NetworkMonitorView): MonitorDraftState {
  return {
    name: v.name,
    rule_id: v.rule_id,
    enabled: v.enabled,
    executor: v.config.executor,
    policy: v.config.policy,
    interval_sec: v.config.interval_sec,
    fail_threshold: v.config.fail_threshold,
    recover_threshold: v.config.recover_threshold,
    post_switch_grace_sec: v.config.post_switch_grace_sec,
    repeat_interval_sec: v.config.repeat_interval_sec,
    probes: v.config.probes.map((p) => withProbeStatusText(p)),
  };
}

function buildValidatedPayload(draft: MonitorDraftState): MonitorSavePayload {
  return {
    ...draft,
    probes: draft.probes.map((p, idx) => {
      const { expectedStatusesText, ...rest } = p;
      if (rest.type !== "http") {
        return rest;
      }
      const tokens = (expectedStatusesText ?? "")
        .trim()
        .split(/[\s,]+/)
        .filter(Boolean);
      if (tokens.length === 0) {
        throw new Error(`Probe #${idx + 1}: enter at least one HTTP status code (100-599)`);
      }
      const unique: number[] = [];
      const seen = new Set<number>();
      for (const tok of tokens) {
        if (!/^\d{3}$/.test(tok)) {
          throw new Error(`Probe #${idx + 1}: invalid HTTP status "${tok}" (expected 3 digits, 100-599)`);
        }
        const n = Number(tok);
        if (n < 100 || n > 599) {
          throw new Error(`Probe #${idx + 1}: HTTP status "${tok}" out of range (100-599)`);
        }
        if (!seen.has(n)) {
          seen.add(n);
          unique.push(n);
        }
      }
      if (unique.length > 16) {
        throw new Error(`Probe #${idx + 1}: at most 16 expected HTTP statuses allowed`);
      }
      return {
        ...rest,
        expected_statuses: unique,
      };
    }),
  };
}

function ProbeDiagRow({ p }: { p: ProbeDiagnostic }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-200/80 bg-slate-50/70 px-3 py-1.5 text-xs dark:border-slate-800 dark:bg-slate-950/50">
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <Badge variant={statusBadgeVariant(p.state)}>{p.state.toUpperCase()}</Badge>
        <span className="font-mono text-[11px] uppercase text-slate-500 dark:text-slate-400">
          {p.type}
        </span>
        <span className="truncate font-medium text-slate-800 dark:text-slate-200">
          {p.name || p.target}
        </span>
        {p.name && (
          <span className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
            {p.target}
          </span>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-600 dark:text-slate-400">
        <span>{formatMonitorReason(p.reason)}</span>
        {p.http_status ? <span>HTTP {p.http_status}</span> : null}
        {p.loss_pct ? <span>{p.loss_pct}% loss</span> : null}
        {p.resolved_ip ? <span className="font-mono">{p.resolved_ip}</span> : null}
        <span className="font-mono">{p.latency_ms} ms</span>
      </div>
    </div>
  );
}

export function AutomationMonitorsPage({
  cellularSnapshot,
  refreshNonce,
}: AutomationMonitorsPageProps) {
  const [monitors, setMonitors] = useState<NetworkMonitorView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [loadError, setLoadError] = useState("");
  const [conflictRefs, setConflictRefs] = useState<MonitorReference[]>([]);

  const [editorOpen, setEditorOpen] = useState(false);
  const [editingID, setEditingID] = useState<string | null>(null);
  const [ruleIDEdited, setRuleIDEdited] = useState(false);
  const [draft, setDraft] = useState<MonitorDraftState>(emptyDraft);
  const [saving, setSaving] = useState(false);
  const [editorError, setEditorError] = useState("");
  const [editorConflictRefs, setEditorConflictRefs] = useState<MonitorReference[]>([]);
  const [draftTesting, setDraftTesting] = useState(false);
  const [draftTestResult, setDraftTestResult] = useState<MonitorTestResult | null>(null);

  const [savedTests, setSavedTests] = useState<Record<string, MonitorTestResult>>({});
  const [testingID, setTestingID] = useState<string | null>(null);
  const [busyID, setBusyID] = useState<string | null>(null);

  const [dupTarget, setDupTarget] = useState<NetworkMonitorView | null>(null);
  const [dupName, setDupName] = useState("");
  const [dupRuleID, setDupRuleID] = useState("");
  const [dupError, setDupError] = useState("");
  const [duplicating, setDuplicating] = useState(false);

  const load = useCallback(async (clearBanner = false) => {
    try {
      const items = await listMonitors();
      setMonitors(items);
      setLoadError("");
      if (clearBanner) {
        setError("");
        setConflictRefs([]);
      }
    } catch (e) {
      setLoadError(e instanceof Error ? e.message : "Failed to load monitors");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load(false);
  }, [load, refreshNonce]);

  const openCreate = (preset?: MonitorSavePayload) => {
    const next: MonitorDraftState = preset
      ? {
          ...preset,
          probes: preset.probes.map((p) => withProbeStatusText(p)),
        }
      : emptyDraft();
    setEditingID(null);
    setRuleIDEdited(Boolean(preset));
    setDraft(next);
    setEditorError("");
    setEditorConflictRefs([]);
    setDraftTestResult(null);
    setEditorOpen(true);
  };

  const openEdit = (m: NetworkMonitorView) => {
    const next = viewToDraft(m);
    setEditingID(m.id);
    setRuleIDEdited(true);
    setDraft(next);
    setEditorError("");
    setEditorConflictRefs([]);
    setDraftTestResult(null);
    setEditorOpen(true);
  };

  const handleExecutorChange = (executor: MonitorExecutor) => {
    setDraft((prev) => ({
      ...prev,
      executor,
      probes: prev.probes.map((p) => {
        if (p.type === "dns" && executor === "router_default" && (p.server || "carrier") === "carrier") {
          return { ...p, server: "1.1.1.1" };
        }
        return p;
      }),
    }));
  };

  const updateProbe = (index: number, patch: Partial<DraftProbe>) => {
    setDraft((prev) => {
      const nextProbes = prev.probes.map((p, i) => (i === index ? { ...p, ...patch } : p));
      return { ...prev, probes: nextProbes };
    });
  };

  const changeProbeType = (index: number, nextType: ProbeType) => {
    setDraft((prev) => {
      const existing = prev.probes[index];
      const fresh = withProbeStatusText(createEmptyProbe(nextType, prev.executor));
      if (existing?.name) {
        fresh.name = existing.name;
      }
      const nextProbes = prev.probes.map((p, i) => (i === index ? fresh : p));
      return { ...prev, probes: nextProbes };
    });
  };

  const addProbe = (type: ProbeType = "http") => {
    if (draft.probes.length >= 8) return;
    setDraft((prev) => ({
      ...prev,
      probes: [...prev.probes, withProbeStatusText(createEmptyProbe(type, prev.executor))],
    }));
  };

  const removeProbe = (index: number) => {
    if (draft.probes.length <= 1) return;
    setDraft((prev) => ({
      ...prev,
      probes: prev.probes.filter((_, i) => i !== index),
    }));
  };

  const handleSave = async () => {
    setSaving(true);
    setEditorError("");
    setEditorConflictRefs([]);
    setConflictRefs([]);
    try {
      const payload = buildValidatedPayload(draft);
      if (editingID) {
        await updateMonitor(editingID, payload);
      } else {
        await createMonitor(payload);
      }
      setEditorOpen(false);
      await load(true);
    } catch (e) {
      if (e instanceof ApiError) {
        setEditorError(e.message);
        const body = e.data as { used_by?: MonitorReference[] } | undefined;
        if (Array.isArray(body?.used_by)) {
          setEditorConflictRefs(body.used_by);
        }
      } else {
        setEditorError(e instanceof Error ? e.message : "Failed to save monitor");
      }
    } finally {
      setSaving(false);
    }
  };

  const handleTestDraft = async () => {
    setDraftTesting(true);
    setEditorError("");
    setEditorConflictRefs([]);
    setDraftTestResult(null);
    try {
      const res = await testDraftMonitor(buildValidatedPayload(draft));
      setDraftTestResult(res);
    } catch (e) {
      setEditorError(e instanceof Error ? e.message : "Draft test failed");
    } finally {
      setDraftTesting(false);
    }
  };

  const handleToggleEnabled = async (m: NetworkMonitorView) => {
    setBusyID(m.id);
    setError("");
    setConflictRefs([]);
    try {
      await updateMonitor(m.id, buildValidatedPayload({ ...viewToDraft(m), enabled: !m.enabled }));
      await load(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to update monitor state");
    } finally {
      setBusyID(null);
    }
  };

  const handleTestSaved = async (m: NetworkMonitorView) => {
    setTestingID(m.id);
    setError("");
    try {
      const res = await testSavedMonitor(m.id);
      setSavedTests((prev) => ({ ...prev, [m.id]: res }));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Probe test failed");
    } finally {
      setTestingID(null);
    }
  };

  const handleDelete = async (m: NetworkMonitorView) => {
    setBusyID(m.id);
    setError("");
    setConflictRefs([]);
    try {
      await deleteMonitor(m.id);
      await load();
    } catch (e) {
      if (e instanceof ApiError) {
        setError(e.message);
        const body = e.data as { used_by?: MonitorReference[] } | undefined;
        if (Array.isArray(body?.used_by)) {
          setConflictRefs(body.used_by);
        }
      } else {
        setError(e instanceof Error ? e.message : "Delete failed");
      }
    } finally {
      setBusyID(null);
    }
  };

  const openDuplicate = (m: NetworkMonitorView) => {
    setDupTarget(m);
    setDupName(`${m.name} Copy`);
    setDupRuleID(makeCopyRuleID(m.rule_id));
    setDupError("");
  };

  const handleDuplicate = async () => {
    if (!dupTarget) return;
    setDuplicating(true);
    setDupError("");
    try {
      await duplicateMonitor(dupTarget.id, dupName, dupRuleID);
      setDupTarget(null);
      await load();
    } catch (e) {
      setDupError(e instanceof Error ? e.message : "Duplicate failed");
    } finally {
      setDuplicating(false);
    }
  };

  const hasTCPProbe = useMemo(() => draft.probes.some((p) => p.type === "tcp"), [draft.probes]);
  const stockFailoverEnabled = Boolean(cellularSnapshot?.failover?.enable_switch);
  const hasEnabledCellularMonitor = useMemo(
    () => monitors.some((m) => m.enabled && m.config.executor === "router_cellular"),
    [monitors],
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold">Network Connectivity Monitors</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Zero-footprint router probes with SO_BINDTODEVICE cellular binding, hysteresis, and event triggers.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" size="sm" onClick={() => void load(true)}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
          <Button variant="outline" size="sm" onClick={() => openCreate(WAN_L7_PRESET)}>
            <Sparkles className="h-3.5 w-3.5" />
            WAN L7 Health (Recommended)
          </Button>
          <Button size="sm" onClick={() => openCreate()}>
            <Plus className="h-3.5 w-3.5" />
            New Monitor
          </Button>
        </div>
      </div>

      {stockFailoverEnabled && hasEnabledCellularMonitor && (
        <div className="flex items-start gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900 dark:border-amber-500/40 dark:bg-amber-950/35 dark:text-amber-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
          <div className="space-y-1">
            <div className="font-semibold">
              Stock GL.iNet Cellular Failover (NOD / kmwan) is currently enabled
            </div>
            <p className="text-amber-800 dark:text-amber-200/90">
              <code>cellular.failover_enabled</code> is <code>true</code> on Mudi 7. Custom Network Monitor failover
              rules may race with stock firmware SIM switching unless you coordinate thresholds or disable stock
              failover in Cellular Settings. Dashboard never modifies router failover config automatically.
            </p>
          </div>
        </div>
      )}

      <div className="flex items-start gap-2.5 rounded-lg border border-blue-200/80 bg-blue-50/70 px-4 py-2.5 text-xs text-blue-900 dark:border-blue-500/30 dark:bg-blue-950/30 dark:text-blue-200">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
        <p>
          <strong>SSH Topology Requirement:</strong> Probes run inside an active Dashboard → Mudi 7 SSH session. If
          the Dashboard connects solely over cellular WAN or Tailscale, a full cellular outage causes SSH disconnect (
          <code>router_unreachable</code>) rather than triggering SIM switch rules; use a LAN or out-of-band management
          path for cellular failover.
        </p>
      </div>

      {(error || loadError) && (
        <div className="space-y-1.5 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/40 dark:text-red-300">
          <div className="flex items-center gap-2 font-medium">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            <span>{error || loadError}</span>
          </div>
          {error && conflictRefs.length > 0 && (
            <div className="pl-6 text-[11px]">
              Referenced by:{" "}
              {conflictRefs.map((ref) => `${ref.name} (${ref.usage})`).join(", ")}
            </div>
          )}
        </div>
      )}

      {loading ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">Loading monitors...</p>
      ) : monitors.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center gap-3 py-10 text-center">
            <Activity className="h-8 w-8 text-slate-400" />
            <div className="space-y-1">
              <p className="text-sm font-medium">No Network Monitors configured yet</p>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Start with the dual-HTTP <strong>WAN L7 Health (Recommended)</strong> preset or create a custom
                multi-protocol monitor.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" onClick={() => openCreate(WAN_L7_PRESET)}>
                <Sparkles className="h-3.5 w-3.5" />
                WAN L7 Health (Recommended)
              </Button>
              <Button size="sm" onClick={() => openCreate()}>
                <Plus className="h-3.5 w-3.5" />
                New Monitor
              </Button>
            </div>
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-4">
          {monitors.map((m) => {
            const testRes = savedTests[m.id];
            return (
              <Card key={m.id}>
                <CardHeader className="pb-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <CardTitle className="text-base">{m.name}</CardTitle>
                        <Badge variant="outline" className="font-mono text-[11px]">
                          {m.rule_id}
                        </Badge>
                        <Badge variant={statusBadgeVariant(m.runtime.status)}>
                          {formatMonitorStatus(m.runtime.status)}
                        </Badge>
                        {m.runtime.paused_reason && (
                          <Badge variant="warning">
                            Paused: {formatMonitorPausedReason(m.runtime.paused_reason)}
                          </Badge>
                        )}
                        {m.runtime.slot > 0 && (
                          <Badge variant="secondary">
                            SIM {m.runtime.slot}
                            {m.runtime.interface ? ` · ${m.runtime.interface}` : ""}
                          </Badge>
                        )}
                      </div>
                      <CardDescription className="text-xs">
                        {m.config.executor} · {m.config.policy} · every {m.config.interval_sec}s · fail{" "}
                        {m.config.fail_threshold}× / recover {m.config.recover_threshold}× · grace{" "}
                        {m.config.post_switch_grace_sec}s
                        {m.config.repeat_interval_sec > 0 ? ` · repeat ${m.config.repeat_interval_sec}s` : ""}
                      </CardDescription>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <Switch
                        checked={m.enabled}
                        disabled={busyID === m.id}
                        onCheckedChange={() => void handleToggleEnabled(m)}
                        aria-label={`Toggle ${m.name}`}
                      />
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={testingID === m.id}
                        onClick={() => void handleTestSaved(m)}
                      >
                        <Play className="h-3.5 w-3.5" />
                        {testingID === m.id ? "Testing..." : "Test"}
                      </Button>
                      <Button size="sm" variant="outline" onClick={() => openDuplicate(m)}>
                        <Copy className="h-3.5 w-3.5" />
                        Duplicate
                      </Button>
                      <Button size="sm" variant="outline" onClick={() => openEdit(m)}>
                        <Pencil className="h-3.5 w-3.5" />
                        Edit
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busyID === m.id}
                        onClick={() => void handleDelete(m)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        Delete
                      </Button>
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="space-y-3 text-xs">
                  <div className="flex flex-wrap items-center gap-3 text-slate-600 dark:text-slate-400">
                    <span>
                      Reason: <strong>{formatMonitorReason(m.runtime.reason)}</strong>
                    </span>
                    <span>
                      Pass/Fail: {m.runtime.passed_count}/{m.runtime.failed_count}
                    </span>
                    <span>Failures streak: {m.runtime.consecutive_failures}</span>
                    <span>Latency: {m.runtime.latency_ms} ms</span>
                    <span>Loss: {m.runtime.packet_loss_pct}%</span>
                  </div>

                  {m.runtime.probes && m.runtime.probes.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                        Live Probe Diagnostics
                      </div>
                      <div className="grid gap-1.5">
                        {m.runtime.probes.map((p) => (
                          <ProbeDiagRow key={`${p.index}-${p.target}`} p={p} />
                        ))}
                      </div>
                    </div>
                  )}

                  {m.used_by && m.used_by.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">Used by rules:</span>
                      {m.used_by.map((ref) => (
                        <Badge key={`${ref.id}-${ref.usage}`} variant="outline" className="text-[11px]">
                          {ref.name} ({ref.usage})
                        </Badge>
                      ))}
                    </div>
                  )}

                  {testRes && (
                    <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <CheckCircle2 className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
                          <span className="font-semibold">On-Demand Test Result:</span>
                          <Badge variant={statusBadgeVariant(testRes.outcome)}>
                            {formatMonitorStatus(testRes.outcome)}
                          </Badge>
                          <span>{formatMonitorReason(testRes.reason)}</span>
                        </div>
                        <span className="font-mono text-[11px] text-slate-500">
                          {testRes.interface || "default"} · {testRes.duration_ms} ms
                        </span>
                      </div>
                      {testRes.message && <p className="text-slate-600 dark:text-slate-400">{testRes.message}</p>}
                      {testRes.probes && testRes.probes.length > 0 && (
                        <div className="grid gap-1.5">
                          {testRes.probes.map((p) => (
                            <ProbeDiagRow key={`test-${p.index}-${p.target}`} p={p} />
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      {/* Create / Edit Monitor Dialog */}
      <Dialog
        open={editorOpen}
        onOpenChange={setEditorOpen}
        title={editingID ? "Edit Network Monitor" : "New Network Monitor"}
        description="Configure passive cellular or router-default L3/L4/L7 probes (zero files written on Mudi 7)."
        maxWidthClass="max-w-3xl"
      >
        <div className="space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => {
                const next: MonitorDraftState = {
                  ...WAN_L7_PRESET,
                  probes: WAN_L7_PRESET.probes.map((p) => withProbeStatusText(p)),
                };
                setDraft(next);
                setRuleIDEdited(true);
              }}
            >
              <Sparkles className="h-3.5 w-3.5" />
              Apply WAN L7 Health (Recommended)
            </Button>
            <label className="inline-flex items-center gap-2 font-medium">
              <Switch
                checked={Boolean(draft.enabled)}
                onCheckedChange={(checked) => setDraft((d) => ({ ...d, enabled: checked }))}
              />
              Enabled
            </label>
          </div>

          {editorError && (
            <div className="space-y-1 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-red-700 dark:border-red-500/40 dark:bg-red-950/40 dark:text-red-300">
              <div>{editorError}</div>
              {editorConflictRefs.length > 0 && (
                <div className="text-[11px]">
                  Referenced by:{" "}
                  {editorConflictRefs.map((ref) => `${ref.name} (${ref.usage})`).join(", ")}
                </div>
              )}
            </div>
          )}

          <div className="grid gap-3 md:grid-cols-2">
            <label className="space-y-1">
              <span className="font-medium">Name</span>
              <Input
                value={draft.name}
                onChange={(e) => {
                  const name = e.target.value;
                  setDraft((d) => ({
                    ...d,
                    name,
                    rule_id: ruleIDEdited ? d.rule_id : slugifyRuleID(name),
                  }));
                }}
                placeholder="WAN Health"
              />
            </label>
            <label className="space-y-1">
              <span className="font-medium">Rule ID</span>
              <Input
                value={draft.rule_id}
                onChange={(e) => {
                  setRuleIDEdited(true);
                  setDraft((d) => ({ ...d, rule_id: e.target.value }));
                }}
                placeholder="wan_health"
                className="font-mono"
              />
            </label>
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            <label className="space-y-1">
              <span className="font-medium">Executor</span>
              <Select
                value={draft.executor}
                onChange={(e) => handleExecutorChange(e.target.value as MonitorExecutor)}
              >
                <option value="router_cellular">router_cellular (SO_BINDTODEVICE on rmnet_data*)</option>
                <option value="router_default">router_default (OS default route)</option>
              </Select>
            </label>
            <label className="space-y-1">
              <span className="font-medium">Aggregation Policy</span>
              <Select
                value={draft.policy}
                onChange={(e) => setDraft((d) => ({ ...d, policy: e.target.value as MonitorPolicy }))}
              >
                <option value="any_pass">any_pass (healthy if ≥ 1 probe passes)</option>
                <option value="all_pass">all_pass (strict: every probe must pass)</option>
              </Select>
            </label>
          </div>

          <div className="grid gap-3 grid-cols-2 md:grid-cols-5">
            <label className="space-y-1">
              <span className="font-medium">Interval (s)</span>
              <Input
                type="number"
                min={5}
                max={300}
                value={draft.interval_sec}
                onChange={(e) => setDraft((d) => ({ ...d, interval_sec: Number(e.target.value) || 5 }))}
              />
            </label>
            <label className="space-y-1">
              <span className="font-medium">Fail Threshold</span>
              <Input
                type="number"
                min={1}
                max={20}
                value={draft.fail_threshold}
                onChange={(e) => setDraft((d) => ({ ...d, fail_threshold: Number(e.target.value) || 1 }))}
              />
            </label>
            <label className="space-y-1">
              <span className="font-medium">Recover Threshold</span>
              <Input
                type="number"
                min={1}
                max={20}
                value={draft.recover_threshold}
                onChange={(e) => setDraft((d) => ({ ...d, recover_threshold: Number(e.target.value) || 1 }))}
              />
            </label>
            <label className="space-y-1">
              <span className="font-medium">Switch Grace (s)</span>
              <Input
                type="number"
                min={0}
                max={180}
                value={draft.post_switch_grace_sec}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, post_switch_grace_sec: Math.max(0, Number(e.target.value) || 0) }))
                }
              />
            </label>
            <label className="space-y-1">
              <span className="font-medium">Repeat Alert (s)</span>
              <Input
                type="number"
                min={0}
                max={86400}
                value={draft.repeat_interval_sec}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, repeat_interval_sec: Math.max(0, Number(e.target.value) || 0) }))
                }
              />
            </label>
          </div>

          {stockFailoverEnabled && draft.enabled && draft.executor === "router_cellular" && (
            <div className="flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900 dark:border-amber-500/40 dark:bg-amber-950/35 dark:text-amber-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
              <p>
                <strong>Stock Cellular Failover Enabled:</strong> <code>cellular.failover_enabled</code> is{" "}
                <code>true</code> on Mudi 7. Coordinate failover thresholds with stock firmware or disable stock
                failover in Cellular Settings to avoid competing SIM switches.
              </p>
            </div>
          )}

          {hasTCPProbe && (
            <div className="flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900 dark:border-amber-500/40 dark:bg-amber-950/35 dark:text-amber-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
              <p>
                <strong>TCP Probe L4 Notice:</strong> TCP only checks L4 <code>SYN-ACK</code> handshake and cannot
                detect carrier L7 DPI quota-exhaustion redirects or captive portals. Do not pair <code>tcp</code> with{" "}
                <code>http</code> under <code>any_pass</code> if you expect HTTP failures to trigger SIM failover.
              </p>
            </div>
          )}

          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold">Probes ({draft.probes.length}/8)</span>
              <div className="flex flex-wrap gap-1.5">
                {(["http", "dns", "icmp", "tcp"] as ProbeType[]).map((pt) => (
                  <Button
                    key={pt}
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={draft.probes.length >= 8}
                    onClick={() => addProbe(pt)}
                  >
                    + {pt.toUpperCase()}
                  </Button>
                ))}
              </div>
            </div>

            <div className="space-y-2.5">
              {draft.probes.map((probe, idx) => (
                <div
                  key={idx}
                  className="space-y-2 rounded-lg border border-slate-200 p-3 dark:border-slate-800"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Select
                        value={probe.type}
                        onChange={(e) => changeProbeType(idx, e.target.value as ProbeType)}
                        className="w-28"
                      >
                        <option value="http">HTTP</option>
                        <option value="dns">DNS</option>
                        <option value="icmp">ICMP</option>
                        <option value="tcp">TCP</option>
                      </Select>
                      <Input
                        value={probe.name || ""}
                        onChange={(e) => updateProbe(idx, { name: e.target.value })}
                        placeholder="Optional label"
                        className="w-44"
                      />
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      disabled={draft.probes.length <= 1}
                      onClick={() => removeProbe(idx)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>

                  {probe.type === "http" && (
                    <div className="grid gap-2 md:grid-cols-4">
                      <Input
                        className="md:col-span-2"
                        value={probe.url || ""}
                        onChange={(e) => updateProbe(idx, { url: e.target.value })}
                        placeholder="https://cp.cloudflare.com/generate_204"
                      />
                      <Select
                        value={probe.method || "HEAD"}
                        onChange={(e) => updateProbe(idx, { method: e.target.value as "GET" | "HEAD" })}
                      >
                        <option value="HEAD">HEAD</option>
                        <option value="GET">GET</option>
                      </Select>
                      <Input
                        value={probe.expectedStatusesText ?? ""}
                        onChange={(e) =>
                          updateProbe(idx, { expectedStatusesText: e.target.value })
                        }
                        placeholder="200, 204"
                      />
                    </div>
                  )}

                  {probe.type === "dns" && (
                    <div className="grid gap-2 md:grid-cols-4">
                      <Input
                        value={probe.query_name || ""}
                        onChange={(e) => updateProbe(idx, { query_name: e.target.value })}
                        placeholder="example.com"
                      />
                      <Select
                        value={probe.record_type || "A"}
                        onChange={(e) => updateProbe(idx, { record_type: e.target.value as "A" | "AAAA" })}
                      >
                        <option value="A">A</option>
                        <option value="AAAA">AAAA</option>
                      </Select>
                      <Input
                        value={probe.server || ""}
                        onChange={(e) => updateProbe(idx, { server: e.target.value })}
                        placeholder={draft.executor === "router_cellular" ? "carrier or 1.1.1.1" : "1.1.1.1"}
                      />
                      <Select
                        value={probe.transport || "udp"}
                        onChange={(e) => updateProbe(idx, { transport: e.target.value as "udp" | "tcp" })}
                      >
                        <option value="udp">UDP</option>
                        <option value="tcp">TCP</option>
                      </Select>
                    </div>
                  )}

                  {probe.type === "icmp" && (
                    <div className="grid gap-2 md:grid-cols-3">
                      <Input
                        value={probe.target || ""}
                        onChange={(e) => updateProbe(idx, { target: e.target.value })}
                        placeholder="1.1.1.1"
                      />
                      <Input
                        type="number"
                        min={1}
                        max={5}
                        value={probe.count ?? 3}
                        onChange={(e) => updateProbe(idx, { count: Number(e.target.value) || 3 })}
                        placeholder="Count (1-5)"
                      />
                      <Input
                        type="number"
                        min={0}
                        max={99}
                        value={probe.max_loss_pct ?? 99}
                        onChange={(e) => updateProbe(idx, { max_loss_pct: Math.max(0, Number(e.target.value) || 0) })}
                        placeholder="Max loss %"
                      />
                    </div>
                  )}

                  {probe.type === "tcp" && (
                    <div className="grid gap-2 md:grid-cols-2">
                      <Input
                        value={probe.host || ""}
                        onChange={(e) => updateProbe(idx, { host: e.target.value })}
                        placeholder="1.1.1.1"
                      />
                      <Input
                        type="number"
                        min={1}
                        max={65535}
                        value={probe.port ?? 443}
                        onChange={(e) => updateProbe(idx, { port: Number(e.target.value) || 443 })}
                        placeholder="443"
                      />
                    </div>
                  )}

                  <div className="grid gap-2 md:grid-cols-2">
                    <label className="flex items-center justify-between gap-2 text-[11px] text-slate-500">
                      <span>Timeout (s)</span>
                      <Input
                        type="number"
                        min={1}
                        max={probe.type === "http" ? 15 : 10}
                        value={probe.timeout_sec ?? (probe.type === "http" ? 5 : 3)}
                        onChange={(e) => updateProbe(idx, { timeout_sec: Number(e.target.value) || 1 })}
                        className="w-24"
                      />
                    </label>
                    <label className="flex items-center justify-between gap-2 text-[11px] text-slate-500">
                      <span>Degraded &gt; Latency (ms, 0=off)</span>
                      <Input
                        type="number"
                        min={0}
                        max={60000}
                        value={probe.max_latency_ms ?? 0}
                        onChange={(e) =>
                          updateProbe(idx, { max_latency_ms: Math.max(0, Number(e.target.value) || 0) })
                        }
                        className="w-28"
                      />
                    </label>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {draftTestResult && (
            <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-semibold">Draft Test:</span>
                  <Badge variant={statusBadgeVariant(draftTestResult.outcome)}>
                    {formatMonitorStatus(draftTestResult.outcome)}
                  </Badge>
                  <span>{formatMonitorReason(draftTestResult.reason)}</span>
                </div>
                <span className="font-mono text-[11px] text-slate-500">
                  {draftTestResult.interface || "default"} · {draftTestResult.duration_ms} ms
                </span>
              </div>
              {draftTestResult.message && <p>{draftTestResult.message}</p>}
              {draftTestResult.probes && (
                <div className="grid gap-1.5">
                  {draftTestResult.probes.map((p) => (
                    <ProbeDiagRow key={`draft-test-${p.index}-${p.target}`} p={p} />
                  ))}
                </div>
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
            <Button type="button" variant="outline" disabled={draftTesting} onClick={() => void handleTestDraft()}>
              <Play className="h-3.5 w-3.5" />
              {draftTesting ? "Testing Draft..." : "Test Draft (Non-Mutating)"}
            </Button>
            <div className="flex items-center gap-2">
              <Button type="button" variant="ghost" onClick={() => setEditorOpen(false)}>
                Cancel
              </Button>
              <Button type="button" disabled={saving} onClick={() => void handleSave()}>
                {saving ? "Saving..." : editingID ? "Save Changes" : "Create Monitor"}
              </Button>
            </div>
          </div>
        </div>
      </Dialog>

      {/* Duplicate Modal */}
      <Dialog
        open={Boolean(dupTarget)}
        onOpenChange={(open) => !open && setDupTarget(null)}
        title="Duplicate Network Monitor"
        description="Provide a unique name and rule_id for the copy."
        maxWidthClass="max-w-md"
      >
        <div className="space-y-3 text-xs">
          {dupError && (
            <div className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-red-700 dark:border-red-500/40 dark:bg-red-950/40 dark:text-red-300">
              {dupError}
            </div>
          )}
          <label className="block space-y-1">
            <span className="font-medium">Name</span>
            <Input value={dupName} onChange={(e) => setDupName(e.target.value)} />
          </label>
          <label className="block space-y-1">
            <span className="font-medium">Rule ID</span>
            <Input value={dupRuleID} onChange={(e) => setDupRuleID(e.target.value)} className="font-mono" />
          </label>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="ghost" onClick={() => setDupTarget(null)}>
              Cancel
            </Button>
            <Button type="button" disabled={duplicating} onClick={() => void handleDuplicate()}>
              {duplicating ? "Duplicating..." : "Duplicate"}
            </Button>
          </div>
        </div>
      </Dialog>
    </div>
  );
}
