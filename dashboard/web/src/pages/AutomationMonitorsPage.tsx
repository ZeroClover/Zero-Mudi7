import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Copy,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Trash2,
} from "lucide-react";
import {
  formatLocalDateTime,
  formatMonitorExecutor,
  formatMonitorPausedReason,
  formatMonitorPolicy,
  formatMonitorReason,
  formatMonitorStatus,
} from "@/lib/format";
import { useLiveSelector } from "@/lib/liveStore";
import {
  createMonitor,
  deleteMonitor,
  duplicateMonitor,
  listMonitors,
  testDraftMonitor,
  testSavedMonitor,
  updateMonitor,
  WAN_L7_PRESET,
  type MonitorReference,
  type MonitorSavePayload,
  type MonitorTestResult,
  type NetworkMonitorView,
} from "@/lib/monitors";
import { extractConflictRefs, formatConflictMessage } from "@/lib/ui";
import { cn } from "@/lib/utils";
import { isValidRuleID, makeCopyRuleID, slugifyRuleID } from "@/lib/webhooks";
import {
  ConfiguredProbeRow,
  MonitorTestResultCard,
  ProbeDiagnosticRow,
  monitorStatusBadgeVariant,
} from "@/components/monitors/MonitorDiagnosticRows";
import {
  MonitorEditor,
  buildValidatedMonitorPayload,
  createEmptyMonitorDraft,
  monitorViewToDraft,
  presetToMonitorDraft,
  type MonitorDraftState,
} from "@/components/monitors/MonitorEditor";
import { AlertBanner } from "@/components/ui/alert-banner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { HelpPopover } from "@/components/ui/help-popover";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/table";

function statusDotClass(m: NetworkMonitorView): string {
  if (!m.enabled) return "bg-slate-300 dark:bg-slate-600";
  if (m.runtime.paused_reason) return "bg-amber-500";
  switch (m.runtime.status) {
    case "online":
      return "bg-emerald-500";
    case "degraded":
      return "bg-amber-500";
    case "offline":
      return "bg-red-500";
    default:
      return "bg-slate-400 dark:bg-slate-500";
  }
}

function buildConfigSummary(m: NetworkMonitorView): string {
  const parts: string[] = [
    formatMonitorExecutor(m.config.executor),
    formatMonitorPolicy(m.config.policy),
    `Every ${m.config.interval_sec}s`,
    `Offline after ${m.config.fail_threshold}×, online after ${m.config.recover_threshold}×`,
  ];
  if (m.config.executor === "router_cellular" && m.config.post_switch_grace_sec > 0) {
    parts.push(`${m.config.post_switch_grace_sec}s switch grace`);
  }
  if (m.config.repeat_interval_sec > 0) {
    parts.push(`Repeats every ${m.config.repeat_interval_sec}s`);
  }
  return parts.join(" · ");
}

export function AutomationMonitorsPage() {
  const refreshNonce = useLiveSelector((s) => s.monitorsNonce);
  const stockFailoverEnabled = useLiveSelector((s) => s.failoverEnabled);
  const [monitors, setMonitors] = useState<NetworkMonitorView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [loadError, setLoadError] = useState("");

  // Full-page Monitor Editor state
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingID, setEditingID] = useState<string | null>(null);
  const [editingUsedBy, setEditingUsedBy] = useState<MonitorReference[]>([]);
  const [ruleIDEdited, setRuleIDEdited] = useState(false);
  const [draft, setDraft] = useState<MonitorDraftState>(createEmptyMonitorDraft);
  const [saving, setSaving] = useState(false);
  const [editorError, setEditorError] = useState("");
  const [editorConflictRefs, setEditorConflictRefs] = useState<MonitorReference[]>([]);
  const [draftTesting, setDraftTesting] = useState(false);
  const [draftTestResult, setDraftTestResult] = useState<MonitorTestResult | null>(null);

  // Saved-card action state
  const [savedTests, setSavedTests] = useState<Record<string, MonitorTestResult>>({});
  const [testingID, setTestingID] = useState<string | null>(null);
  const [busyID, setBusyID] = useState<string | null>(null);

  // Duplicate modal state
  const [dupTarget, setDupTarget] = useState<NetworkMonitorView | null>(null);
  const [dupName, setDupName] = useState("");
  const [dupRuleID, setDupRuleID] = useState("");
  const [dupRuleIDTouched, setDupRuleIDTouched] = useState(false);
  const [dupError, setDupError] = useState("");
  const [duplicating, setDuplicating] = useState(false);

  const load = useCallback(async (clearBanner = false) => {
    try {
      const items = await listMonitors();
      setMonitors(items);
      setLoadError("");
      if (clearBanner) {
        setError("");
      }
    } catch (e) {
      setLoadError(e instanceof Error ? e.message : "Failed to load network monitors");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load(false);
  }, [load, refreshNonce]);

  const openCreate = (preset?: MonitorSavePayload) => {
    setEditingID(null);
    setEditingUsedBy([]);
    setRuleIDEdited(Boolean(preset));
    setDraft(preset ? presetToMonitorDraft(preset) : createEmptyMonitorDraft());
    setEditorError("");
    setEditorConflictRefs([]);
    setDraftTestResult(null);
    setEditorOpen(true);
  };

  const openEdit = (m: NetworkMonitorView) => {
    setEditingID(m.id);
    setEditingUsedBy(m.used_by || []);
    setRuleIDEdited(true);
    setDraft(monitorViewToDraft(m));
    setEditorError("");
    setEditorConflictRefs([]);
    setDraftTestResult(null);
    setEditorOpen(true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setEditorError("");
    setEditorConflictRefs([]);
    try {
      const payload = buildValidatedMonitorPayload(draft, { isDraftTest: false });
      if (editingID) {
        await updateMonitor(editingID, payload);
      } else {
        await createMonitor(payload);
      }
      setEditorOpen(false);
      await load(true);
    } catch (err) {
      setEditorError(err instanceof Error ? err.message : "Failed to save network monitor");
      setEditorConflictRefs(extractConflictRefs<MonitorReference>(err));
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
      const res = await testDraftMonitor(buildValidatedMonitorPayload(draft, { isDraftTest: true }));
      setDraftTestResult(res);
    } catch (err) {
      setEditorError(err instanceof Error ? err.message : "Configuration check failed");
    } finally {
      setDraftTesting(false);
    }
  };

  const handleToggleEnabled = async (m: NetworkMonitorView) => {
    setBusyID(m.id);
    setError("");
    try {
      const nextDraft: MonitorDraftState = { ...monitorViewToDraft(m), enabled: !m.enabled };
      await updateMonitor(m.id, buildValidatedMonitorPayload(nextDraft, { isDraftTest: false }));
      await load(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update monitor state");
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
    } catch (err) {
      setError(err instanceof Error ? err.message : "Live check failed");
    } finally {
      setTestingID(null);
    }
  };

  const dismissSavedTest = (id: string) => {
    setSavedTests((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
  };

  const handleDelete = async (m: NetworkMonitorView) => {
    if (!window.confirm(`Delete network monitor "${m.name}" (${m.rule_id})?`)) return;
    setBusyID(m.id);
    setError("");
    try {
      await deleteMonitor(m.id);
      dismissSavedTest(m.id);
      await load();
    } catch (err) {
      setError(
        formatConflictMessage(
          err,
          "Failed to delete network monitor",
          (refs) => `Cannot delete "${m.name}": referenced by ${refs || "active automation rules"}.`,
          (r) => `${r.name} (${r.usage === "expression" ? "Condition" : "Trigger"})`,
        ),
      );
    } finally {
      setBusyID(null);
    }
  };

  const openDuplicate = (m: NetworkMonitorView) => {
    setDupTarget(m);
    setDupName(`${m.name} (Copy)`);
    setDupRuleID(makeCopyRuleID(m.rule_id));
    setDupRuleIDTouched(false);
    setDupError("");
  };

  const handleDuplicate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!dupTarget) return;
    const trimmedRuleID = dupRuleID.trim();
    if (!isValidRuleID(trimmedRuleID)) {
      setDupError(
        "Rule ID must be 1–64 characters using lowercase letters, digits, and underscores without leading or trailing underscores.",
      );
      return;
    }
    setDuplicating(true);
    setDupError("");
    try {
      await duplicateMonitor(dupTarget.id, dupName.trim(), trimmedRuleID);
      setDupTarget(null);
      await load();
    } catch (err) {
      setDupError(err instanceof Error ? err.message : "Failed to duplicate monitor");
    } finally {
      setDuplicating(false);
    }
  };

  const hasEnabledCellularMonitor = useMemo(
    () => monitors.some((m) => m.enabled && m.config.executor === "router_cellular"),
    [monitors],
  );

  const trimmedDupRuleID = dupRuleID.trim();
  const dupRuleIDValid = isValidRuleID(trimmedDupRuleID);

  if (editorOpen) {
    return (
      <MonitorEditor
        editingID={editingID}
        usedBy={editingUsedBy}
        draft={draft}
        ruleIDEdited={ruleIDEdited}
        stockFailoverEnabled={stockFailoverEnabled}
        saving={saving}
        editorError={editorError}
        editorConflictRefs={editorConflictRefs}
        draftTesting={draftTesting}
        draftTestResult={draftTestResult}
        onChangeDraft={setDraft}
        onMarkRuleIDEdited={setRuleIDEdited}
        onApplyPreset={() => {
          setDraft(presetToMonitorDraft(WAN_L7_PRESET));
          setRuleIDEdited(true);
          setEditorError("");
          setDraftTestResult(null);
        }}
        onTestDraft={() => void handleTestDraft()}
        onDismissTestResult={() => setDraftTestResult(null)}
        onCancel={() => setEditorOpen(false)}
        onSave={handleSave}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-1.5">
            <h2 className="text-base font-semibold">Network Monitors</h2>
            <HelpPopover
              text="Probes run directly on the Mudi 7 router over SSH without writing files to flash. For automated SIM failover during a cellular outage, ensure Settings → Router Pool includes a LAN or out-of-band SSH path."
              label="How network monitors run"
            />
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Continuous HTTP, DNS, ICMP, and TCP health checks executed from the router to drive alerts and failover
            rules.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" size="sm" onClick={() => void load(true)}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
          <Button size="sm" onClick={() => openCreate()}>
            <Plus className="h-3.5 w-3.5" />
            New Monitor
          </Button>
        </div>
      </div>

      {stockFailoverEnabled && hasEnabledCellularMonitor && (
        <AlertBanner
          variant="warning"
          icon={<AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />}
          className="items-start gap-2.5 py-3"
        >
          <div className="space-y-1">
            <div className="font-semibold">Router built-in cellular failover is enabled</div>
            <p className="text-amber-800 dark:text-amber-200/90">
              GL.iNet firmware failover is active on the router. If automation rules switch SIM slots on monitor
              events, coordinate their thresholds or disable built-in failover on the{" "}
              <Link to="/" className="font-medium underline underline-offset-2">
                Cellular
              </Link>{" "}
              page to prevent competing switches.
            </p>
          </div>
        </AlertBanner>
      )}

      {(error || loadError) && (
        <AlertBanner icon={<ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />} className="items-start py-3">
          {error || loadError}
        </AlertBanner>
      )}

      {loading ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">Loading network monitors…</p>
      ) : monitors.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center gap-3.5 py-12 text-center">
            <div className="flex h-10 w-10 items-center justify-center rounded-full bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400">
              <Activity className="h-5 w-5" />
            </div>
            <div className="max-w-md space-y-1">
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                No network monitors configured
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Monitor cellular or WAN connectivity using router-side HTTP, DNS, ICMP, or TCP health checks. Start
                from scratch or load the dual-HTTP WAN failover preset.
              </p>
            </div>
            <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
              <Button size="sm" onClick={() => openCreate()}>
                <Plus className="h-3.5 w-3.5" />
                New Monitor
              </Button>
              <Button size="sm" variant="outline" onClick={() => openCreate(WAN_L7_PRESET)}>
                <Sparkles className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
                Use WAN L7 Health Preset
              </Button>
            </div>
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-4">
          {monitors.map((m) => {
            const testRes = savedTests[m.id];
            const hasLiveProbes = m.enabled && m.runtime.probes && m.runtime.probes.length > 0;
            const hasICMPProbe = m.config.probes.some((p) => p.type === "icmp");
            const showUnhealthyReason =
              m.runtime.status !== "online" || (Boolean(m.runtime.reason) && m.runtime.reason !== "none");
            const showNoProbeFailure =
              m.enabled &&
              !hasLiveProbes &&
              Boolean(m.runtime.last_checked_at) &&
              Boolean(m.runtime.reason) &&
              m.runtime.reason !== "none";

            return (
              <Card key={m.id}>
                <CardHeader className="pb-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={cn("h-2.5 w-2.5 shrink-0 rounded-full", statusDotClass(m))}
                          aria-hidden="true"
                        />
                        <CardTitle className="text-base">{m.name}</CardTitle>

                        {!m.enabled ? (
                          <Badge variant="secondary">Disabled</Badge>
                        ) : m.runtime.paused_reason ? (
                          <>
                            {m.runtime.status !== "unknown" && (
                              <Badge variant={monitorStatusBadgeVariant(m.runtime.status)}>
                                {formatMonitorStatus(m.runtime.status)}
                              </Badge>
                            )}
                            <Badge variant="warning">
                              Paused · {formatMonitorPausedReason(m.runtime.paused_reason)}
                            </Badge>
                          </>
                        ) : m.runtime.status === "unknown" ? (
                          <Badge variant="secondary">Pending</Badge>
                        ) : (
                          <Badge variant={monitorStatusBadgeVariant(m.runtime.status)}>
                            {formatMonitorStatus(m.runtime.status)}
                          </Badge>
                        )}

                        <Badge variant="outline" className="font-mono text-[11px]">
                          {m.rule_id}
                        </Badge>

                        {m.enabled && m.config.executor === "router_cellular" && m.runtime.slot > 0 && (
                          <Badge variant="secondary">
                            SIM {m.runtime.slot}
                            {m.runtime.interface ? ` · ${m.runtime.interface}` : ""}
                          </Badge>
                        )}
                      </div>

                      <CardDescription className="text-xs">{buildConfigSummary(m)}</CardDescription>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <Switch
                        checked={m.enabled}
                        disabled={busyID === m.id}
                        onCheckedChange={() => void handleToggleEnabled(m)}
                        aria-label={`Toggle ${m.name}`}
                      />
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={testingID === m.id}
                        onClick={() => void handleTestSaved(m)}
                        className="ml-1"
                      >
                        <Play className="h-3.5 w-3.5" />
                        {testingID === m.id ? "Testing…" : "Test"}
                      </Button>
                      <Button size="sm" variant="outline" onClick={() => openEdit(m)}>
                        Edit
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        title="Duplicate monitor"
                        aria-label={`Duplicate ${m.name}`}
                        onClick={() => openDuplicate(m)}
                      >
                        <Copy className="h-3.5 w-3.5" />
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        title="Delete monitor"
                        aria-label={`Delete ${m.name}`}
                        disabled={busyID === m.id}
                        className="text-red-600 hover:text-red-700 dark:text-red-400 dark:hover:text-red-300"
                        onClick={() => void handleDelete(m)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                </CardHeader>

                <CardContent className="space-y-3 text-xs">
                  {hasLiveProbes ? (
                    <>
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-600 dark:text-slate-400">
                        {showUnhealthyReason && (
                          <span
                            className={cn(
                              "font-medium",
                              m.runtime.status === "offline"
                                ? "text-red-600 dark:text-red-400"
                                : "text-amber-700 dark:text-amber-300",
                            )}
                          >
                            {formatMonitorReason(m.runtime.reason)}
                          </span>
                        )}
                        <span>
                          {m.runtime.passed_count}/{m.runtime.passed_count + m.runtime.failed_count} probes passing
                        </span>
                        {m.runtime.consecutive_failures > 0 && (
                          <span className="font-medium text-red-600 dark:text-red-400">
                            Failure streak: {m.runtime.consecutive_failures}/{m.config.fail_threshold}
                          </span>
                        )}
                        {m.runtime.passed_count > 0 && (
                          <span className="font-mono tabular-nums">Max latency: {m.runtime.latency_ms} ms</span>
                        )}
                        {(hasICMPProbe || m.runtime.packet_loss_pct > 0) && (
                          <span className="font-mono tabular-nums">Packet loss: {m.runtime.packet_loss_pct}%</span>
                        )}
                        {m.runtime.last_checked_at && (
                          <span className="ml-auto text-[11px] text-slate-400 dark:text-slate-500">
                            Checked {formatLocalDateTime(m.runtime.last_checked_at)}
                          </span>
                        )}
                      </div>

                      <div className="space-y-1.5">
                        {m.runtime.probes.map((p) => (
                          <ProbeDiagnosticRow key={`${p.index}-${p.target}`} p={p} />
                        ))}
                      </div>
                    </>
                  ) : (
                    <>
                      {showNoProbeFailure && (
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-600 dark:text-slate-400">
                          <span className="font-medium text-red-600 dark:text-red-400">
                            {formatMonitorReason(m.runtime.reason)}
                          </span>
                          {m.runtime.consecutive_failures > 0 && (
                            <span className="font-medium text-red-600 dark:text-red-400">
                              Failure streak: {m.runtime.consecutive_failures}/{m.config.fail_threshold}
                            </span>
                          )}
                          {m.runtime.last_checked_at && (
                            <span className="ml-auto text-[11px] text-slate-400 dark:text-slate-500">
                              Checked {formatLocalDateTime(m.runtime.last_checked_at)}
                            </span>
                          )}
                        </div>
                      )}

                      <div className="space-y-1.5">
                        {m.config.probes.map((probe, idx) => (
                          <ConfiguredProbeRow
                            key={`${m.id}-cfg-${idx}`}
                            probe={probe}
                            statusLabel={
                              m.enabled && !m.runtime.paused_reason && !showNoProbeFailure
                                ? "Awaiting check"
                                : undefined
                            }
                          />
                        ))}
                      </div>
                    </>
                  )}

                  {m.used_by && m.used_by.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">Linked rules:</span>
                      {m.used_by.map((ref, idx) => (
                        <Badge key={`${ref.id}-${ref.usage}-${idx}`} variant="secondary" className="text-[11px]">
                          {ref.name} ({ref.usage === "expression" ? "Condition" : "Trigger"})
                        </Badge>
                      ))}
                    </div>
                  )}

                  {testRes && (
                    <MonitorTestResultCard
                      title="Live Check Result"
                      result={testRes}
                      onDismiss={() => dismissSavedTest(m.id)}
                      keyPrefix={`test-${m.id}`}
                    />
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      {/* Duplicate Monitor Modal */}
      <Dialog
        open={Boolean(dupTarget)}
        onOpenChange={(open) => !open && setDupTarget(null)}
        title="Duplicate Network Monitor"
        description="Create a copy with a new display name and unique Rule ID."
        maxWidthClass="max-w-md"
      >
        <form onSubmit={handleDuplicate} className="space-y-4 text-xs">
          {dupError && <AlertBanner className="rounded-md px-3 py-2">{dupError}</AlertBanner>}

          <div>
            <label
              htmlFor="dup-monitor-name"
              className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Monitor Name
            </label>
            <Input
              id="dup-monitor-name"
              value={dupName}
              onChange={(e) => {
                const val = e.target.value;
                setDupName(val);
                if (!dupRuleIDTouched) {
                  setDupRuleID(slugifyRuleID(val));
                }
              }}
              required
              placeholder="Monitor name"
              className="rounded-lg"
            />
          </div>

          <div>
            <label
              htmlFor="dup-monitor-rule-id"
              className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Rule ID
            </label>
            <Input
              id="dup-monitor-rule-id"
              value={dupRuleID}
              onChange={(e) => {
                setDupRuleIDTouched(true);
                setDupRuleID(e.target.value.toLowerCase());
              }}
              required
              placeholder="Rule ID"
              className="rounded-lg font-mono text-xs"
            />
            <p
              className={cn(
                "mt-1 text-[11px]",
                trimmedDupRuleID.length === 0
                  ? "text-slate-500 dark:text-slate-400"
                  : dupRuleIDValid
                    ? "text-emerald-600 dark:text-emerald-400"
                    : "text-red-600 dark:text-red-400",
              )}
            >
              {trimmedDupRuleID.length === 0
                ? "1–64 chars: a-z, 0-9, _ (no leading or trailing _)"
                : dupRuleIDValid
                  ? `Valid identifier · monitor.rule_id eq "${trimmedDupRuleID}"`
                  : "Use 1–64 lowercase letters, digits, or underscores (no leading/trailing _)"}
            </p>
          </div>

          <div className="flex justify-end gap-2 pt-1">
            <Button type="button" variant="ghost" disabled={duplicating} onClick={() => setDupTarget(null)}>
              Cancel
            </Button>
            <Button type="submit" disabled={duplicating || !dupName.trim() || !dupRuleIDValid}>
              {duplicating ? "Duplicating…" : "Duplicate"}
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}
