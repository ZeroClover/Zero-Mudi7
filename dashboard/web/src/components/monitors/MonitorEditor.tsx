import { useCallback, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ArrowDown,
  ArrowLeft,
  ArrowUp,
  ChevronDown,
  Globe,
  Info,
  Network,
  Play,
  Plug,
  Plus,
  Radio,
  Search,
  Sparkles,
  Trash2,
} from "lucide-react";
import {
  createEmptyProbe,
  WAN_L7_PRESET,
  type MonitorExecutor,
  type MonitorPolicy,
  type MonitorReference,
  type MonitorSavePayload,
  type MonitorTestResult,
  type NetworkMonitorView,
  type ProbeInput,
  type ProbeType,
} from "@/lib/monitors";
import { moveArrayItem, usePopoverDismiss } from "@/lib/ui";
import { cn } from "@/lib/utils";
import { isValidRuleID, slugifyRuleID } from "@/lib/webhooks";
import { RuleSelect } from "@/components/rules/RuleSelect";
import { AlertBanner } from "@/components/ui/alert-banner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { HelpPopover } from "@/components/ui/help-popover";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/table";
import { MonitorTestResultCard } from "./MonitorDiagnosticRows";

export interface MonitorDraftProbe {
  type: ProbeType;
  name: string;
  timeoutSec: string;
  maxLatencyMs: string;
  // HTTP
  url: string;
  method: "GET" | "HEAD";
  expectedStatusesText: string;
  // DNS
  queryName: string;
  recordType: "A" | "AAAA";
  server: string;
  transport: "udp" | "tcp";
  // ICMP
  target: string;
  count: string;
  maxLossPct: string;
  // TCP
  host: string;
  port: string;
}

export interface MonitorDraftState {
  name: string;
  ruleId: string;
  enabled: boolean;
  executor: MonitorExecutor;
  policy: MonitorPolicy;
  intervalSec: string;
  failThreshold: string;
  recoverThreshold: string;
  postSwitchGraceSec: string;
  repeatIntervalSec: string;
  probes: MonitorDraftProbe[];
}

export function probeInputToDraft(p: ProbeInput, executor: MonitorExecutor): MonitorDraftProbe {
  const defaultTimeout = p.type === "http" ? 5 : p.type === "icmp" ? 2 : 3;
  const codes = p.expected_statuses && p.expected_statuses.length > 0 ? p.expected_statuses : [200, 204];
  return {
    type: p.type,
    name: p.name ?? "",
    timeoutSec: String(p.timeout_sec ?? defaultTimeout),
    maxLatencyMs: String(p.max_latency_ms ?? 0),
    url: p.url ?? "",
    method: p.method === "GET" ? "GET" : "HEAD",
    expectedStatusesText: codes.join(", "),
    queryName: p.query_name ?? "",
    recordType: p.record_type === "AAAA" ? "AAAA" : "A",
    server: p.server ?? (executor === "router_cellular" ? "carrier" : ""),
    transport: p.transport === "tcp" ? "tcp" : "udp",
    target: p.target ?? "",
    count: String(p.count ?? 3),
    maxLossPct: String(p.max_loss_pct ?? 99),
    host: p.host ?? "",
    port: String(p.port ?? 443),
  };
}

export function createEmptyMonitorDraft(): MonitorDraftState {
  return {
    name: "",
    ruleId: "",
    enabled: true,
    executor: "router_cellular",
    policy: "any_pass",
    intervalSec: "10",
    failThreshold: "3",
    recoverThreshold: "2",
    postSwitchGraceSec: "15",
    repeatIntervalSec: "0",
    probes: [probeInputToDraft(createEmptyProbe("http", "router_cellular"), "router_cellular")],
  };
}

export function presetToMonitorDraft(preset: MonitorSavePayload): MonitorDraftState {
  return {
    name: preset.name,
    ruleId: preset.rule_id,
    enabled: preset.enabled ?? true,
    executor: preset.executor,
    policy: preset.policy,
    intervalSec: String(preset.interval_sec),
    failThreshold: String(preset.fail_threshold),
    recoverThreshold: String(preset.recover_threshold),
    postSwitchGraceSec: String(preset.post_switch_grace_sec),
    repeatIntervalSec: String(preset.repeat_interval_sec),
    probes: preset.probes.map((p) => probeInputToDraft(p, preset.executor)),
  };
}

export function monitorViewToDraft(v: NetworkMonitorView): MonitorDraftState {
  return {
    name: v.name,
    ruleId: v.rule_id,
    enabled: v.enabled,
    executor: v.config.executor,
    policy: v.config.policy,
    intervalSec: String(v.config.interval_sec),
    failThreshold: String(v.config.fail_threshold),
    recoverThreshold: String(v.config.recover_threshold),
    postSwitchGraceSec: String(v.config.post_switch_grace_sec),
    repeatIntervalSec: String(v.config.repeat_interval_sec),
    probes: v.config.probes.map((p) => probeInputToDraft(p, v.config.executor)),
  };
}

function parseStrictInt(raw: string, min: number, max: number, label: string): number {
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    throw new Error(`${label} must be a whole number (${min}–${max}).`);
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`${label} must be between ${min} and ${max}.`);
  }
  return value;
}

export function buildValidatedMonitorPayload(
  draft: MonitorDraftState,
  options: { isDraftTest?: boolean } = {},
): MonitorSavePayload {
  const isDraftTest = Boolean(options.isDraftTest);
  const name = draft.name.trim();
  const ruleId = draft.ruleId.trim();

  if (!isDraftTest) {
    if (name.length === 0 || Array.from(name).length > 128) {
      throw new Error("Monitor Name must be between 1 and 128 characters.");
    }
    if (!isValidRuleID(ruleId)) {
      throw new Error(
        "Rule ID must be 1–64 characters using lowercase letters, digits, and underscores without leading or trailing underscores.",
      );
    }
  }

  const intervalSec = parseStrictInt(draft.intervalSec, 5, 300, "Check Interval");
  const failThreshold = parseStrictInt(draft.failThreshold, 1, 20, "Failure Threshold");
  const recoverThreshold = parseStrictInt(draft.recoverThreshold, 1, 20, "Recovery Threshold");
  const postSwitchGraceSec = parseStrictInt(draft.postSwitchGraceSec, 0, 180, "Post-Switch Grace");
  const repeatIntervalSec = parseStrictInt(draft.repeatIntervalSec, 0, 86400, "Repeat Offline Event");
  if (repeatIntervalSec !== 0 && repeatIntervalSec < intervalSec) {
    throw new Error(
      `Repeat Offline Event must be 0 (disabled) or at least Check Interval (${intervalSec}s).`,
    );
  }

  if (draft.probes.length < 1 || draft.probes.length > 8) {
    throw new Error("Configure between 1 and 8 health probes.");
  }

  const probes: ProbeInput[] = draft.probes.map((p, idx) => {
    const prefix = `Probe #${idx + 1}`;
    const probeName = p.name.trim();
    if (Array.from(probeName).length > 64) {
      throw new Error(`${prefix}: label must be at most 64 characters.`);
    }
    const maxLatencyMs = parseStrictInt(p.maxLatencyMs, 0, 60000, `${prefix} latency threshold`);

    switch (p.type) {
      case "http": {
        const url = p.url.trim();
        if (!url) {
          throw new Error(`${prefix} (HTTP): enter a target URL.`);
        }
        if (!/^https?:\/\//i.test(url) || /\s/.test(url)) {
          throw new Error(`${prefix} (HTTP): URL must start with http:// or https:// and contain no spaces.`);
        }
        const timeoutSec = parseStrictInt(p.timeoutSec, 1, 15, `${prefix} (HTTP) timeout`);
        const tokens = p.expectedStatusesText
          .trim()
          .split(/[\s,]+/)
          .filter(Boolean);
        if (tokens.length === 0) {
          throw new Error(`${prefix} (HTTP): enter at least one expected status code (100–599).`);
        }
        const unique: number[] = [];
        const seen = new Set<number>();
        for (const tok of tokens) {
          if (!/^\d{3}$/.test(tok)) {
            throw new Error(`${prefix} (HTTP): invalid status code "${tok}" (expected 3 digits, 100–599).`);
          }
          const n = Number(tok);
          if (n < 100 || n > 599) {
            throw new Error(`${prefix} (HTTP): status code "${tok}" is out of range (100–599).`);
          }
          if (!seen.has(n)) {
            seen.add(n);
            unique.push(n);
          }
        }
        if (unique.length > 16) {
          throw new Error(`${prefix} (HTTP): enter at most 16 expected status codes.`);
        }
        return {
          type: "http",
          name: probeName || undefined,
          url,
          method: p.method,
          expected_statuses: unique,
          timeout_sec: timeoutSec,
          max_latency_ms: maxLatencyMs,
        };
      }
      case "dns": {
        const queryName = p.queryName.trim();
        if (!queryName) {
          throw new Error(`${prefix} (DNS): enter a hostname to resolve.`);
        }
        let server = p.server.trim();
        if (!server) {
          if (draft.executor === "router_cellular") {
            server = "carrier";
          } else {
            throw new Error(`${prefix} (DNS): enter a DNS server IP address (e.g. 1.1.1.1).`);
          }
        }
        if (server.toLowerCase() === "carrier" && draft.executor !== "router_cellular") {
          throw new Error(`${prefix} (DNS): "carrier" DNS is only available with Cellular Data Interface.`);
        }
        const timeoutSec = parseStrictInt(p.timeoutSec, 1, 10, `${prefix} (DNS) timeout`);
        return {
          type: "dns",
          name: probeName || undefined,
          query_name: queryName,
          record_type: p.recordType,
          server,
          transport: p.transport,
          timeout_sec: timeoutSec,
          max_latency_ms: maxLatencyMs,
        };
      }
      case "icmp": {
        const target = p.target.trim();
        if (!target) {
          throw new Error(`${prefix} (ICMP): enter a target IP address or hostname.`);
        }
        const count = parseStrictInt(p.count, 1, 5, `${prefix} (ICMP) echo count`);
        const maxLossPct = parseStrictInt(p.maxLossPct, 0, 99, `${prefix} (ICMP) max packet loss`);
        const timeoutSec = parseStrictInt(p.timeoutSec, 1, 10, `${prefix} (ICMP) timeout`);
        return {
          type: "icmp",
          name: probeName || undefined,
          target,
          count,
          max_loss_pct: maxLossPct,
          timeout_sec: timeoutSec,
          max_latency_ms: maxLatencyMs,
        };
      }
      case "tcp": {
        const host = p.host.trim();
        if (!host) {
          throw new Error(`${prefix} (TCP): enter a target host or IP address.`);
        }
        const port = parseStrictInt(p.port, 1, 65535, `${prefix} (TCP) port`);
        const timeoutSec = parseStrictInt(p.timeoutSec, 1, 10, `${prefix} (TCP) timeout`);
        return {
          type: "tcp",
          name: probeName || undefined,
          host,
          port,
          timeout_sec: timeoutSec,
          max_latency_ms: maxLatencyMs,
        };
      }
    }
  });

  return {
    name,
    rule_id: ruleId,
    enabled: draft.enabled,
    executor: draft.executor,
    policy: draft.policy,
    interval_sec: intervalSec,
    fail_threshold: failThreshold,
    recover_threshold: recoverThreshold,
    post_switch_grace_sec: postSwitchGraceSec,
    repeat_interval_sec: repeatIntervalSec,
    probes,
  };
}

const PROBE_MENU_ITEMS: {
  type: ProbeType;
  label: string;
  desc: string;
  icon: typeof Globe;
}[] = [
  {
    type: "http",
    label: "HTTP / HTTPS",
    desc: "Verify response status without following redirects; detects captive portals & quota blocks",
    icon: Globe,
  },
  {
    type: "dns",
    label: "DNS Query",
    desc: "Resolve an A or AAAA record via carrier DNS or a specific resolver IP",
    icon: Search,
  },
  {
    type: "icmp",
    label: "ICMP Ping",
    desc: "Check ping reachability, packet loss percentage, and round-trip latency",
    icon: Activity,
  },
  {
    type: "tcp",
    label: "TCP Port",
    desc: "Verify L4 TCP handshake (SYN-ACK) to a host and port",
    icon: Plug,
  },
];

const PROBE_TYPE_OPTIONS = [
  { value: "http", label: "HTTP / HTTPS", sublabel: "Status code check" },
  { value: "dns", label: "DNS Query", sublabel: "A / AAAA lookup" },
  { value: "icmp", label: "ICMP Ping", sublabel: "Echo & packet loss" },
  { value: "tcp", label: "TCP Port", sublabel: "L4 handshake" },
];

interface MonitorEditorProps {
  editingID: string | null;
  usedBy: MonitorReference[];
  draft: MonitorDraftState;
  ruleIDEdited: boolean;
  stockFailoverEnabled: boolean;
  saving: boolean;
  editorError: string;
  editorConflictRefs: MonitorReference[];
  draftTesting: boolean;
  draftTestResult: MonitorTestResult | null;
  onChangeDraft: (updater: (prev: MonitorDraftState) => MonitorDraftState) => void;
  onMarkRuleIDEdited: (edited: boolean) => void;
  onApplyPreset: () => void;
  onTestDraft: () => void;
  onDismissTestResult: () => void;
  onCancel: () => void;
  onSave: (e: React.FormEvent) => void;
}

export function MonitorEditor({
  editingID,
  usedBy,
  draft,
  ruleIDEdited,
  stockFailoverEnabled,
  saving,
  editorError,
  editorConflictRefs,
  draftTesting,
  draftTestResult,
  onChangeDraft,
  onMarkRuleIDEdited,
  onApplyPreset,
  onTestDraft,
  onDismissTestResult,
  onCancel,
  onSave,
}: MonitorEditorProps) {
  const [addProbeOpen, setAddProbeOpen] = useState(false);
  const addProbeRef = useRef<HTMLDivElement | null>(null);
  const closeAddProbe = useCallback(() => setAddProbeOpen(false), []);
  usePopoverDismiss(addProbeOpen, addProbeRef, closeAddProbe);

  const hasExprRefs = useMemo(
    () => Boolean(editingID) && usedBy.some((r) => r.usage === "expression"),
    [editingID, usedBy],
  );
  const hasTCPProbe = useMemo(() => draft.probes.some((p) => p.type === "tcp"), [draft.probes]);
  const hasNonTCPProbe = useMemo(() => draft.probes.some((p) => p.type !== "tcp"), [draft.probes]);

  const parsedInterval = /^\d+$/.test(draft.intervalSec.trim()) ? Number(draft.intervalSec.trim()) : NaN;
  const parsedFail = /^\d+$/.test(draft.failThreshold.trim()) ? Number(draft.failThreshold.trim()) : NaN;
  const parsedRecover = /^\d+$/.test(draft.recoverThreshold.trim()) ? Number(draft.recoverThreshold.trim()) : NaN;
  const parsedGrace = /^\d+$/.test(draft.postSwitchGraceSec.trim()) ? Number(draft.postSwitchGraceSec.trim()) : NaN;
  const parsedRepeat = /^\d+$/.test(draft.repeatIntervalSec.trim()) ? Number(draft.repeatIntervalSec.trim()) : NaN;

  const intervalValid = Number.isInteger(parsedInterval) && parsedInterval >= 5 && parsedInterval <= 300;
  const failValid = Number.isInteger(parsedFail) && parsedFail >= 1 && parsedFail <= 20;
  const recoverValid = Number.isInteger(parsedRecover) && parsedRecover >= 1 && parsedRecover <= 20;
  const graceValid = Number.isInteger(parsedGrace) && parsedGrace >= 0 && parsedGrace <= 180;
  const repeatValid =
    Number.isInteger(parsedRepeat) &&
    (parsedRepeat === 0 || (intervalValid && parsedRepeat >= parsedInterval && parsedRepeat <= 86400));

  const trimmedRuleId = draft.ruleId.trim();
  const ruleIdValid = isValidRuleID(trimmedRuleId);

  const handleExecutorChange = (executor: MonitorExecutor) => {
    onChangeDraft((prev) => ({
      ...prev,
      executor,
      probes: prev.probes.map((p) => {
        if (p.type !== "dns") return p;
        const srv = p.server.trim().toLowerCase();
        if (executor === "router_default" && (srv === "" || srv === "carrier")) {
          return { ...p, server: "" };
        }
        if (executor === "router_cellular" && srv === "") {
          return { ...p, server: "carrier" };
        }
        return p;
      }),
    }));
  };

  const updateProbe = (index: number, patch: Partial<MonitorDraftProbe>) => {
    onChangeDraft((prev) => ({
      ...prev,
      probes: prev.probes.map((p, i) => (i === index ? { ...p, ...patch } : p)),
    }));
  };

  const changeProbeType = (index: number, nextType: ProbeType) => {
    onChangeDraft((prev) => {
      const existing = prev.probes[index];
      const fresh = probeInputToDraft(createEmptyProbe(nextType, prev.executor), prev.executor);
      if (existing?.name) fresh.name = existing.name;
      return {
        ...prev,
        probes: prev.probes.map((p, i) => (i === index ? fresh : p)),
      };
    });
  };

  const addProbe = (type: ProbeType) => {
    setAddProbeOpen(false);
    onChangeDraft((prev) => {
      if (prev.probes.length >= 8) return prev;
      return {
        ...prev,
        probes: [...prev.probes, probeInputToDraft(createEmptyProbe(type, prev.executor), prev.executor)],
      };
    });
  };

  const removeProbe = (index: number) => {
    onChangeDraft((prev) => {
      if (prev.probes.length <= 1) return prev;
      return {
        ...prev,
        probes: prev.probes.filter((_, i) => i !== index),
      };
    });
  };

  const moveProbe = (index: number, delta: -1 | 1) => {
    onChangeDraft((prev) => {
      const next = moveArrayItem(prev.probes, index, delta);
      return next ? { ...prev, probes: next } : prev;
    });
  };

  const behaviorSummary = useMemo(() => {
    if (!intervalValid || !failValid || !recoverValid || !graceValid || !repeatValid) {
      return null;
    }
    const parts: string[] = [
      `Checks every ${parsedInterval}s`,
      `Marks Offline after ${parsedFail} consecutive ${parsedFail === 1 ? "failure" : "failures"} (~${parsedInterval * parsedFail}s) and Online after ${parsedRecover} consecutive ${parsedRecover === 1 ? "pass" : "passes"} (~${parsedInterval * parsedRecover}s)`,
    ];
    if (draft.executor === "router_cellular") {
      parts.push(
        parsedGrace > 0
          ? `Pauses ${parsedGrace}s after SIM switch IP assignment`
          : "Resumes immediately after SIM switch IP assignment",
      );
    }
    parts.push(
      parsedRepeat > 0
        ? `Re-triggers rules every ${parsedRepeat}s while Offline`
        : "Triggers rules once per status change",
    );
    return parts.join(" · ");
  }, [
    draft.executor,
    failValid,
    graceValid,
    intervalValid,
    parsedFail,
    parsedGrace,
    parsedInterval,
    parsedRecover,
    parsedRepeat,
    recoverValid,
    repeatValid,
  ]);

  const canSubmit =
    !saving &&
    draft.name.trim().length > 0 &&
    ruleIdValid &&
    intervalValid &&
    failValid &&
    recoverValid &&
    graceValid &&
    repeatValid &&
    draft.probes.length >= 1;

  return (
    <form onSubmit={onSave} className="mx-auto max-w-6xl space-y-5">
      {/* Top Page Header */}
      <div className="space-y-2.5">
        <button
          type="button"
          disabled={saving}
          onClick={onCancel}
          className="inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium text-slate-500 transition-colors hover:text-slate-900 disabled:cursor-not-allowed disabled:opacity-50 dark:text-slate-400 dark:hover:text-slate-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Network Monitors
        </button>

        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              {editingID ? "Edit Network Monitor" : "Create Network Monitor"}
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Configure router-executed health checks, failure thresholds, and automation event timing.
            </p>
          </div>

          {!editingID && (
            <Button type="button" size="sm" variant="outline" disabled={saving} onClick={onApplyPreset}>
              <Sparkles className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
              Load Recommended Preset (WAN L7 Health)
            </Button>
          )}
        </div>
      </div>

      <fieldset disabled={saving} className="min-w-0 space-y-5 border-0 p-0">
        {/* Card 1: Monitor Details & Network Path */}
        <Card>
          <CardHeader className="pb-4">
            <CardTitle>Monitor Details &amp; Network Path</CardTitle>
            <CardDescription>
              Identify this monitor for automation rules and choose which router interface sends probe traffic.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="monitor-name-input"
                  className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Monitor Name
                </label>
                <Input
                  id="monitor-name-input"
                  value={draft.name}
                  onChange={(e) => {
                    const name = e.target.value;
                    onChangeDraft((prev) => ({
                      ...prev,
                      name,
                      ruleId: ruleIDEdited ? prev.ruleId : slugifyRuleID(name),
                    }));
                  }}
                  required
                  placeholder="Monitor name"
                  className="rounded-lg"
                />
              </div>

              <div>
                <div className="mb-1.5 flex min-h-4 items-center gap-1">
                  <label
                    htmlFor="monitor-rule-id-input"
                    className="text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Rule ID
                  </label>
                  <HelpPopover
                    text="Unique identifier referenced in rule conditions (monitor.rule_id), message templates ({{monitor.rule_id}}), and shell scripts ($MONITOR_RULE_ID)."
                    label="Rule ID information"
                    className="-my-1"
                  />
                </div>
                <Input
                  id="monitor-rule-id-input"
                  value={draft.ruleId}
                  onChange={(e) => {
                    onMarkRuleIDEdited(true);
                    onChangeDraft((prev) => ({ ...prev, ruleId: e.target.value.toLowerCase() }));
                  }}
                  required
                  placeholder="Rule ID"
                  className="rounded-lg font-mono text-xs"
                />
                <p
                  className={cn(
                    "mt-1 text-[11px]",
                    trimmedRuleId.length === 0
                      ? "text-slate-500 dark:text-slate-400"
                      : ruleIdValid
                        ? "text-emerald-600 dark:text-emerald-400"
                        : "text-red-600 dark:text-red-400",
                  )}
                >
                  {trimmedRuleId.length === 0
                    ? "1–64 chars: a-z, 0-9, _ (no leading or trailing _)"
                    : ruleIdValid
                      ? `Valid identifier · monitor.rule_id eq "${trimmedRuleId}"`
                      : "Use 1–64 lowercase letters, digits, or underscores (no leading/trailing _)"}
                </p>
                {hasExprRefs && (
                  <p className="mt-1 text-[11px] text-amber-700 dark:text-amber-300">
                    Referenced in rule condition expressions — update those rules before renaming this Rule ID.
                  </p>
                )}
              </div>
            </div>

            <div className="space-y-3 border-t border-slate-100 pt-4 dark:border-slate-800/80">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Network Path
              </label>
              <div className="grid gap-3 sm:grid-cols-2">
                <button
                  type="button"
                  onClick={() => handleExecutorChange("router_cellular")}
                  className={cn(
                    "flex cursor-pointer items-start gap-3 rounded-lg border p-3 text-left transition-colors",
                    draft.executor === "router_cellular"
                      ? "border-blue-500 bg-blue-50/70 text-blue-950 dark:border-blue-500/70 dark:bg-blue-500/15 dark:text-slate-100"
                      : "border-slate-200 bg-white text-slate-700 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300",
                  )}
                >
                  <Radio className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
                  <div>
                    <div className="text-xs font-semibold">Cellular Data Interface</div>
                    <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      Binds probes and DNS lookups directly to the active SIM interface, even when Ethernet or Wi-Fi WAN is connected.
                    </div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => handleExecutorChange("router_default")}
                  className={cn(
                    "flex cursor-pointer items-start gap-3 rounded-lg border p-3 text-left transition-colors",
                    draft.executor === "router_default"
                      ? "border-blue-500 bg-blue-50/70 text-blue-950 dark:border-blue-500/70 dark:bg-blue-500/15 dark:text-slate-100"
                      : "border-slate-200 bg-white text-slate-700 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300",
                  )}
                >
                  <Network className="mt-0.5 h-4 w-4 shrink-0 text-violet-600 dark:text-violet-400" />
                  <div>
                    <div className="text-xs font-semibold">Router Default Route</div>
                    <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      Follows the router&apos;s active system routing table (Ethernet, Wi-Fi repeater, VPN, or Cellular).
                    </div>
                  </div>
                </button>
              </div>

              {draft.executor === "router_cellular" && (
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Tip: If automation rules switch SIM slots on cellular outage, ensure{" "}
                  <Link
                    to="/settings"
                    className="font-medium text-blue-600 underline-offset-2 hover:underline dark:text-blue-400"
                  >
                    Settings → Router Pool
                  </Link>{" "}
                  includes a LAN or out-of-band SSH path so the dashboard stays reachable when cellular drops.
                </p>
              )}

              {stockFailoverEnabled && draft.enabled && draft.executor === "router_cellular" && (
                <AlertBanner
                  variant="warning"
                  icon={<AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />}
                  className="items-start gap-2.5 py-2.5"
                >
                  <div className="space-y-0.5">
                    <div className="font-semibold">Router built-in cellular failover is enabled</div>
                    <p>
                      GL.iNet firmware failover is active on the router. Align your thresholds or disable built-in
                      failover on the{" "}
                      <Link to="/" className="font-medium underline underline-offset-2">
                        Cellular
                      </Link>{" "}
                      page to prevent competing SIM switches.
                    </p>
                  </div>
                </AlertBanner>
              )}
            </div>

            <div className="flex items-center justify-between gap-4 border-t border-slate-100 pt-4 dark:border-slate-800/80">
              <div>
                <div className="text-xs font-medium text-slate-800 dark:text-slate-200">Enable this monitor</div>
                <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                  Disabled monitors stay saved without running scheduled checks or triggering rules.
                </div>
              </div>
              <Switch
                checked={draft.enabled}
                onCheckedChange={(checked) => onChangeDraft((prev) => ({ ...prev, enabled: checked }))}
                aria-label="Enable monitor"
              />
            </div>
          </CardContent>
        </Card>

        {/* Card 2: Health Probes & Policy */}
        <Card>
          <CardHeader className="pb-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <CardTitle>Health Probes</CardTitle>
                  <Badge variant="secondary" className="font-mono text-[11px]">
                    {draft.probes.length} / 8
                  </Badge>
                </div>
                <CardDescription className="mt-1">
                  All configured probes run concurrently in each check round.
                </CardDescription>
              </div>

              <div ref={addProbeRef} className="relative">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={draft.probes.length >= 8}
                  aria-haspopup="menu"
                  aria-expanded={addProbeOpen}
                  onClick={() => setAddProbeOpen((v) => !v)}
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add Probe
                  <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
                </Button>

                {addProbeOpen && (
                  <div
                    role="menu"
                    className="absolute right-0 top-[calc(100%+6px)] z-50 w-72 overflow-hidden rounded-lg border border-slate-200 bg-white p-1 shadow-lg dark:border-slate-700 dark:bg-slate-900 dark:shadow-2xl"
                  >
                    {PROBE_MENU_ITEMS.map((item) => {
                      const Icon = item.icon;
                      return (
                        <button
                          key={item.type}
                          type="button"
                          role="menuitem"
                          onClick={() => addProbe(item.type)}
                          className="flex w-full cursor-pointer items-start gap-2.5 rounded-md px-2.5 py-2 text-left transition-colors hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <Icon className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
                          <span className="min-w-0 flex-1">
                            <span className="block text-xs font-medium text-slate-900 dark:text-slate-100">
                              {item.label}
                            </span>
                            <span className="block text-[11px] text-slate-500 dark:text-slate-400">{item.desc}</span>
                          </span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          </CardHeader>

          <CardContent className="space-y-4">
            {/* Evaluation Policy */}
            <div className="space-y-2">
              <div className="flex items-center gap-1">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Health Policy</span>
                <HelpPopover
                  text="Determines how individual probe outcomes combine into one check round. Breaching an optional latency or packet-loss limit marks a probe Degraded instead of Failed."
                  label="Health policy explanation"
                  className="-my-1"
                />
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <button
                  type="button"
                  onClick={() => onChangeDraft((prev) => ({ ...prev, policy: "any_pass" }))}
                  className={cn(
                    "cursor-pointer rounded-lg border px-3.5 py-2.5 text-left transition-colors",
                    draft.policy === "any_pass"
                      ? "border-blue-500 bg-blue-50/70 text-blue-950 dark:border-blue-500/70 dark:bg-blue-500/15 dark:text-slate-100"
                      : "border-slate-200 bg-white text-slate-700 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300",
                  )}
                >
                  <div className="text-xs font-semibold">Any probe passes</div>
                  <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                    Healthy if at least one probe passes. Best for redundant endpoints (e.g. Cloudflare + Google).
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => onChangeDraft((prev) => ({ ...prev, policy: "all_pass" }))}
                  className={cn(
                    "cursor-pointer rounded-lg border px-3.5 py-2.5 text-left transition-colors",
                    draft.policy === "all_pass"
                      ? "border-blue-500 bg-blue-50/70 text-blue-950 dark:border-blue-500/70 dark:bg-blue-500/15 dark:text-slate-100"
                      : "border-slate-200 bg-white text-slate-700 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300",
                  )}
                >
                  <div className="text-xs font-semibold">All probes must pass</div>
                  <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                    Strict mode: every probe must pass; any single probe failure fails the entire round.
                  </div>
                </button>
              </div>
            </div>

            {/* Contextual TCP L4 Notice */}
            {hasTCPProbe &&
              (draft.executor === "router_cellular" && draft.policy === "any_pass" && hasNonTCPProbe ? (
                <AlertBanner
                  variant="warning"
                  icon={<AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />}
                  className="items-start gap-2.5 py-2.5"
                >
                  <div className="space-y-0.5">
                    <div className="font-semibold">TCP probe may mask HTTP failures under &ldquo;Any probe passes&rdquo;</div>
                    <p>
                      Carriers often allow TCP handshakes (SYN-ACK) even when data is blocked by quota exhaustion or a
                      captive portal. Switch Health Policy to <strong>All probes must pass</strong> or use HTTP-only
                      probes for cellular failover.
                    </p>
                  </div>
                </AlertBanner>
              ) : (
                <AlertBanner
                  variant="info"
                  icon={<Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />}
                  className="items-start gap-2.5 py-2"
                >
                  TCP probes verify L4 port reachability (SYN-ACK) only and cannot detect HTTP captive portals or
                  carrier quota-exhaustion redirects.
                </AlertBanner>
              ))}

            {/* Probe Items */}
            <div className="space-y-3">
              {draft.probes.map((probe, idx) => {
                const maxTimeout = probe.type === "http" ? 15 : 10;
                return (
                  <div
                    key={idx}
                    className="space-y-3.5 rounded-lg border border-slate-200/90 bg-slate-50/60 p-4 text-xs dark:border-slate-800 dark:bg-slate-950/50"
                  >
                    {/* Probe Row Header */}
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                        <span className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-slate-200/80 font-mono text-[11px] font-semibold text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                          {idx + 1}
                        </span>
                        <div className="w-40">
                          <RuleSelect
                            value={probe.type}
                            ariaLabel={`Probe ${idx + 1} protocol`}
                            options={PROBE_TYPE_OPTIONS}
                            onChange={(v) => changeProbeType(idx, v as ProbeType)}
                          />
                        </div>
                        <Input
                          value={probe.name}
                          onChange={(e) => updateProbe(idx, { name: e.target.value })}
                          placeholder="Optional probe label"
                          aria-label={`Probe ${idx + 1} label`}
                          className="w-48 rounded-lg text-xs sm:w-56"
                        />
                      </div>

                      <div className="flex items-center gap-1">
                        {draft.probes.length > 1 && (
                          <>
                            <Button
                              type="button"
                              size="icon"
                              variant="ghost"
                              disabled={idx === 0}
                              onClick={() => moveProbe(idx, -1)}
                              title="Move probe up"
                              aria-label={`Move probe ${idx + 1} up`}
                            >
                              <ArrowUp className="h-3.5 w-3.5" />
                            </Button>
                            <Button
                              type="button"
                              size="icon"
                              variant="ghost"
                              disabled={idx === draft.probes.length - 1}
                              onClick={() => moveProbe(idx, 1)}
                              title="Move probe down"
                              aria-label={`Move probe ${idx + 1} down`}
                            >
                              <ArrowDown className="h-3.5 w-3.5" />
                            </Button>
                          </>
                        )}
                        <Button
                          type="button"
                          size="icon"
                          variant="ghost"
                          disabled={draft.probes.length <= 1}
                          onClick={() => removeProbe(idx)}
                          title="Remove probe"
                          aria-label={`Remove probe ${idx + 1}`}
                        >
                          <Trash2 className="h-3.5 w-3.5 text-red-600 dark:text-red-400" />
                        </Button>
                      </div>
                    </div>

                    {/* Protocol-specific Labeled Fields */}
                    {probe.type === "http" && (
                      <div className="grid gap-3 sm:grid-cols-12">
                        <div className="sm:col-span-2">
                          <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                            Method
                          </label>
                          <RuleSelect
                            value={probe.method}
                            ariaLabel={`Probe ${idx + 1} HTTP method`}
                            options={[
                              { value: "HEAD", label: "HEAD", sublabel: "Headers only" },
                              { value: "GET", label: "GET", sublabel: "Full request" },
                            ]}
                            onChange={(v) => updateProbe(idx, { method: v as "GET" | "HEAD" })}
                          />
                        </div>

                        <div className="sm:col-span-6">
                          <label
                            htmlFor={`probe-url-${idx}`}
                            className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400"
                          >
                            Target URL
                          </label>
                          <Input
                            id={`probe-url-${idx}`}
                            value={probe.url}
                            onChange={(e) => updateProbe(idx, { url: e.target.value })}
                            placeholder="https://cp.cloudflare.com/generate_204"
                            className="rounded-lg font-mono text-xs"
                          />
                        </div>

                        <div className="sm:col-span-4">
                          <div className="mb-1 flex items-center gap-1">
                            <label
                              htmlFor={`probe-statuses-${idx}`}
                              className="text-[11px] font-medium text-slate-600 dark:text-slate-400"
                            >
                              Expected Status Codes
                            </label>
                            <HelpPopover
                              text="Comma-separated HTTP status codes (1–16 codes in 100–599) counted as passing. Redirects (3xx) are not followed automatically."
                              label="Expected status codes help"
                              align="right"
                              className="-my-1"
                            />
                          </div>
                          <Input
                            id={`probe-statuses-${idx}`}
                            value={probe.expectedStatusesText}
                            onChange={(e) => updateProbe(idx, { expectedStatusesText: e.target.value })}
                            placeholder="200, 204"
                            className="rounded-lg font-mono text-xs"
                          />
                        </div>
                      </div>
                    )}

                    {probe.type === "dns" && (
                      <div className="grid gap-3 sm:grid-cols-12">
                        <div className="sm:col-span-5">
                          <label
                            htmlFor={`probe-qname-${idx}`}
                            className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400"
                          >
                            Query Hostname
                          </label>
                          <Input
                            id={`probe-qname-${idx}`}
                            value={probe.queryName}
                            onChange={(e) => updateProbe(idx, { queryName: e.target.value })}
                            placeholder="example.com"
                            className="rounded-lg font-mono text-xs"
                          />
                        </div>

                        <div className="sm:col-span-2">
                          <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                            Record Type
                          </label>
                          <RuleSelect
                            value={probe.recordType}
                            ariaLabel={`Probe ${idx + 1} DNS record type`}
                            options={[
                              { value: "A", label: "A", sublabel: "IPv4" },
                              { value: "AAAA", label: "AAAA", sublabel: "IPv6" },
                            ]}
                            onChange={(v) => updateProbe(idx, { recordType: v as "A" | "AAAA" })}
                          />
                        </div>

                        <div className="sm:col-span-3">
                          <div className="mb-1 flex items-center justify-between gap-1">
                            <div className="flex items-center gap-1">
                              <label
                                htmlFor={`probe-dns-server-${idx}`}
                                className="text-[11px] font-medium text-slate-600 dark:text-slate-400"
                              >
                                DNS Server
                              </label>
                              <HelpPopover
                                text={
                                  draft.executor === "router_cellular"
                                    ? 'Enter "carrier" to use the active SIM bearer DNS, or enter a specific IPv4/IPv6 DNS server IP (e.g. 1.1.1.1).'
                                    : "Enter a specific IPv4 or IPv6 DNS server IP address (e.g. 1.1.1.1)."
                                }
                                label="DNS server help"
                                align="right"
                                className="-my-1"
                              />
                            </div>
                            {draft.executor === "router_cellular" && probe.server.trim().toLowerCase() !== "carrier" && (
                              <button
                                type="button"
                                onClick={() => updateProbe(idx, { server: "carrier" })}
                                className="cursor-pointer text-[10px] font-medium text-blue-600 hover:underline dark:text-blue-400"
                              >
                                Use carrier
                              </button>
                            )}
                          </div>
                          <Input
                            id={`probe-dns-server-${idx}`}
                            value={probe.server}
                            onChange={(e) => updateProbe(idx, { server: e.target.value })}
                            placeholder={draft.executor === "router_cellular" ? "carrier or 1.1.1.1" : "1.1.1.1"}
                            className="rounded-lg font-mono text-xs"
                          />
                        </div>

                        <div className="sm:col-span-2">
                          <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                            Transport
                          </label>
                          <RuleSelect
                            value={probe.transport}
                            ariaLabel={`Probe ${idx + 1} DNS transport`}
                            options={[
                              { value: "udp", label: "UDP" },
                              { value: "tcp", label: "TCP" },
                            ]}
                            onChange={(v) => updateProbe(idx, { transport: v as "udp" | "tcp" })}
                          />
                        </div>
                      </div>
                    )}

                    {probe.type === "icmp" && (
                      <div className="grid gap-3 sm:grid-cols-12">
                        <div className="sm:col-span-6">
                          <label
                            htmlFor={`probe-icmp-target-${idx}`}
                            className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400"
                          >
                            Target Host or IP
                          </label>
                          <Input
                            id={`probe-icmp-target-${idx}`}
                            value={probe.target}
                            onChange={(e) => updateProbe(idx, { target: e.target.value })}
                            placeholder="1.1.1.1"
                            className="rounded-lg font-mono text-xs"
                          />
                        </div>

                        <div className="sm:col-span-3">
                          <label
                            htmlFor={`probe-icmp-count-${idx}`}
                            className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400"
                          >
                            Echo Count (1–5)
                          </label>
                          <Input
                            id={`probe-icmp-count-${idx}`}
                            type="number"
                            min={1}
                            max={5}
                            value={probe.count}
                            onChange={(e) => updateProbe(idx, { count: e.target.value })}
                            className="rounded-lg text-xs"
                          />
                        </div>

                        <div className="sm:col-span-3">
                          <div className="mb-1 flex items-center gap-1">
                            <label
                              htmlFor={`probe-icmp-loss-${idx}`}
                              className="text-[11px] font-medium text-slate-600 dark:text-slate-400"
                            >
                              Max Packet Loss (%)
                            </label>
                            <HelpPopover
                              text="0–99%. 100% loss always fails. Packet loss strictly above this percentage marks the probe Degraded (set 99 to ignore partial loss)."
                              label="Packet loss threshold help"
                              align="right"
                              className="-my-1"
                            />
                          </div>
                          <Input
                            id={`probe-icmp-loss-${idx}`}
                            type="number"
                            min={0}
                            max={99}
                            value={probe.maxLossPct}
                            onChange={(e) => updateProbe(idx, { maxLossPct: e.target.value })}
                            className="rounded-lg text-xs"
                          />
                        </div>
                      </div>
                    )}

                    {probe.type === "tcp" && (
                      <div className="grid gap-3 sm:grid-cols-12">
                        <div className="sm:col-span-8">
                          <label
                            htmlFor={`probe-tcp-host-${idx}`}
                            className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400"
                          >
                            Target Host or IP
                          </label>
                          <Input
                            id={`probe-tcp-host-${idx}`}
                            value={probe.host}
                            onChange={(e) => updateProbe(idx, { host: e.target.value })}
                            placeholder="1.1.1.1"
                            className="rounded-lg font-mono text-xs"
                          />
                        </div>

                        <div className="sm:col-span-4">
                          <label
                            htmlFor={`probe-tcp-port-${idx}`}
                            className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400"
                          >
                            TCP Port (1–65535)
                          </label>
                          <Input
                            id={`probe-tcp-port-${idx}`}
                            type="number"
                            min={1}
                            max={65535}
                            value={probe.port}
                            onChange={(e) => updateProbe(idx, { port: e.target.value })}
                            placeholder="443"
                            className="rounded-lg font-mono text-xs"
                          />
                        </div>
                      </div>
                    )}

                    {/* Common Per-Probe Timing Thresholds */}
                    <div className="grid gap-3 border-t border-slate-200/70 pt-3 sm:grid-cols-2 dark:border-slate-800/80">
                      <div>
                        <label
                          htmlFor={`probe-timeout-${idx}`}
                          className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400"
                        >
                          Timeout (1–{maxTimeout} sec)
                        </label>
                        <Input
                          id={`probe-timeout-${idx}`}
                          type="number"
                          min={1}
                          max={maxTimeout}
                          value={probe.timeoutSec}
                          onChange={(e) => updateProbe(idx, { timeoutSec: e.target.value })}
                          className="rounded-lg text-xs"
                        />
                      </div>

                      <div>
                        <div className="mb-1 flex items-center gap-1">
                          <label
                            htmlFor={`probe-latency-${idx}`}
                            className="text-[11px] font-medium text-slate-600 dark:text-slate-400"
                          >
                            Degrade Above Latency (ms)
                          </label>
                          <HelpPopover
                            text="Optional latency threshold (0–60000 ms). Responses slower than this mark the probe Degraded. Set to 0 to disable."
                            label="Latency threshold help"
                            align="right"
                            className="-my-1"
                          />
                        </div>
                        <Input
                          id={`probe-latency-${idx}`}
                          type="number"
                          min={0}
                          max={60000}
                          value={probe.maxLatencyMs}
                          onChange={(e) => updateProbe(idx, { maxLatencyMs: e.target.value })}
                          placeholder="0 (disabled)"
                          className="rounded-lg text-xs"
                        />
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </CardContent>
        </Card>

        {/* Card 3: Schedule & Hysteresis Thresholds */}
        <Card>
          <CardHeader className="pb-4">
            <CardTitle>Schedule &amp; Thresholds</CardTitle>
            <CardDescription>
              Control check frequency, consecutive counts required to change health status, and event repeat timing.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-3">
              <div>
                <div className="mb-1.5 flex min-h-4 items-center gap-1">
                  <label
                    htmlFor="monitor-interval-input"
                    className="text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Check Interval (sec)
                  </label>
                  <HelpPopover
                    text="How often to run a probe round (5–300 seconds). Overlapping checks are skipped automatically."
                    label="Check interval help"
                    className="-my-1"
                  />
                </div>
                <Input
                  id="monitor-interval-input"
                  type="number"
                  min={5}
                  max={300}
                  value={draft.intervalSec}
                  onChange={(e) => onChangeDraft((prev) => ({ ...prev, intervalSec: e.target.value }))}
                  className="rounded-lg"
                />
                <p
                  className={cn(
                    "mt-1 text-[11px]",
                    intervalValid ? "text-slate-500 dark:text-slate-400" : "text-red-600 dark:text-red-400",
                  )}
                >
                  {intervalValid ? `Allowed range: 5–300 seconds` : "Enter a whole number between 5 and 300."}
                </p>
              </div>

              <div>
                <div className="mb-1.5 flex min-h-4 items-center gap-1">
                  <label
                    htmlFor="monitor-fail-threshold-input"
                    className="text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Failure Threshold (checks)
                  </label>
                  <HelpPopover
                    text="Consecutive unhealthy or failed rounds required before transitioning to Degraded or Offline (1–20)."
                    label="Failure threshold help"
                    className="-my-1"
                  />
                </div>
                <Input
                  id="monitor-fail-threshold-input"
                  type="number"
                  min={1}
                  max={20}
                  value={draft.failThreshold}
                  onChange={(e) => onChangeDraft((prev) => ({ ...prev, failThreshold: e.target.value }))}
                  className="rounded-lg"
                />
                <p
                  className={cn(
                    "mt-1 text-[11px]",
                    failValid ? "text-slate-500 dark:text-slate-400" : "text-red-600 dark:text-red-400",
                  )}
                >
                  {failValid && intervalValid
                    ? `~${parsedInterval * parsedFail}s before marking Offline`
                    : failValid
                      ? "Allowed range: 1–20 checks"
                      : "Enter a whole number between 1 and 20."}
                </p>
              </div>

              <div>
                <div className="mb-1.5 flex min-h-4 items-center gap-1">
                  <label
                    htmlFor="monitor-recover-threshold-input"
                    className="text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Recovery Threshold (checks)
                  </label>
                  <HelpPopover
                    text="Consecutive healthy rounds required before recovering back to Online (1–20)."
                    label="Recovery threshold help"
                    align="right"
                    className="-my-1"
                  />
                </div>
                <Input
                  id="monitor-recover-threshold-input"
                  type="number"
                  min={1}
                  max={20}
                  value={draft.recoverThreshold}
                  onChange={(e) => onChangeDraft((prev) => ({ ...prev, recoverThreshold: e.target.value }))}
                  className="rounded-lg"
                />
                <p
                  className={cn(
                    "mt-1 text-[11px]",
                    recoverValid ? "text-slate-500 dark:text-slate-400" : "text-red-600 dark:text-red-400",
                  )}
                >
                  {recoverValid && intervalValid
                    ? `~${parsedInterval * parsedRecover}s before recovering Online`
                    : recoverValid
                      ? "Allowed range: 1–20 checks"
                      : "Enter a whole number between 1 and 20."}
                </p>
              </div>
            </div>

            <div className="grid gap-4 border-t border-slate-100 pt-4 sm:grid-cols-2 dark:border-slate-800/80">
              <div>
                <div className="mb-1.5 flex min-h-4 items-center gap-1">
                  <label
                    htmlFor="monitor-grace-input"
                    className="text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Post-Switch Grace (sec)
                  </label>
                  <HelpPopover
                    text="Cellular Data monitors only: after a SIM switch obtains a cellular IP, pause probing for this duration (0–180s) so the new bearer stabilizes before health evaluation."
                    label="Post-switch grace help"
                    className="-my-1"
                  />
                </div>
                <Input
                  id="monitor-grace-input"
                  type="number"
                  min={0}
                  max={180}
                  disabled={draft.executor === "router_default"}
                  value={draft.postSwitchGraceSec}
                  onChange={(e) => onChangeDraft((prev) => ({ ...prev, postSwitchGraceSec: e.target.value }))}
                  className="rounded-lg"
                />
                <p
                  className={cn(
                    "mt-1 text-[11px]",
                    draft.executor === "router_default"
                      ? "text-slate-400 dark:text-slate-500"
                      : graceValid
                        ? "text-slate-500 dark:text-slate-400"
                        : "text-red-600 dark:text-red-400",
                  )}
                >
                  {draft.executor === "router_default"
                    ? "Applies to Cellular Data Interface monitors only."
                    : !graceValid
                      ? "Enter a whole number between 0 and 180."
                      : parsedGrace === 0
                        ? "No extra pause after SIM switch IP assignment."
                        : `Pauses ${parsedGrace}s after bearer IP readiness.`}
                </p>
              </div>

              <div>
                <div className="mb-1.5 flex min-h-4 items-center gap-1">
                  <label
                    htmlFor="monitor-repeat-input"
                    className="text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Repeat Offline Event (sec)
                  </label>
                  <HelpPopover
                    text="Set to 0 to emit automation events only on status transitions. Set to Check Interval or higher (up to 86400s) to periodically re-emit Offline events while an outage continues."
                    label="Repeat offline event help"
                    align="right"
                    className="-my-1"
                  />
                </div>
                <Input
                  id="monitor-repeat-input"
                  type="number"
                  min={0}
                  max={86400}
                  value={draft.repeatIntervalSec}
                  onChange={(e) => onChangeDraft((prev) => ({ ...prev, repeatIntervalSec: e.target.value }))}
                  className="rounded-lg"
                />
                <p
                  className={cn(
                    "mt-1 text-[11px]",
                    repeatValid ? "text-slate-500 dark:text-slate-400" : "text-red-600 dark:text-red-400",
                  )}
                >
                  {!repeatValid
                    ? intervalValid
                      ? `Must be 0 (disabled) or between ${parsedInterval} and 86400 seconds.`
                      : "Must be 0 (disabled) or at least Check Interval."
                    : parsedRepeat === 0
                      ? "Disabled (0) — emits once per status transition."
                      : `Re-emits Offline events every ${parsedRepeat}s until recovery.`}
                </p>
              </div>
            </div>

            {behaviorSummary && (
              <div className="rounded-lg border border-slate-200/90 bg-slate-50/80 px-3.5 py-2.5 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                <span className="font-medium text-slate-800 dark:text-slate-200">Timing Summary: </span>
                {behaviorSummary}
              </div>
            )}
          </CardContent>
        </Card>
      </fieldset>

      {editorError && (
        <AlertBanner
          icon={<AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-600 dark:text-red-400" />}
          className="items-start rounded-xl py-3"
        >
          <div className="space-y-1">
            <div>{editorError}</div>
            {editorConflictRefs.length > 0 && (
              <div className="text-[11px]">
                Referenced by:{" "}
                {editorConflictRefs
                  .map((ref) => `${ref.name} (${ref.usage === "expression" ? "Condition" : "Trigger"})`)
                  .join(", ")}
              </div>
            )}
          </div>
        </AlertBanner>
      )}

      {draftTestResult && (
        <MonitorTestResultCard
          title="Configuration Test Result"
          result={draftTestResult}
          onDismiss={onDismissTestResult}
          keyPrefix="draft-test"
        />
      )}

      {/* Bottom Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200/90 bg-white px-5 py-3.5 shadow-xs dark:border-slate-800 dark:bg-slate-900/70">
        <Button
          type="button"
          variant="secondary"
          size="sm"
          disabled={saving || draftTesting}
          onClick={onTestDraft}
        >
          <Play className="h-3.5 w-3.5" />
          {draftTesting ? "Running Live Check…" : "Test Configuration"}
        </Button>

        <div className="flex items-center gap-2">
          <Button type="button" variant="ghost" disabled={saving} onClick={onCancel}>
            Cancel
          </Button>
          <Button type="submit" disabled={!canSubmit}>
            {saving ? "Saving…" : editingID ? "Save Changes" : "Create Monitor"}
          </Button>
        </div>
      </div>
    </form>
  );
}

export { WAN_L7_PRESET };
