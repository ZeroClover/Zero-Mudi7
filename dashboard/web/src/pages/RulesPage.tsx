import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Activity, ArrowDown, ArrowUp, Clock, Plus, Trash2, Webhook, Zap } from "lucide-react";
import { apiFetch } from "@/lib/api";
import {
  capitalizeSentence,
  formatActionType,
  formatDryRunStatus,
  formatSchedulePreset,
} from "@/lib/format";
import type { NetworkMonitorView } from "@/lib/monitors";
import {
  DEFAULT_DNF,
  SCHEDULE_PRESET_CRON,
  extractReferencedProbes,
  makeDefaultDNFForContext,
  makeDefaultExpressionForContext,
  utf8ByteOffsetToUtf16Index,
  type ActionConfig,
  type AutomationRule,
  type CronValidateResult,
  type DNFModel,
  type DiagnosticError,
  type DryRunResult,
  type RuleKind,
  type SchedulePreset,
  type TriggerSource,
} from "@/lib/rules";
import type { InboundWebhookView, OutboundWebhookView } from "@/lib/webhooks";
import { ExpressionCode } from "@/components/rules/ExpressionCode";
import { RuleEditor } from "@/components/rules/RuleEditor";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Input, Select, Textarea } from "@/components/ui/input";
import { Switch } from "@/components/ui/table";
import type { CellularSnapshot } from "./CellularPage";
import type { CredentialView } from "./CredentialsPage";
import type { SMSMessage } from "./SmsPage";

interface ParseResponse {
  valid: boolean;
  is_dnf: boolean;
  normalized_expression?: string;
  dnf?: DNFModel;
  diagnostic?: DiagnosticError;
}

function makeRawValidationKey(kind: RuleKind, triggerSource: TriggerSource, expr: string): string {
  const effectiveSource = kind === "schedule" ? "" : triggerSource;
  return `${kind}:${effectiveSource}:${expr}`;
}

export function RulesPage({
  cellularSnapshot,
  refreshNonce,
  monitorsRefreshNonce,
}: {
  cellularSnapshot: CellularSnapshot | null;
  refreshNonce: number;
  monitorsRefreshNonce?: number;
}) {
  const [rules, setRules] = useState<AutomationRule[]>([]);
  const [creds, setCreds] = useState<CredentialView[]>([]);
  const [outboundWebhooks, setOutboundWebhooks] = useState<OutboundWebhookView[]>([]);
  const [inboundWebhooks, setInboundWebhooks] = useState<InboundWebhookView[]>([]);
  const [monitors, setMonitors] = useState<NetworkMonitorView[]>([]);
  const [recentSMS, setRecentSMS] = useState<SMSMessage[]>([]);
  const [error, setError] = useState("");

  // Rule Editor View State
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingId, setEditingId] = useState("");
  const [editingPriority, setEditingPriority] = useState<number>(0);
  const [ruleName, setRuleName] = useState("");
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [ruleKind, setRuleKind] = useState<RuleKind>("trigger");
  const [triggerSource, setTriggerSource] = useState<TriggerSource>("inbound_sms");
  const [inboundWebhookId, setInboundWebhookId] = useState("");
  const [networkMonitorId, setNetworkMonitorId] = useState("");
  const [schedulePreset, setSchedulePreset] = useState<SchedulePreset>("hourly");
  const [cronExpression, setCronExpression] = useState("0 * * * *");
  const [cronPreview, setCronPreview] = useState<CronValidateResult | null>(null);
  const [cronValidating, setCronValidating] = useState(false);

  const [stopOnMatch, setStopOnMatch] = useState(false);
  const [rateLimitCount, setRateLimitCount] = useState("5");
  const [rateLimitTouched, setRateLimitTouched] = useState(false);
  const [rateLimitWindow, setRateLimitWindow] = useState("300");

  // Expression Editor (Visual DNF <-> Raw)
  const [editorMode, setEditorMode] = useState<"visual" | "raw">("visual");
  const [expression, setExpression] = useState("sms.slot eq 1");
  const [dnf, setDnf] = useState<DNFModel>(DEFAULT_DNF);
  const [isDNF, setIsDNF] = useState(true);
  const [diagError, setDiagError] = useState<DiagnosticError | null>(null);
  const [validatedRawKey, setValidatedRawKey] = useState<string | null>(null);
  const [saveError, setSaveError] = useState("");
  const [actions, setActions] = useState<ActionConfig[]>([]);
  const [saving, setSaving] = useState(false);

  // Race-safe debounced parse & cron validation refs
  const parseSeqRef = useRef(0);
  const cronSeqRef = useRef(0);
  const dnfTimerRef = useRef<number | null>(null);
  const rawTimerRef = useRef<number | null>(null);
  const cronTimerRef = useRef<number | null>(null);

  // Dry-Run Simulator Modal
  const [dryRunOpen, setDryRunOpen] = useState(false);
  const [drySmsSearch, setDrySmsSearch] = useState("");
  const [drySmsId, setDrySmsId] = useState("");
  const [drySmsHasMore, setDrySmsHasMore] = useState(false);
  const [drySmsOffset, setDrySmsOffset] = useState(0);
  const [drySmsLoadingMore, setDrySmsLoadingMore] = useState(false);
  const [drySender, setDrySender] = useState("Carrier Alert");
  const [drySlot, setDrySlot] = useState("1");
  const [dryBody, setDryBody] = useState("Your monthly data allowance is 90% used.");

  // Dry-run Inbound Webhook sample
  const [dryWhRuleId, setDryWhRuleId] = useState("");
  const [dryWhMethod, setDryWhMethod] = useState("POST");
  const [dryWhContentType, setDryWhContentType] = useState("application/json");
  const [dryWhQuery, setDryWhQuery] = useState("");
  const [dryWhHeadersText, setDryWhHeadersText] = useState("X-Event: alert");
  const [dryWhBody, setDryWhBody] = useState('{"event":"wan_down"}');

  // Dry-run Network Monitor sample
  const [dryMonRuleId, setDryMonRuleId] = useState("");
  const [dryMonName, setDryMonName] = useState("");
  const [dryMonStatus, setDryMonStatus] = useState("offline");
  const [dryMonPrevStatus, setDryMonPrevStatus] = useState("online");
  const [dryMonReason, setDryMonReason] = useState("http_failed");
  const [dryMonSlot, setDryMonSlot] = useState("1");
  const [dryMonInterface, setDryMonInterface] = useState("rmnet_data0");
  const [dryMonConsecFail, setDryMonConsecFail] = useState("3");
  const [dryMonFailedCount, setDryMonFailedCount] = useState("1");
  const [dryMonPassedCount, setDryMonPassedCount] = useState("0");
  const [dryMonLatencyMS, setDryMonLatencyMS] = useState("0");
  const [dryMonLossPct, setDryMonLossPct] = useState("0");

  // Dry-run Simulated Probes keyed by "router:<rule_id>" or "device:<rule_id>"
  const [drySimProbes, setDrySimProbes] = useState<Record<string, { status_code: string; body: string }>>({});
  const [dryResult, setDryResult] = useState<DryRunResult | null>(null);
  const [dryError, setDryError] = useState("");

  const clearTimers = useCallback(() => {
    if (dnfTimerRef.current !== null) {
      window.clearTimeout(dnfTimerRef.current);
      dnfTimerRef.current = null;
    }
    if (rawTimerRef.current !== null) {
      window.clearTimeout(rawTimerRef.current);
      rawTimerRef.current = null;
    }
    if (cronTimerRef.current !== null) {
      window.clearTimeout(cronTimerRef.current);
      cronTimerRef.current = null;
    }
  }, []);

  useEffect(() => clearTimers, [clearTimers]);

  const effectiveCron =
    schedulePreset === "custom" ? cronExpression : SCHEDULE_PRESET_CRON[schedulePreset];

  const validateCronNow = useCallback(async (expr: string) => {
    const seq = ++cronSeqRef.current;
    setCronValidating(true);
    try {
      const res = await apiFetch<CronValidateResult>("/api/rules/cron/validate", {
        method: "POST",
        body: JSON.stringify({ expression: expr }),
      });
      if (seq !== cronSeqRef.current) return;
      setCronPreview(res);
    } catch (err) {
      if (seq !== cronSeqRef.current) return;
      setCronPreview({
        valid: false,
        error: err instanceof Error ? err.message : "Failed to validate cron expression",
      });
    } finally {
      if (seq === cronSeqRef.current) {
        setCronValidating(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!editorOpen || ruleKind !== "schedule") return;
    if (cronTimerRef.current !== null) {
      window.clearTimeout(cronTimerRef.current);
    }
    const delay = schedulePreset === "custom" ? 220 : 0;
    cronTimerRef.current = window.setTimeout(() => {
      cronTimerRef.current = null;
      void validateCronNow(effectiveCron);
    }, delay);
  }, [editorOpen, ruleKind, schedulePreset, effectiveCron, validateCronNow]);

  const loadDryRunMessages = useCallback(async (q: string, offset = 0, append = false) => {
    if (append) {
      setDrySmsLoadingMore(true);
    }
    try {
      const qs = new URLSearchParams({ direction: "inbound", limit: "200", offset: String(offset) });
      if (q.trim()) {
        qs.set("q", q.trim());
      }
      const sRes = await apiFetch<{ messages: SMSMessage[]; has_more?: boolean }>(`/api/sms?${qs.toString()}`);
      const page = sRes.messages || [];
      setRecentSMS((prev) => (append ? [...prev, ...page] : page));
      setDrySmsHasMore(Boolean(sRes.has_more));
      setDrySmsOffset(offset);
    } catch {
      // Leave current list intact if background search transiently fails
    } finally {
      if (append) {
        setDrySmsLoadingMore(false);
      }
    }
  }, []);

  const loadAll = useCallback(async () => {
    try {
      const [rRes, cRes, outRes, inRes, monRes, sRes] = await Promise.all([
        apiFetch<{ rules: AutomationRule[] }>("/api/rules"),
        apiFetch<{ credentials: CredentialView[] }>("/api/credentials"),
        apiFetch<{ webhooks: OutboundWebhookView[] }>("/api/automation/webhooks/outbound"),
        apiFetch<{ webhooks: InboundWebhookView[] }>("/api/automation/webhooks/inbound"),
        apiFetch<{ monitors: NetworkMonitorView[] }>("/api/automation/monitors"),
        apiFetch<{ messages: SMSMessage[]; has_more?: boolean }>("/api/sms?direction=inbound&limit=200&offset=0"),
      ]);
      setRules(rRes.rules || []);
      setCreds((cRes.credentials || []).filter((c) => c.type === "ssh"));
      setOutboundWebhooks(outRes.webhooks || []);
      setInboundWebhooks(inRes.webhooks || []);
      setMonitors(monRes.monitors || []);
      setRecentSMS(sRes.messages || []);
      setDrySmsHasMore(Boolean(sRes.has_more));
      setDrySmsOffset(0);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load automation rules");
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll, refreshNonce]);

  useEffect(() => {
    if (!monitorsRefreshNonce) return;
    let cancelled = false;
    apiFetch<{ monitors: NetworkMonitorView[] }>("/api/automation/monitors")
      .then((res) => {
        if (!cancelled) {
          setMonitors(res.monitors || []);
        }
      })
      .catch(() => {
        // Keep current monitor selector state on transient background refresh failures
      });
    return () => {
      cancelled = true;
    };
  }, [monitorsRefreshNonce]);

  const syncFromDNFNow = useCallback(
    async (
      nextDNF: DNFModel,
      ctxOverride?: { kind: RuleKind; triggerSource: TriggerSource },
    ): Promise<{ ok: boolean; expr?: string }> => {
      const seq = ++parseSeqRef.current;
      const k = ctxOverride?.kind ?? ruleKind;
      const ts = k === "schedule" ? "" : ctxOverride?.triggerSource ?? triggerSource;
      try {
        const res = await apiFetch<ParseResponse>("/api/rules/parse", {
          method: "POST",
          body: JSON.stringify({
            kind: k,
            trigger_source: ts,
            dnf: nextDNF,
          }),
        });
        if (seq !== parseSeqRef.current) {
          return { ok: false };
        }
        if (res.valid && res.normalized_expression) {
          setExpression(res.normalized_expression);
          setDiagError(null);
          setValidatedRawKey(null);
          setIsDNF(true);
          return { ok: true, expr: res.normalized_expression };
        }
        setDiagError(res.diagnostic || { start: 0, end: 0, message: "Invalid visual condition" });
        return { ok: false };
      } catch (err) {
        if (seq !== parseSeqRef.current) return { ok: false };
        setDiagError({
          start: 0,
          end: 0,
          message: err instanceof Error ? err.message : "Failed to validate condition",
        });
        return { ok: false };
      }
    },
    [ruleKind, triggerSource],
  );

  const handleUpdateDNF = useCallback(
    (nextDNF: DNFModel, immediate = true) => {
      setDnf(nextDNF);
      if (dnfTimerRef.current !== null) {
        window.clearTimeout(dnfTimerRef.current);
        dnfTimerRef.current = null;
      }
      if (immediate) {
        void syncFromDNFNow(nextDNF);
      } else {
        dnfTimerRef.current = window.setTimeout(() => {
          dnfTimerRef.current = null;
          void syncFromDNFNow(nextDNF);
        }, 140);
      }
    },
    [syncFromDNFNow],
  );

  const validateRawExpression = useCallback(
    async (expr: string, ctxOverride?: { kind: RuleKind; triggerSource: TriggerSource }) => {
      const seq = ++parseSeqRef.current;
      const k = ctxOverride?.kind ?? ruleKind;
      const ts = k === "schedule" ? "" : ctxOverride?.triggerSource ?? triggerSource;
      const reqKey = makeRawValidationKey(k, ts, expr);
      try {
        const res = await apiFetch<ParseResponse>("/api/rules/parse", {
          method: "POST",
          body: JSON.stringify({
            kind: k,
            trigger_source: ts,
            expression: expr,
          }),
        });
        if (seq !== parseSeqRef.current) return;
        setValidatedRawKey(reqKey);
        if (!res.valid) {
          setDiagError(res.diagnostic || { start: 0, end: 0, message: "Invalid expression" });
          return;
        }
        setDiagError(null);
        setIsDNF(res.is_dnf);
      } catch {
        // Transient network errors do not clobber active typing
      }
    },
    [ruleKind, triggerSource],
  );

  const handleChangeRawExpression = useCallback(
    (nextExpr: string) => {
      parseSeqRef.current += 1;
      setExpression(nextExpr);
      if (rawTimerRef.current !== null) {
        window.clearTimeout(rawTimerRef.current);
        rawTimerRef.current = null;
      }
      rawTimerRef.current = window.setTimeout(() => {
        rawTimerRef.current = null;
        void validateRawExpression(nextExpr);
      }, 240);
    },
    [validateRawExpression],
  );

  const switchToVisual = async () => {
    clearTimers();
    const seq = ++parseSeqRef.current;
    const snapKind = ruleKind;
    const snapSource = ruleKind === "schedule" ? "" : triggerSource;
    const snapExpr = expression;
    const snapKey = makeRawValidationKey(snapKind, snapSource, snapExpr);
    try {
      const res = await apiFetch<ParseResponse>("/api/rules/parse", {
        method: "POST",
        body: JSON.stringify({
          kind: snapKind,
          trigger_source: snapSource,
          expression: snapExpr,
        }),
      });
      if (seq !== parseSeqRef.current) return;
      if (!res.valid) {
        setValidatedRawKey(snapKey);
        setDiagError(res.diagnostic || { start: 0, end: 0, message: "Invalid expression" });
        return;
      }
      setDiagError(null);
      setIsDNF(res.is_dnf);
      if (res.is_dnf && res.dnf) {
        setValidatedRawKey(null);
        setDnf(res.dnf);
        if (res.normalized_expression) setExpression(res.normalized_expression);
        setEditorMode("visual");
      } else {
        setValidatedRawKey(snapKey);
      }
    } catch (err) {
      if (seq !== parseSeqRef.current) return;
      setValidatedRawKey(null);
      setDiagError({
        start: 0,
        end: 0,
        message: err instanceof Error ? err.message : "Failed to parse expression",
      });
    }
  };

  const switchToRaw = async () => {
    clearTimers();
    if (editorMode === "visual") {
      const synced = await syncFromDNFNow(dnf);
      if (!synced.ok) {
        return;
      }
    }
    setValidatedRawKey(null);
    setEditorMode("raw");
  };

  const adaptActionsForContext = (nextKind: RuleKind, nextSource: TriggerSource) => {
    const willBeInboundSMS = nextKind === "trigger" && nextSource === "inbound_sms";
    if (!willBeInboundSMS) {
      setActions((prev) =>
        prev.map((a) => {
          if (a.type !== "send_sms") return a;
          const nextSlot = a.slot_mode === "same_as_incoming" ? "active_data_slot" : a.slot_mode;
          const nextRecipient = a.recipient === "{{sms.sender}}" ? "" : a.recipient;
          return { ...a, slot_mode: nextSlot, recipient: nextRecipient };
        }),
      );
    }
  };

  const handleRuleKindChange = (nextKind: RuleKind) => {
    if (nextKind === ruleKind) return;
    clearTimers();
    const nextSource: TriggerSource = nextKind === "schedule" ? "" : triggerSource || "inbound_sms";
    setRuleKind(nextKind);
    setTriggerSource(nextSource);
    setDiagError(null);
    setValidatedRawKey(null);
    setSaveError("");

    // Switch new-rule default rate limit cleanly between Triggered (5) and Scheduled (0) unless user edited it
    if (!editingId && !rateLimitTouched) {
      setRateLimitCount(nextKind === "schedule" ? "0" : "5");
    }

    adaptActionsForContext(nextKind, nextSource);

    // If still using a pristine default expression, swap to a valid context default; otherwise re-validate
    const prevDefaultExpr = makeDefaultExpressionForContext({ kind: ruleKind, triggerSource });
    if (!editingId && expression.trim() === prevDefaultExpr) {
      const nextDNF = makeDefaultDNFForContext({ kind: nextKind, triggerSource: nextSource });
      setDnf(nextDNF);
      setExpression(makeDefaultExpressionForContext({ kind: nextKind, triggerSource: nextSource }));
      setIsDNF(true);
      void syncFromDNFNow(nextDNF, { kind: nextKind, triggerSource: nextSource });
    } else if (editorMode === "visual") {
      void syncFromDNFNow(dnf, { kind: nextKind, triggerSource: nextSource });
    } else {
      void validateRawExpression(expression, { kind: nextKind, triggerSource: nextSource });
    }
  };

  const handleTriggerSourceChange = (nextSource: TriggerSource) => {
    if (nextSource === triggerSource) return;
    clearTimers();
    setTriggerSource(nextSource);
    setDiagError(null);
    setValidatedRawKey(null);
    setSaveError("");
    if (nextSource !== "inbound_webhook") {
      setInboundWebhookId("");
    }
    if (nextSource !== "network_monitor") {
      setNetworkMonitorId("");
    }
    adaptActionsForContext("trigger", nextSource);

    const prevDefaultExpr = makeDefaultExpressionForContext({ kind: "trigger", triggerSource });
    if (!editingId && expression.trim() === prevDefaultExpr) {
      const nextDNF = makeDefaultDNFForContext({ kind: "trigger", triggerSource: nextSource });
      setDnf(nextDNF);
      setExpression(makeDefaultExpressionForContext({ kind: "trigger", triggerSource: nextSource }));
      setIsDNF(true);
      void syncFromDNFNow(nextDNF, { kind: "trigger", triggerSource: nextSource });
    } else if (editorMode === "visual") {
      void syncFromDNFNow(dnf, { kind: "trigger", triggerSource: nextSource });
    } else {
      void validateRawExpression(expression, { kind: "trigger", triggerSource: nextSource });
    }
  };

  const openNewRule = () => {
    clearTimers();
    parseSeqRef.current += 1;
    setEditingId("");
    setEditingPriority(0);
    setRuleName("");
    setRuleEnabled(true);
    setRuleKind("trigger");
    setTriggerSource("inbound_sms");
    setInboundWebhookId("");
    setNetworkMonitorId("");
    setSchedulePreset("hourly");
    setCronExpression("0 * * * *");
    setCronPreview(null);
    setStopOnMatch(false);
    setRateLimitCount("5");
    setRateLimitTouched(false);
    setRateLimitWindow("300");
    setDnf(structuredClone(DEFAULT_DNF));
    setExpression("sms.slot eq 1");
    setIsDNF(true);
    setEditorMode("visual");
    setDiagError(null);
    setValidatedRawKey(null);
    setSaveError("");
    setActions([]);
    setEditorOpen(true);
  };

  const openEditRule = async (r: AutomationRule) => {
    clearTimers();
    const seq = ++parseSeqRef.current;
    const k: RuleKind = r.kind === "schedule" ? "schedule" : "trigger";
    const ts: TriggerSource =
      k === "schedule"
        ? ""
        : r.trigger_source === "inbound_webhook"
          ? "inbound_webhook"
          : r.trigger_source === "network_monitor"
            ? "network_monitor"
            : "inbound_sms";
    const preset: SchedulePreset = r.schedule_preset
      ? r.schedule_preset
      : r.cron_expression
        ? "custom"
        : "hourly";

    setEditingId(r.id);
    setEditingPriority(r.priority || 0);
    setRuleName(r.name);
    setRuleEnabled(r.enabled);
    setRuleKind(k);
    setTriggerSource(ts);
    setInboundWebhookId(r.inbound_webhook_id || "");
    setNetworkMonitorId(r.network_monitor_id || "");
    setSchedulePreset(preset);
    setCronExpression(r.cron_expression || (preset !== "custom" ? SCHEDULE_PRESET_CRON[preset] : ""));
    setCronPreview(null);
    setStopOnMatch(r.stop_on_match);
    // Preserve exact stored integer including explicit 0!
    setRateLimitCount(String(r.rate_limit_count));
    setRateLimitTouched(true);
    setRateLimitWindow(String(r.rate_limit_window_seconds || 300));
    setExpression(r.expression);
    setActions(r.actions.length > 0 ? structuredClone(r.actions) : [{ type: "exec_shell", target: "router", script: "" }]);
    setDiagError(null);
    setValidatedRawKey(null);
    setSaveError("");

    const rawKey = makeRawValidationKey(k, ts, r.expression);
    try {
      const res = await apiFetch<ParseResponse>("/api/rules/parse", {
        method: "POST",
        body: JSON.stringify({
          kind: k,
          trigger_source: ts,
          expression: r.expression,
        }),
      });
      if (seq !== parseSeqRef.current) return;
      setIsDNF(res.is_dnf);
      if (res.valid && res.is_dnf && res.dnf) {
        setValidatedRawKey(null);
        setDnf(res.dnf);
        setEditorMode("visual");
      } else {
        setEditorMode("raw");
        setValidatedRawKey(rawKey);
        if (!res.valid) {
          setDiagError(res.diagnostic || { start: 0, end: 0, message: "Invalid expression" });
        }
      }
    } catch {
      if (seq !== parseSeqRef.current) return;
      setEditorMode("raw");
      if (r.expression_valid === false) {
        setIsDNF(false);
        setDiagError({
          start: 0,
          end: 0,
          message: r.expression_error || "Invalid rule expression",
        });
        setValidatedRawKey(rawKey);
      } else {
        setIsDNF(r.is_dnf);
        setValidatedRawKey(null);
      }
    }
    setEditorOpen(true);
  };

  const saveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    clearTimers();
    const modeAtSubmit = editorMode;
    const rawKeyAtSubmit = makeRawValidationKey(ruleKind, triggerSource, expression);
    let seqAtSubmit = parseSeqRef.current;
    setSaving(true);
    setDiagError(null);
    setSaveError("");
    try {
      let exprToSave = expression;
      if (editorMode === "visual") {
        const synced = await syncFromDNFNow(dnf);
        if (!synced.ok || !synced.expr) {
          setSaving(false);
          return;
        }
        exprToSave = synced.expr;
        seqAtSubmit = parseSeqRef.current;
      }

      const parsedCount = Number(rateLimitCount);
      if (rateLimitCount.trim() === "" || !Number.isInteger(parsedCount) || parsedCount < 0) {
        setSaveError("Rate limit count must be an integer >= 0 (0 disables rate limiting).");
        setSaving(false);
        return;
      }
      const parsedWindow = Number(rateLimitWindow);
      const effectiveWindow =
        Number.isInteger(parsedWindow) && parsedWindow > 0 ? parsedWindow : 300;

      const cleanedActions = actions.map((a) =>
        a.type === "exec_shell" && (a.target || "router") !== "external_ssh"
          ? { ...a, credential_id: undefined }
          : a,
      );

      const payload: Record<string, unknown> = {
        name: ruleName,
        enabled: ruleEnabled,
        kind: ruleKind,
        trigger_source: ruleKind === "trigger" ? triggerSource || "inbound_sms" : "",
        inbound_webhook_id:
          ruleKind === "trigger" && triggerSource === "inbound_webhook" ? inboundWebhookId : "",
        network_monitor_id:
          ruleKind === "trigger" && triggerSource === "network_monitor" ? networkMonitorId : "",
        schedule_preset: ruleKind === "schedule" ? schedulePreset : "",
        cron_expression: ruleKind === "schedule" ? effectiveCron : "",
        stop_on_match: ruleKind === "trigger" ? stopOnMatch : false,
        rate_limit_count: parsedCount,
        rate_limit_window_seconds: effectiveWindow,
        expression: exprToSave,
        actions: cleanedActions,
      };
      if (editingId && editingPriority > 0) {
        payload.priority = editingPriority;
      }
      const saved = editingId
        ? await apiFetch<AutomationRule>(`/api/rules/${editingId}`, {
            method: "PUT",
            body: JSON.stringify(payload),
          })
        : await apiFetch<AutomationRule>("/api/rules", {
            method: "POST",
            body: JSON.stringify(payload),
          });
      await loadAll();
      if (parseSeqRef.current === seqAtSubmit) {
        setEditorOpen(false);
      } else {
        if (!editingId && saved?.id) {
          setEditingId(saved.id);
          setEditingPriority(saved.priority);
        }
        setSaveError(
          "Previous revision was saved while you continued editing; save again to apply your latest changes.",
        );
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Save failed";
      const errObj = err as { data?: { diagnostic?: DiagnosticError } };
      const stillSameDraft = parseSeqRef.current === seqAtSubmit;
      if (errObj?.data?.diagnostic && stillSameDraft) {
        setDiagError(errObj.data.diagnostic);
        if (modeAtSubmit === "raw") {
          setValidatedRawKey(rawKeyAtSubmit);
        }
      } else {
        setSaveError(msg);
      }
    } finally {
      setSaving(false);
    }
  };

  const referencedProbes = useMemo(() => extractReferencedProbes(expression), [expression]);

  const openDryRun = async () => {
    clearTimers();
    let currentExpr = expression;
    if (editorMode === "visual") {
      const synced = await syncFromDNFNow(dnf);
      if (!synced.ok || !synced.expr) {
        return;
      }
      currentExpr = synced.expr;
    } else if (validatedRawKey !== makeRawValidationKey(ruleKind, triggerSource, expression)) {
      void validateRawExpression(expression);
    }
    const probes = extractReferencedProbes(currentExpr);
    setDrySimProbes((prev) => {
      const next: Record<string, { status_code: string; body: string }> = {};
      for (const p of probes) {
        next[p.key] = prev[p.key] || { status_code: "200", body: '{"status":"ok"}' };
      }
      return next;
    });
    setDryResult(null);
    setDryError("");
    setDryRunOpen(true);
  };

  const moveRule = async (idx: number, delta: -1 | 1) => {
    const target = idx + delta;
    if (target < 0 || target >= rules.length) return;
    const next = [...rules];
    [next[idx], next[target]] = [next[target], next[idx]];
    try {
      setError("");
      await apiFetch("/api/rules/reorder", {
        method: "PUT",
        body: JSON.stringify({ rule_ids: next.map((r) => r.id) }),
      });
      await loadAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to reorder rules");
    }
  };

  const toggleRuleEnabled = async (r: AutomationRule, enabled: boolean) => {
    try {
      setError("");
      await apiFetch(`/api/rules/${r.id}`, {
        method: "PUT",
        body: JSON.stringify({ ...r, enabled }),
      });
      await loadAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to update rule");
    }
  };

  const deleteRule = async (id: string) => {
    if (!window.confirm("Delete automation rule?")) return;
    try {
      setError("");
      await apiFetch(`/api/rules/${id}`, { method: "DELETE" });
      await loadAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to delete rule");
    }
  };

  const runDryRun = async () => {
    setDryError("");
    const simulatedProbes: Record<string, { status_code: number; body: string }> = {};
    for (const p of referencedProbes) {
      const entry = drySimProbes[p.key];
      if (entry && entry.status_code.trim() !== "") {
        const sc = parseInt(entry.status_code, 10);
        if (Number.isFinite(sc)) {
          simulatedProbes[p.key] = {
            status_code: sc,
            body: entry.body || "",
          };
        }
      }
    }

    const payload: Record<string, unknown> = {
      kind: ruleKind,
      trigger_source: ruleKind === "trigger" ? triggerSource || "inbound_sms" : "",
      inbound_webhook_id:
        ruleKind === "trigger" && triggerSource === "inbound_webhook" ? inboundWebhookId : "",
      network_monitor_id:
        ruleKind === "trigger" && triggerSource === "network_monitor" ? networkMonitorId : "",
      cron_expression: ruleKind === "schedule" ? effectiveCron : "",
      expression,
      actions,
      simulated_probes: simulatedProbes,
    };

    if (ruleKind === "trigger" && triggerSource === "inbound_sms") {
      if (drySmsId) {
        payload.sms_id = drySmsId;
      } else {
        payload.sample = {
          sender: drySender,
          slot: Number(drySlot) || 1,
          body: dryBody,
        };
      }
    } else if (ruleKind === "trigger" && triggerSource === "inbound_webhook") {
      const headers: Record<string, string> = {};
      for (const line of dryWhHeadersText.split("\n")) {
        const idx = line.indexOf(":");
        if (idx > 0) {
          headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
        }
      }
      payload.webhook_sample = {
        rule_id: inboundWebhookId === "" ? dryWhRuleId.trim() : undefined,
        method: dryWhMethod,
        content_type: dryWhContentType,
        query: dryWhQuery,
        headers,
        body: dryWhBody,
      };
    } else if (ruleKind === "trigger" && triggerSource === "network_monitor") {
      payload.monitor_sample = {
        rule_id: networkMonitorId === "" ? dryMonRuleId.trim() : undefined,
        name: networkMonitorId === "" ? dryMonName.trim() : undefined,
        status: dryMonStatus,
        prev_status: dryMonPrevStatus,
        reason: dryMonReason,
        slot: Number(dryMonSlot) || 0,
        interface: dryMonInterface.trim(),
        consecutive_failures: Number(dryMonConsecFail) || 0,
        failed_count: Number(dryMonFailedCount) || 0,
        passed_count: Number(dryMonPassedCount) || 0,
        latency_ms: Number(dryMonLatencyMS) || 0,
        packet_loss_pct: Number(dryMonLossPct) || 0,
      };
    }

    try {
      const res = await apiFetch<DryRunResult>("/api/rules/dry-run", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      setDryResult(res);
    } catch (err) {
      setDryResult(null);
      setDryError(err instanceof Error ? err.message : "Dry-run simulation failed");
    }
  };

  const emptyMSISDN = (cellularSnapshot?.slots || []).some((sl) => sl.iccid && !sl.msisdn);
  const simNames = useMemo(() => {
    const seen = new Set<string>();
    const names: string[] = [];
    for (const sl of cellularSnapshot?.slots || []) {
      const n = (sl.friendly_name || "").trim();
      if (n && !seen.has(n)) {
        seen.add(n);
        names.push(n);
      }
    }
    return names;
  }, [cellularSnapshot]);
  const inboundById = useMemo(
    () => new Map(inboundWebhooks.map((w) => [w.id, w])),
    [inboundWebhooks],
  );
  const monitorById = useMemo(
    () => new Map(monitors.map((m) => [m.id, m])),
    [monitors],
  );

  const currentRawKey = makeRawValidationKey(ruleKind, triggerSource, expression);
  const rawInvalid = editorMode === "raw" && diagError !== null && validatedRawKey === currentRawKey;

  return (
    <div className="space-y-6">
      {editorOpen ? (
        <RuleEditor
          editingId={editingId}
          ruleName={ruleName}
          ruleEnabled={ruleEnabled}
          ruleKind={ruleKind}
          triggerSource={triggerSource}
          inboundWebhookId={inboundWebhookId}
          networkMonitorId={networkMonitorId}
          schedulePreset={schedulePreset}
          cronExpression={cronExpression}
          cronPreview={cronPreview}
          cronValidating={cronValidating}
          stopOnMatch={stopOnMatch}
          rateLimitCount={rateLimitCount}
          rateLimitWindow={rateLimitWindow}
          editorMode={editorMode}
          dnf={dnf}
          expression={expression}
          isDNF={isDNF}
          diagError={diagError}
          rawInvalid={rawInvalid}
          saveError={saveError}
          actions={actions}
          saving={saving}
          emptyMSISDN={emptyMSISDN}
          sshCreds={creds}
          outboundWebhooks={outboundWebhooks}
          inboundWebhooks={inboundWebhooks}
          monitors={monitors}
          stockFailoverEnabled={Boolean(cellularSnapshot?.failover?.enable_switch)}
          simNames={simNames}
          onChangeRuleName={setRuleName}
          onChangeRuleEnabled={setRuleEnabled}
          onChangeRuleKind={handleRuleKindChange}
          onChangeTriggerSource={handleTriggerSourceChange}
          onChangeInboundWebhookId={setInboundWebhookId}
          onChangeNetworkMonitorId={setNetworkMonitorId}
          onChangeSchedulePreset={setSchedulePreset}
          onChangeCronExpression={setCronExpression}
          onChangeStopOnMatch={setStopOnMatch}
          onChangeRateLimitCount={(v) => {
            setRateLimitTouched(true);
            setRateLimitCount(v);
          }}
          onChangeRateLimitWindow={setRateLimitWindow}
          onUpdateDNF={handleUpdateDNF}
          onChangeExpression={handleChangeRawExpression}
          onSwitchToVisual={switchToVisual}
          onSwitchToRaw={switchToRaw}
          onChangeActions={setActions}
          onOpenDryRun={openDryRun}
          onCancel={() => {
            clearTimers();
            setEditorOpen(false);
          }}
          onSave={saveRule}
        />
      ) : (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold">Automation Rules</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Event-triggered (Inbound SMS, Inbound Webhook, Network Monitor) and scheduled Cron automation rules.
              </p>
            </div>
            <Button size="sm" onClick={openNewRule}>
              <Plus className="h-3.5 w-3.5" />
              New Rule
            </Button>
          </div>

          {error && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-2 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/30 dark:text-red-300">
              {error}
            </div>
          )}

          {/* Priority-ordered Rules List */}
          <Card>
            <CardHeader>
              <CardTitle>Ordered Rules</CardTitle>
              <CardDescription>
                Triggered rules evaluate in priority order; Scheduled rules fire independently on their configured Cron
                schedule.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {rules.length === 0 ? (
                <p className="text-sm text-slate-500">No automation rules configured yet.</p>
              ) : (
                rules.map((r, idx) => {
                  const isSchedule = r.kind === "schedule";
                  const isWebhook = !isSchedule && r.trigger_source === "inbound_webhook";
                  const isMonitor = !isSchedule && r.trigger_source === "network_monitor";
                  const boundInbound = r.inbound_webhook_id ? inboundById.get(r.inbound_webhook_id) : undefined;
                  const boundMonitor = r.network_monitor_id ? monitorById.get(r.network_monitor_id) : undefined;
                  return (
                    <div
                      key={r.id}
                      className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200/80 bg-slate-50/70 p-3.5 dark:border-slate-800 dark:bg-slate-950/60"
                    >
                      <div className="min-w-0 flex-1 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge variant="outline">#{idx + 1}</Badge>
                          <span className="text-sm font-medium">{r.name}</span>
                          {isSchedule ? (
                            <Badge variant="default" className="gap-1">
                              <Clock className="h-3 w-3" />
                              Scheduled ·{" "}
                              {r.schedule_preset && r.schedule_preset !== "custom"
                                ? formatSchedulePreset(r.schedule_preset)
                                : r.cron_expression}
                            </Badge>
                          ) : isWebhook ? (
                            <Badge variant="success" className="gap-1">
                              <Webhook className="h-3 w-3" />
                              Inbound Webhook{boundInbound ? `: ${boundInbound.name}` : " (Any)"}
                            </Badge>
                          ) : isMonitor ? (
                            <Badge variant="default" className="gap-1">
                              <Activity className="h-3 w-3" />
                              Network Monitor{boundMonitor ? `: ${boundMonitor.name}` : " (Any)"}
                            </Badge>
                          ) : (
                            <Badge variant="secondary" className="gap-1">
                              <Zap className="h-3 w-3" />
                              Inbound SMS
                            </Badge>
                          )}
                          {!isSchedule && (
                            <Badge variant={r.stop_on_match ? "warning" : "secondary"}>
                              {r.stop_on_match ? "Stop on Match" : "Continue"}
                            </Badge>
                          )}
                          <Badge variant="outline">
                            {r.rate_limit_count === 0
                              ? "Unlimited"
                              : `${r.rate_limit_count} / ${r.rate_limit_window_seconds}s`}
                          </Badge>
                          <Badge variant="outline">
                            {r.actions.length} Action{r.actions.length === 1 ? "" : "s"}
                          </Badge>
                          {r.expression_valid === false ? (
                            <Badge variant="destructive" title={r.expression_error || "Invalid rule expression"}>
                              Invalid expression
                            </Badge>
                          ) : (
                            !r.is_dnf && <Badge variant="secondary">Raw AST</Badge>
                          )}
                        </div>
                        <div className="rounded-md border border-slate-200/70 bg-white/80 px-2.5 py-1.5 text-xs dark:border-slate-800/90 dark:bg-slate-900/70">
                          <ExpressionCode expression={r.expression} />
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <Switch checked={r.enabled} onCheckedChange={(v) => toggleRuleEnabled(r, v)} />
                        <Button variant="ghost" size="icon" onClick={() => moveRule(idx, -1)} disabled={idx === 0}>
                          <ArrowUp className="h-4 w-4" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          onClick={() => moveRule(idx, 1)}
                          disabled={idx === rules.length - 1}
                        >
                          <ArrowDown className="h-4 w-4" />
                        </Button>
                        <Button variant="outline" size="sm" onClick={() => openEditRule(r)}>
                          Edit
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="text-red-600 hover:text-red-700 dark:text-red-400 dark:hover:text-red-300"
                          onClick={() => deleteRule(r.id)}
                        >
                          <Trash2 className="h-4 w-4" />
                        </Button>
                      </div>
                    </div>
                  );
                })
              )}
            </CardContent>
          </Card>
        </>
      )}

      {/* Interactive Dry-Run Simulator Modal */}
      <Dialog
        open={dryRunOpen}
        onOpenChange={setDryRunOpen}
        title="Dry-Run Rule Simulator"
        description="Simulates expression matching, optional active HTTP probe responses, and secret-safe action previews without executing live probes or external actions."
        maxWidthClass="max-w-2xl"
      >
        <div className="space-y-4 text-xs">
          <div className="rounded-lg border border-slate-200/80 bg-slate-50/80 px-3 py-2 dark:border-slate-800 dark:bg-slate-950/70">
            <div className="mb-1 flex items-center justify-between text-[11px] font-medium text-slate-500 dark:text-slate-400">
              <span>Active Expression</span>
              <Badge variant="outline">
                {ruleKind === "schedule"
                  ? `Scheduled (${effectiveCron})`
                  : triggerSource === "inbound_webhook"
                    ? "Inbound Webhook"
                    : triggerSource === "network_monitor"
                      ? "Network Monitor"
                      : "Inbound SMS"}
              </Badge>
            </div>
            <ExpressionCode expression={expression} className="text-xs" />
          </div>

          {ruleKind === "trigger" && triggerSource === "inbound_sms" && (
            <>
              <div className="space-y-2">
                <label className="block text-slate-700 dark:text-slate-300">
                  Historical Inbound SMS (Optional — search, page older rows, or enter direct SMS ID)
                </label>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <Input
                    value={drySmsSearch}
                    onChange={(e) => {
                      const q = e.target.value;
                      setDrySmsSearch(q);
                      void loadDryRunMessages(q, 0, false);
                    }}
                    placeholder="Filter inbox SMS by sender, SIM, or keyword..."
                  />
                  <Input
                    value={drySmsId}
                    onChange={(e) => setDrySmsId(e.target.value)}
                    placeholder="Direct SMS ID (optional override)"
                    className="font-mono text-xs"
                  />
                </div>
                <Select value={drySmsId} onChange={(e) => setDrySmsId(e.target.value)}>
                  <option value="">Use custom sample input below</option>
                  {recentSMS.map((m) => (
                    <option key={m.id} value={m.id}>
                      [SIM {m.slot}] {m.sender || m.recipient}: {m.body.slice(0, 40)} ({m.router_timestamp || m.received_at})
                    </option>
                  ))}
                </Select>
                {drySmsHasMore && (
                  <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                    <span>Loaded {recentSMS.length} matching messages</span>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={drySmsLoadingMore}
                      onClick={() => loadDryRunMessages(drySmsSearch, drySmsOffset + 200, true)}
                    >
                      {drySmsLoadingMore ? "Loading..." : "Load Older SMS"}
                    </Button>
                  </div>
                )}
              </div>

              {!drySmsId && (
                <div className="space-y-2">
                  <div className="grid grid-cols-3 gap-2">
                    <Input value={drySender} onChange={(e) => setDrySender(e.target.value)} placeholder="Sender" />
                    <Select value={drySlot} onChange={(e) => setDrySlot(e.target.value)}>
                      <option value="1">Slot 1</option>
                      <option value="2">Slot 2</option>
                    </Select>
                  </div>
                  <Textarea
                    rows={3}
                    value={dryBody}
                    onChange={(e) => setDryBody(e.target.value)}
                    placeholder="Sample SMS message body..."
                  />
                </div>
              )}
            </>
          )}

          {ruleKind === "trigger" && triggerSource === "inbound_webhook" && (
            <div className="space-y-2">
              {inboundWebhookId === "" && (
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">
                    Sample Webhook Rule ID (for &ldquo;Any Inbound Webhook&rdquo; rules)
                  </label>
                  <Input
                    value={dryWhRuleId}
                    onChange={(e) => setDryWhRuleId(e.target.value)}
                    placeholder="Webhook rule ID"
                    className="font-mono text-xs"
                  />
                </div>
              )}
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">HTTP Method</label>
                  <Select value={dryWhMethod} onChange={(e) => setDryWhMethod(e.target.value)}>
                    <option value="POST">POST</option>
                    <option value="GET">GET</option>
                    <option value="PUT">PUT</option>
                    <option value="PATCH">PATCH</option>
                    <option value="DELETE">DELETE</option>
                  </Select>
                </div>
                <div className="col-span-2">
                  <label className="mb-1 block text-[11px] text-slate-500">Content-Type</label>
                  <Input
                    value={dryWhContentType}
                    onChange={(e) => setDryWhContentType(e.target.value)}
                    placeholder="MIME media type"
                  />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-500">Query String (without leading ?)</label>
                <Input
                  value={dryWhQuery}
                  onChange={(e) => setDryWhQuery(e.target.value)}
                  placeholder="Query string"
                  className="font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-500">Headers (Key: Value per line)</label>
                <Textarea
                  rows={2}
                  value={dryWhHeadersText}
                  onChange={(e) => setDryWhHeadersText(e.target.value)}
                  className="font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-500">Request Body</label>
                <Textarea
                  rows={3}
                  value={dryWhBody}
                  onChange={(e) => setDryWhBody(e.target.value)}
                  className="font-mono text-xs"
                />
              </div>
            </div>
          )}

          {ruleKind === "trigger" && triggerSource === "network_monitor" && (
            <div className="space-y-2">
              {networkMonitorId === "" && (
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="mb-1 block text-[11px] text-slate-500">
                      Sample Monitor Rule ID
                    </label>
                    <Input
                      value={dryMonRuleId}
                      onChange={(e) => setDryMonRuleId(e.target.value)}
                      placeholder="wan_health"
                      className="font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-slate-500">
                      Sample Monitor Name
                    </label>
                    <Input
                      value={dryMonName}
                      onChange={(e) => setDryMonName(e.target.value)}
                      placeholder="WAN Health"
                    />
                  </div>
                </div>
              )}
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">Status</label>
                  <Select value={dryMonStatus} onChange={(e) => setDryMonStatus(e.target.value)}>
                    <option value="offline">offline</option>
                    <option value="degraded">degraded</option>
                    <option value="online">online</option>
                  </Select>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">Prev Status</label>
                  <Select value={dryMonPrevStatus} onChange={(e) => setDryMonPrevStatus(e.target.value)}>
                    <option value="online">online</option>
                    <option value="degraded">degraded</option>
                    <option value="offline">offline</option>
                    <option value="unknown">unknown</option>
                  </Select>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">Reason</label>
                  <Select value={dryMonReason} onChange={(e) => setDryMonReason(e.target.value)}>
                    <option value="http_failed">http_failed</option>
                    <option value="dns_failed">dns_failed</option>
                    <option value="icmp_failed">icmp_failed</option>
                    <option value="tcp_failed">tcp_failed</option>
                    <option value="interface_down">interface_down</option>
                    <option value="high_latency">high_latency</option>
                    <option value="packet_loss">packet_loss</option>
                    <option value="multi_failed">multi_failed</option>
                    <option value="none">none</option>
                  </Select>
                </div>
              </div>
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">Slot</label>
                  <Select value={dryMonSlot} onChange={(e) => setDryMonSlot(e.target.value)}>
                    <option value="1">Slot 1</option>
                    <option value="2">Slot 2</option>
                    <option value="0">0 (Unavailable / Default)</option>
                  </Select>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">Interface</label>
                  <Input
                    value={dryMonInterface}
                    onChange={(e) => setDryMonInterface(e.target.value)}
                    placeholder="rmnet_data0"
                    className="font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">Consecutive Failures</label>
                  <Input
                    type="number"
                    value={dryMonConsecFail}
                    onChange={(e) => setDryMonConsecFail(e.target.value)}
                  />
                </div>
              </div>
              <div className="grid grid-cols-4 gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">Failed Count</label>
                  <Input
                    type="number"
                    value={dryMonFailedCount}
                    onChange={(e) => setDryMonFailedCount(e.target.value)}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">Passed Count</label>
                  <Input
                    type="number"
                    value={dryMonPassedCount}
                    onChange={(e) => setDryMonPassedCount(e.target.value)}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">Latency (ms)</label>
                  <Input
                    type="number"
                    value={dryMonLatencyMS}
                    onChange={(e) => setDryMonLatencyMS(e.target.value)}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">Loss (%)</label>
                  <Input
                    type="number"
                    value={dryMonLossPct}
                    onChange={(e) => setDryMonLossPct(e.target.value)}
                  />
                </div>
              </div>
            </div>
          )}

          {ruleKind === "schedule" && (
            <div className="rounded-lg border border-slate-200/80 bg-slate-50 px-3 py-2 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
              Evaluates against the current cellular snapshot and server time using cron{" "}
              <code className="font-mono">{effectiveCron}</code> without waiting for the next scheduled tick.
            </div>
          )}

          {/* Simulated Active HTTP Probe Responses */}
          {referencedProbes.length > 0 && (
            <div className="space-y-2 rounded-lg border border-blue-200/80 bg-blue-50/40 p-3 dark:border-blue-500/30 dark:bg-blue-950/20">
              <div className="text-[11px] font-semibold text-blue-900 dark:text-blue-200">
                Simulated Active HTTP Probes (Zero Live Requests Sent)
              </div>
              <div className="space-y-2">
                {referencedProbes.map((p) => {
                  const val = drySimProbes[p.key] || { status_code: "0", body: "" };
                  return (
                    <div
                      key={p.key}
                      className="grid gap-2 rounded border border-slate-200 bg-white p-2 sm:grid-cols-3 dark:border-slate-800 dark:bg-slate-900/70"
                    >
                      <div className="sm:col-span-3 font-mono text-[11px] font-medium text-slate-700 dark:text-slate-300">
                        {p.executor === "router" ? "Router Probe" : "Device Probe"} · {p.ruleId}
                      </div>
                      <div>
                        <label className="mb-1 block text-[10px] text-slate-500">HTTP Status (blank = omitted / 0)</label>
                        <Input
                          type="number"
                          value={val.status_code}
                          onChange={(e) =>
                            setDrySimProbes((prev) => ({
                              ...prev,
                              [p.key]: { ...val, status_code: e.target.value },
                            }))
                          }
                          placeholder="0"
                          className="h-8 font-mono text-xs"
                        />
                      </div>
                      <div className="sm:col-span-2">
                        <label className="mb-1 block text-[10px] text-slate-500">Simulated Response Body</label>
                        <Input
                          value={val.body}
                          onChange={(e) =>
                            setDrySimProbes((prev) => ({
                              ...prev,
                              [p.key]: { ...val, body: e.target.value },
                            }))
                          }
                          placeholder="Response body"
                          className="h-8 font-mono text-xs"
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          <Button type="button" size="sm" onClick={runDryRun}>
            Run Simulation
          </Button>

          {dryError && (
            <div className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/35 dark:text-red-300">
              {dryError}
            </div>
          )}

          {dryResult && (
            <div className="space-y-3 rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
              {!dryResult.valid ? (
                <div className="text-red-700 dark:text-red-300">
                  Invalid expression [
                  {utf8ByteOffsetToUtf16Index(expression, dryResult.diagnostic?.start ?? 0)}:
                  {utf8ByteOffsetToUtf16Index(expression, dryResult.diagnostic?.end ?? 0)}]:{" "}
                  {dryResult.diagnostic?.message}
                </div>
              ) : (
                <>
                  <div className="flex items-center gap-2">
                    <Badge variant={dryResult.matched ? "success" : "secondary"}>
                      {dryResult.matched ? "Matched" : "Not Matched"}
                    </Badge>
                    {dryResult.captures.length > 0 && (
                      <span className="font-mono text-slate-700 dark:text-slate-300">
                        Captures: {JSON.stringify(dryResult.captures)}
                      </span>
                    )}
                  </div>
                  <div className="space-y-1.5">
                    {dryResult.trace.map((tr, i) => (
                      <div key={i} className="space-y-0.5 font-mono text-[11px]">
                        <div className="flex items-center justify-between gap-2">
                          <span className="break-all">{tr.expression}</span>
                          {tr.skipped ? (
                            <Badge variant="warning" className="shrink-0 px-1.5 py-0 text-[10px]">
                              Skipped
                            </Badge>
                          ) : (
                            <span
                              className={
                                tr.result
                                  ? "shrink-0 text-emerald-600 dark:text-emerald-400"
                                  : "shrink-0 text-slate-500"
                              }
                            >
                              {tr.result ? "True" : "False"}
                            </span>
                          )}
                        </div>
                        {tr.notice && (
                          <div className="text-[10px] text-amber-700 dark:text-amber-300">
                            {tr.notice}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                  <div className="space-y-2 border-t border-slate-200 pt-2 dark:border-slate-800">
                    {dryResult.action_previews.map((ap, i) => (
                      <div
                        key={i}
                        className="rounded border border-slate-200 bg-white p-2 dark:border-slate-800 dark:bg-transparent"
                      >
                        <div className="font-semibold">
                          #{ap.action_index + 1} {formatActionType(ap.action_type)} —{" "}
                          <span className="text-blue-700 dark:text-blue-300">{formatDryRunStatus(ap.status)}</span>
                        </div>
                        {ap.detail && (
                          <div className="text-slate-500 dark:text-slate-400">{capitalizeSentence(ap.detail)}</div>
                        )}
                        {ap.body_preview && (
                          <div className="mt-1 font-mono text-slate-700 dark:text-slate-300">{ap.body_preview}</div>
                        )}
                        {ap.webhooks?.map((w, wi) => (
                          <div key={wi} className="mt-1 space-y-0.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                            <div>
                              {w.method} {w.url_preview === "unavailable" ? "Unavailable" : w.url_preview} • Payload:{" "}
                              {w.body_preview}
                            </div>
                            {w.header_names && w.header_names.length > 0 && (
                              <div className="text-slate-500 dark:text-slate-400">
                                Non-Secret Headers: {w.header_names.join(", ")}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>
          )}
        </div>
      </Dialog>
    </div>
  );
}
