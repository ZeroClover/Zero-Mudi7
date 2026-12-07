import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  ArrowDown,
  ArrowLeft,
  ArrowLeftRight,
  ArrowUp,
  Braces,
  Check,
  ChevronDown,
  Clock,
  FlaskConical,
  Plus,
  Send,
  Terminal,
  Trash2,
  Webhook,
  Zap,
} from "lucide-react";
import { formatActionType } from "@/lib/format";
import {
  SCHEDULE_PRESET_CRON,
  getShellVariableGroups,
  getTemplateVariableGroups,
  type ActionConfig,
  type ActionVariableGroup,
  type CronValidateResult,
  type DNFModel,
  type DiagnosticError,
  type RuleKind,
  type SchedulePreset,
  type TriggerSource,
} from "@/lib/rules";
import type { NetworkMonitorView } from "@/lib/monitors";
import type { InboundWebhookView, OutboundWebhookView } from "@/lib/webhooks";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { HelpPopover } from "@/components/ui/help-popover";
import { Input, Textarea } from "@/components/ui/input";
import { Switch } from "@/components/ui/table";
import type { CredentialView } from "@/pages/CredentialsPage";
import { ExpressionEditor } from "./ExpressionEditor";
import { RuleSelect } from "./RuleSelect";

function VariablePickerPopover({
  groups,
  hint,
  onInsert,
}: {
  groups: ActionVariableGroup[];
  hint: string;
  onInsert: (token: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [openUpward, setOpenUpward] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const buttonRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!open) return;
    if (buttonRef.current) {
      const rect = buttonRef.current.getBoundingClientRect();
      const spaceBelow = window.innerHeight - rect.bottom;
      setOpenUpward(spaceBelow < 320 && rect.top > spaceBelow);
    }
    const handlePointerDown = (ev: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(ev.target as Node)) {
        setOpen(false);
      }
    };
    const handleEscape = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        setOpen(false);
        buttonRef.current?.focus();
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleEscape);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleEscape);
    };
  }, [open]);

  return (
    <div ref={containerRef} className="relative">
      <button
        ref={buttonRef}
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className={cn(
          "inline-flex cursor-pointer items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium transition-colors",
          open
            ? "border-blue-400 bg-blue-50 text-blue-700 dark:border-blue-500/60 dark:bg-blue-500/15 dark:text-blue-300"
            : "border-slate-200 bg-white text-slate-600 hover:border-slate-300 hover:text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-slate-600 dark:hover:text-slate-100",
        )}
      >
        <Braces className="h-3 w-3" />
        <span>Variables</span>
        <ChevronDown className={cn("h-3 w-3 transition-transform", open && "rotate-180")} />
      </button>

      {open && (
        <div
          className={cn(
            "absolute right-0 z-50 w-[420px] max-w-[calc(100vw-2rem)] overflow-hidden rounded-lg border border-slate-200 bg-white shadow-xl dark:border-slate-700/90 dark:bg-slate-900 dark:shadow-2xl",
            openUpward ? "bottom-[calc(100%+6px)]" : "top-[calc(100%+6px)]",
          )}
        >
          <div className="border-b border-slate-100 px-3 py-2 text-[11px] text-slate-500 dark:border-slate-800 dark:text-slate-400">
            {hint}
          </div>
          <div className="max-h-72 space-y-2.5 overflow-y-auto p-2.5">
            {groups.map((grp) => (
              <div key={grp.group}>
                <div className="mb-1 px-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
                  {grp.group}
                </div>
                <div className="space-y-0.5">
                  {grp.items.map((item) => (
                    <button
                      key={item.token}
                      type="button"
                      onClick={() => {
                        onInsert(item.token);
                        setOpen(false);
                      }}
                      className="flex w-full cursor-pointer items-baseline justify-between gap-3 rounded-md px-2 py-1 text-left transition-colors hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <code className="shrink-0 font-mono text-[11px] font-medium text-blue-700 dark:text-blue-300">
                        {item.token}
                      </code>
                      <span className="text-right text-[11px] text-slate-500 dark:text-slate-400">
                        {item.description}
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

interface RuleEditorProps {
  editingId: string;
  ruleName: string;
  ruleEnabled: boolean;
  ruleKind: RuleKind;
  triggerSource: TriggerSource;
  inboundWebhookId: string;
  networkMonitorId: string;
  schedulePreset: SchedulePreset;
  cronExpression: string;
  cronPreview: CronValidateResult | null;
  cronValidating: boolean;
  stopOnMatch: boolean;
  rateLimitCount: string;
  rateLimitWindow: string;
  editorMode: "visual" | "raw";
  dnf: DNFModel;
  expression: string;
  isDNF: boolean;
  diagError: DiagnosticError | null;
  rawInvalid: boolean;
  saveError: string;
  actions: ActionConfig[];
  saving: boolean;
  emptyMSISDN: boolean;
  sshCreds: CredentialView[];
  outboundWebhooks: OutboundWebhookView[];
  inboundWebhooks: InboundWebhookView[];
  monitors: NetworkMonitorView[];
  stockFailoverEnabled?: boolean;
  simNames?: string[];
  onChangeRuleName: (v: string) => void;
  onChangeRuleEnabled: (v: boolean) => void;
  onChangeRuleKind: (v: RuleKind) => void;
  onChangeTriggerSource: (v: TriggerSource) => void;
  onChangeInboundWebhookId: (v: string) => void;
  onChangeNetworkMonitorId: (v: string) => void;
  onChangeSchedulePreset: (v: SchedulePreset) => void;
  onChangeCronExpression: (v: string) => void;
  onChangeStopOnMatch: (v: boolean) => void;
  onChangeRateLimitCount: (v: string) => void;
  onChangeRateLimitWindow: (v: string) => void;
  onUpdateDNF: (nextDNF: DNFModel, immediate?: boolean) => void;
  onChangeExpression: (nextExpr: string) => void;
  onSwitchToVisual: () => void;
  onSwitchToRaw: () => void;
  onChangeActions: (nextActions: ActionConfig[]) => void;
  onOpenDryRun: () => void;
  onCancel: () => void;
  onSave: (e: React.FormEvent) => void;
}

function getActionIcon(type: ActionConfig["type"]) {
  switch (type) {
    case "exec_shell":
      return Terminal;
    case "send_sms":
      return Send;
    case "switch_sim":
      return ArrowLeftRight;
    case "webhook":
      return Webhook;
  }
}

export function RuleEditor({
  editingId,
  ruleName,
  ruleEnabled,
  ruleKind,
  triggerSource,
  inboundWebhookId,
  networkMonitorId,
  schedulePreset,
  cronExpression,
  cronPreview,
  cronValidating,
  stopOnMatch,
  rateLimitCount,
  rateLimitWindow,
  editorMode,
  dnf,
  expression,
  isDNF,
  diagError,
  rawInvalid,
  saveError,
  actions,
  saving,
  emptyMSISDN,
  sshCreds,
  outboundWebhooks,
  inboundWebhooks,
  monitors,
  stockFailoverEnabled,
  simNames,
  onChangeRuleName,
  onChangeRuleEnabled,
  onChangeRuleKind,
  onChangeTriggerSource,
  onChangeInboundWebhookId,
  onChangeNetworkMonitorId,
  onChangeSchedulePreset,
  onChangeCronExpression,
  onChangeStopOnMatch,
  onChangeRateLimitCount,
  onChangeRateLimitWindow,
  onUpdateDNF,
  onChangeExpression,
  onSwitchToVisual,
  onSwitchToRaw,
  onChangeActions,
  onOpenDryRun,
  onCancel,
  onSave,
}: RuleEditorProps) {
  const [addActionOpen, setAddActionOpen] = useState(false);
  const addActionRef = useRef<HTMLDivElement | null>(null);
  const textareaRefs = useRef<Record<string, HTMLTextAreaElement | null>>({});

  useEffect(() => {
    if (!addActionOpen) return;
    const handlePointerDown = (ev: MouseEvent) => {
      if (addActionRef.current && !addActionRef.current.contains(ev.target as Node)) {
        setAddActionOpen(false);
      }
    };
    const handleEscape = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") setAddActionOpen(false);
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleEscape);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleEscape);
    };
  }, [addActionOpen]);

  const isInboundSMS = ruleKind === "trigger" && triggerSource === "inbound_sms";

  const shellVarGroups = useMemo(
    () => getShellVariableGroups({ kind: ruleKind, triggerSource }),
    [ruleKind, triggerSource],
  );
  const templateVarGroups = useMemo(
    () => getTemplateVariableGroups({ kind: ruleKind, triggerSource }),
    [ruleKind, triggerSource],
  );

  const addActionOfType = (type: ActionConfig["type"]) => {
    setAddActionOpen(false);
    switch (type) {
      case "exec_shell":
        onChangeActions([
          ...actions,
          { type: "exec_shell", target: "router", script: "", timeout_seconds: 15 },
        ]);
        break;
      case "send_sms":
        onChangeActions([
          ...actions,
          isInboundSMS
            ? { type: "send_sms", recipient: "{{sms.sender}}", slot_mode: "same_as_incoming", template: "" }
            : { type: "send_sms", recipient: "", slot_mode: "active_data_slot", template: "" },
        ]);
        break;
      case "switch_sim":
        onChangeActions([...actions, { type: "switch_sim", switch_target: "other_slot" }]);
        break;
      case "webhook":
        onChangeActions([...actions, { type: "webhook", webhook_ids: [] }]);
        break;
    }
  };

  const moveAction = (idx: number, delta: -1 | 1) => {
    const target = idx + delta;
    if (target < 0 || target >= actions.length) return;
    const next = [...actions];
    [next[idx], next[target]] = [next[target], next[idx]];
    onChangeActions(next);
  };

  const updateAction = (idx: number, patch: Partial<ActionConfig>) => {
    const next = [...actions];
    next[idx] = { ...next[idx], ...patch };
    onChangeActions(next);
  };

  const insertIntoActionTextarea = (
    refKey: string,
    idx: number,
    field: "script" | "template",
    currentValue: string,
    token: string,
  ) => {
    const el = textareaRefs.current[refKey];
    if (!el) {
      updateAction(idx, { [field]: currentValue + token });
      return;
    }
    const start = el.selectionStart ?? currentValue.length;
    const end = el.selectionEnd ?? currentValue.length;
    const nextVal = currentValue.slice(0, start) + token + currentValue.slice(end);
    updateAction(idx, { [field]: nextVal });
    requestAnimationFrame(() => {
      el.focus();
      const pos = start + token.length;
      el.setSelectionRange(pos, pos);
    });
  };

  const parsedRateLimitCount =
    rateLimitCount.trim() === "" ? Number.NaN : Number(rateLimitCount);
  const rateLimitCountValid =
    Number.isInteger(parsedRateLimitCount) && parsedRateLimitCount >= 0;
  const parsedRateLimitWindow =
    rateLimitWindow.trim() === "" ? Number.NaN : Number(rateLimitWindow);

  const cronInvalid = ruleKind === "schedule" && cronPreview !== null && !cronPreview.valid;

  const smsSlotOptions = isInboundSMS
    ? [
        { value: "same_as_incoming", label: "Same as incoming slot" },
        { value: "active_data_slot", label: "Active data slot" },
        { value: "slot_1", label: "SIM Slot 1" },
        { value: "slot_2", label: "SIM Slot 2" },
      ]
    : [
        { value: "active_data_slot", label: "Active data slot" },
        { value: "slot_1", label: "SIM Slot 1" },
        { value: "slot_2", label: "SIM Slot 2" },
      ];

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
          Back to Automation Rules
        </button>

        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {editingId ? "Edit Automation Rule" : "Create Automation Rule"}
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Configure when this rule runs, what conditions it checks, and what actions to execute.
          </p>
        </div>
      </div>

      <fieldset disabled={saving} className="min-w-0 space-y-5 border-0 p-0">
      {/* Card 1: Rule Details & Mode */}
      <Card>
        <CardHeader className="pb-4">
          <CardTitle>Rule Details &amp; Trigger Mode</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div>
            <label
              htmlFor="rule-name-input"
              className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Rule Name
            </label>
            <Input
              id="rule-name-input"
              value={ruleName}
              onChange={(e) => onChangeRuleName(e.target.value)}
              required
              placeholder="Rule name"
              className="rounded-lg"
            />
          </div>

          {/* Mode selector: Triggered vs Scheduled */}
          <div className="space-y-3 border-t border-slate-100 pt-4 dark:border-slate-800/80">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Execution Mode
              </label>
              <div className="grid gap-3 sm:grid-cols-2">
                <button
                  type="button"
                  onClick={() => onChangeRuleKind("trigger")}
                  className={cn(
                    "flex cursor-pointer items-start gap-3 rounded-lg border p-3 text-left transition-colors",
                    ruleKind === "trigger"
                      ? "border-blue-500 bg-blue-50/70 text-blue-950 dark:border-blue-500/70 dark:bg-blue-500/15 dark:text-slate-100"
                      : "border-slate-200 bg-white text-slate-700 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300",
                  )}
                >
                  <Zap className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
                  <div>
                    <div className="text-xs font-semibold">Triggered</div>
                    <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      Runs on incoming SMS, inbound webhook calls, or network monitor transitions.
                    </div>
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => onChangeRuleKind("schedule")}
                  className={cn(
                    "flex cursor-pointer items-start gap-3 rounded-lg border p-3 text-left transition-colors",
                    ruleKind === "schedule"
                      ? "border-blue-500 bg-blue-50/70 text-blue-950 dark:border-blue-500/70 dark:bg-blue-500/15 dark:text-slate-100"
                      : "border-slate-200 bg-white text-slate-700 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300",
                  )}
                >
                  <Clock className="mt-0.5 h-4 w-4 shrink-0 text-violet-600 dark:text-violet-400" />
                  <div>
                    <div className="text-xs font-semibold">Scheduled</div>
                    <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      Runs on a recurring cron schedule.
                    </div>
                  </div>
                </button>
              </div>
            </div>

            {ruleKind === "trigger" ? (
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Trigger Source
                  </label>
                  <RuleSelect
                    value={triggerSource || "inbound_sms"}
                    ariaLabel="Trigger source"
                    options={[
                      {
                        value: "inbound_sms",
                        label: "Inbound SMS",
                        sublabel: "Triggered by newly arrived SMS",
                      },
                      {
                        value: "inbound_webhook",
                        label: "Inbound Webhook",
                        sublabel: "Triggered by authenticated HTTP calls",
                      },
                      {
                        value: "network_monitor",
                        label: "Network Monitor",
                        sublabel: "Triggered by monitor health transitions & repeats",
                      },
                    ]}
                    onChange={(v) => onChangeTriggerSource(v as TriggerSource)}
                  />
                </div>

                {triggerSource === "inbound_webhook" && (
                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Inbound Webhook Binding
                    </label>
                    <RuleSelect
                      value={inboundWebhookId}
                      ariaLabel="Inbound webhook binding"
                      options={[
                        {
                          value: "",
                          label: "Any Inbound Webhook",
                          sublabel: "Matches events from any enabled inbound endpoint",
                        },
                        ...inboundWebhooks.map((iw) => ({
                          value: iw.id,
                          label: iw.name,
                          sublabel: iw.endpoint_path,
                          badge: iw.enabled ? "Active" : "Disabled",
                        })),
                      ]}
                      onChange={onChangeInboundWebhookId}
                    />
                  </div>
                )}

                {triggerSource === "network_monitor" && (
                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Network Monitor Binding
                    </label>
                    <RuleSelect
                      value={networkMonitorId}
                      ariaLabel="Network monitor binding"
                      options={[
                        {
                          value: "",
                          label: "Any Network Monitor",
                          sublabel: "Matches events from any enabled Network Monitor",
                        },
                        ...monitors.map((m) => ({
                          value: m.id,
                          label: m.name,
                          sublabel: m.rule_id,
                          badge: m.enabled ? "Enabled" : "Disabled",
                        })),
                      ]}
                      onChange={onChangeNetworkMonitorId}
                    />
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-3">
                <div className="grid items-end gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1.5 flex min-h-4 items-center text-xs font-medium text-slate-700 dark:text-slate-300">
                      Schedule Frequency
                    </label>
                    <RuleSelect
                      value={schedulePreset}
                      ariaLabel="Schedule preset"
                      options={[
                        { value: "daily", label: "Daily", sublabel: "0 0 * * * (00:00 local)" },
                        { value: "hourly", label: "Hourly", sublabel: "0 * * * * (minute 0)" },
                        { value: "every_10m", label: "Every 10 minutes", sublabel: "*/10 * * * *" },
                        { value: "every_minute", label: "Every minute", sublabel: "* * * * *" },
                        {
                          value: "custom",
                          label: "Custom Cron Expression",
                          sublabel: "5-field cron or descriptor",
                        },
                      ]}
                      onChange={(v) => onChangeSchedulePreset(v as SchedulePreset)}
                    />
                  </div>

                  <div>
                    <div className="mb-1.5 flex min-h-4 items-center gap-1">
                      <label
                        htmlFor="cron-expression-input"
                        className="text-xs font-medium text-slate-700 dark:text-slate-300"
                      >
                        Cron Expression {schedulePreset !== "custom" && "(Preset)"}
                      </label>
                      <HelpPopover
                        text="5-field cron (min hour dom month dow, no seconds) or descriptors (@daily, @hourly, @every 1m). Minimum interval: 1 minute."
                        label="Cron syntax help"
                        className="-my-1"
                      />
                    </div>
                    <Input
                      id="cron-expression-input"
                      value={
                        schedulePreset === "custom"
                          ? cronExpression
                          : SCHEDULE_PRESET_CRON[schedulePreset]
                      }
                      readOnly={schedulePreset !== "custom"}
                      onChange={(e) => onChangeCronExpression(e.target.value)}
                      placeholder="5-field cron or descriptor"
                      className="rounded-lg font-mono text-xs"
                    />
                  </div>
                </div>

                {/* Live Cron Validation & Next-Run Preview */}
                <div
                  className={cn(
                    "rounded-lg border px-3.5 py-2.5 text-xs",
                    cronInvalid
                      ? "border-red-200 bg-red-50/90 text-red-700 dark:border-red-500/40 dark:bg-red-950/35 dark:text-red-300"
                      : "border-slate-200/90 bg-slate-50/80 text-slate-700 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300",
                  )}
                >
                  {cronValidating ? (
                    <span className="text-slate-500">Validating schedule…</span>
                  ) : cronPreview ? (
                    cronPreview.valid ? (
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-medium text-emerald-700 dark:text-emerald-400">
                            Valid Cron Expression
                          </span>
                          {cronPreview.timezone && (
                            <Badge variant="outline" className="font-mono text-[10px]">
                              TZ: {cronPreview.timezone}
                            </Badge>
                          )}
                        </div>
                        {cronPreview.next_runs && cronPreview.next_runs.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1.5 pt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                            <span>Next runs:</span>
                            {cronPreview.next_runs.slice(0, 3).map((ts, i) => (
                              <span
                                key={i}
                                className="rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-slate-700 dark:bg-slate-900 dark:text-slate-300"
                              >
                                {new Date(ts).toLocaleString()}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="flex items-start gap-2">
                        <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        <span>{cronPreview.error || "Invalid cron expression"}</span>
                      </div>
                    )
                  ) : (
                    <span className="text-slate-500">Enter a cron expression to preview next scheduled runs.</span>
                  )}
                </div>
              </div>
            )}
          </div>

          <div className="flex items-center justify-between gap-4 border-t border-slate-100 pt-4 dark:border-slate-800/80">
            <div>
              <div className="text-xs font-medium text-slate-800 dark:text-slate-200">Enable this rule</div>
              <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                Disabled rules stay saved without executing.
              </div>
            </div>
            <Switch checked={ruleEnabled} onCheckedChange={onChangeRuleEnabled} aria-label="Enable rule" />
          </div>
        </CardContent>
      </Card>

      {/* Card 2: Context-Aware Condition Expression Editor */}
      <ExpressionEditor
        ruleKind={ruleKind}
        triggerSource={triggerSource}
        outboundWebhooks={outboundWebhooks}
        inboundWebhooks={inboundWebhooks}
        monitors={monitors}
        simNames={simNames}
        editorMode={editorMode}
        dnf={dnf}
        expression={expression}
        isDNF={isDNF}
        diagError={diagError}
        rawInvalid={rawInvalid}
        onUpdateDNF={onUpdateDNF}
        onChangeExpression={onChangeExpression}
        onSwitchToVisual={onSwitchToVisual}
        onSwitchToRaw={onSwitchToRaw}
      />

      {/* Card 3: Then take action… with unified Add Action button */}
      <Card>
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <CardTitle>Then take action…</CardTitle>
              <CardDescription className="mt-1">
                Actions run sequentially when matched without stopping on individual errors.
              </CardDescription>
            </div>

            <div ref={addActionRef} className="relative">
              <Button
                type="button"
                size="sm"
                variant="outline"
                aria-haspopup="menu"
                aria-expanded={addActionOpen}
                onClick={() => setAddActionOpen((v) => !v)}
              >
                <Plus className="h-3.5 w-3.5" />
                Add Action
                <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
              </Button>

              {addActionOpen && (
                <div
                  role="menu"
                  className="absolute right-0 top-[calc(100%+6px)] z-50 w-64 overflow-hidden rounded-lg border border-slate-200 bg-white p-1 shadow-lg dark:border-slate-700 dark:bg-slate-900 dark:shadow-2xl"
                >
                  {[
                    {
                      type: "exec_shell" as const,
                      label: "Shell Script",
                      desc: "Run script on Mudi 7 router, container, or external SSH",
                      icon: Terminal,
                    },
                    {
                      type: "send_sms" as const,
                      label: "Send SMS",
                      desc: isInboundSMS
                        ? "Reply or send SMS via router modem"
                        : "Send SMS via active data or fixed SIM slot",
                      icon: Send,
                    },
                    {
                      type: "switch_sim" as const,
                      label: "Switch SIM",
                      desc: "Switch active cellular data SIM slot",
                      icon: ArrowLeftRight,
                    },
                    {
                      type: "webhook" as const,
                      label: "Webhook",
                      desc: "Dispatch one or more Outbound Webhooks concurrently",
                      icon: Webhook,
                    },
                  ].map((item) => {
                    const Icon = item.icon;
                    return (
                      <button
                        key={item.type}
                        type="button"
                        role="menuitem"
                        onClick={() => addActionOfType(item.type)}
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

        <CardContent className="space-y-3">
          {actions.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-300 bg-slate-50/70 px-4 py-6 text-center text-xs text-slate-500 dark:border-slate-700 dark:bg-slate-950/40 dark:text-slate-400">
              No actions configured. Click <strong>Add Action</strong> above to run actions when this rule matches.
            </div>
          ) : (
            actions.map((act, idx) => {
              const Icon = getActionIcon(act.type);
              const scriptRefKey = `script-${idx}`;
              const templateRefKey = `template-${idx}`;
              return (
                <div
                  key={idx}
                  className="space-y-3.5 rounded-lg border border-slate-200/90 bg-slate-50/60 p-4 text-xs dark:border-slate-800 dark:bg-slate-950/50"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="inline-flex h-5 w-5 items-center justify-center rounded-md bg-slate-200/80 font-mono text-[11px] font-semibold text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                        {idx + 1}
                      </span>
                      <Icon className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" />
                      <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                        {formatActionType(act.type)}
                      </span>
                      {act.type === "send_sms" && emptyMSISDN && (
                        <Badge variant="warning" className="gap-1">
                          <AlertTriangle className="h-3 w-3" />
                          Router SIM MSISDN empty — self-loop guard cannot verify empty numbers
                        </Badge>
                      )}
                      {act.type === "switch_sim" && stockFailoverEnabled && (
                        <Badge variant="warning" className="gap-1">
                          <AlertTriangle className="h-3 w-3" />
                          Stock GL.iNet failover enabled — coordinate rules to avoid competing switches
                        </Badge>
                      )}
                    </div>

                    <div className="flex items-center gap-1">
                      {actions.length > 1 && (
                        <>
                          <Button
                            type="button"
                            size="icon"
                            variant="ghost"
                            disabled={idx === 0}
                            onClick={() => moveAction(idx, -1)}
                            title="Move action up"
                          >
                            <ArrowUp className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            type="button"
                            size="icon"
                            variant="ghost"
                            disabled={idx === actions.length - 1}
                            onClick={() => moveAction(idx, 1)}
                            title="Move action down"
                          >
                            <ArrowDown className="h-3.5 w-3.5" />
                          </Button>
                        </>
                      )}
                      <Button
                        type="button"
                        size="icon"
                        variant="ghost"
                        onClick={() => onChangeActions(actions.filter((_, i) => i !== idx))}
                        title="Remove action"
                      >
                        <Trash2 className="h-3.5 w-3.5 text-red-600 dark:text-red-400" />
                      </Button>
                    </div>
                  </div>

                  {act.type === "exec_shell" && (
                    <div className="space-y-3">
                      <div className="grid gap-3 sm:grid-cols-3">
                        <div>
                          <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                            Execution Target
                          </label>
                          <RuleSelect
                            value={act.target || "router"}
                            ariaLabel="Shell execution target"
                            options={[
                              { value: "router", label: "Mudi 7 Router", sublabel: "Default via active SSH pool" },
                              { value: "container", label: "Local Container", sublabel: "Sanitized local shell" },
                              {
                                value: "external_ssh",
                                label: "External SSH Host",
                                sublabel: "SSH Credential Vault target",
                              },
                            ]}
                            onChange={(nextTarget) =>
                              updateAction(idx, {
                                target: nextTarget,
                                credential_id: nextTarget === "external_ssh" ? act.credential_id : undefined,
                              })
                            }
                          />
                        </div>

                        {(act.target || "router") === "container" && (
                          <div>
                            <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                              Container Shell
                            </label>
                            <RuleSelect
                              value={act.container_shell || "sh"}
                              ariaLabel="Container shell"
                              options={[
                                { value: "sh", label: "sh" },
                                { value: "bash", label: "bash" },
                              ]}
                              onChange={(v) => updateAction(idx, { container_shell: v })}
                            />
                          </div>
                        )}

                        {act.target === "external_ssh" && (
                          <div>
                            <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                              SSH Credential
                            </label>
                            <RuleSelect
                              value={act.credential_id || ""}
                              ariaLabel="External SSH credential"
                              placeholder="Select SSH credential…"
                              options={sshCreds.map((c) => ({
                                value: c.id,
                                label: c.name,
                                sublabel: `shell: ${c.config.shell || "sh"}`,
                              }))}
                              onChange={(v) => updateAction(idx, { credential_id: v })}
                            />
                          </div>
                        )}
                      </div>

                      <div>
                        <div className="mb-1.5 flex items-center justify-between gap-2">
                          <label
                            htmlFor={`action-script-${idx}`}
                            className="text-[11px] font-medium text-slate-600 dark:text-slate-400"
                          >
                            Script
                          </label>
                          <VariablePickerPopover
                            groups={shellVarGroups}
                            hint="Available as shell environment variables. Click any variable to insert."
                            onInsert={(tok) =>
                              insertIntoActionTextarea(scriptRefKey, idx, "script", act.script || "", tok)
                            }
                          />
                        </div>
                        <Textarea
                          id={`action-script-${idx}`}
                          ref={(el) => {
                            textareaRefs.current[scriptRefKey] = el;
                          }}
                          rows={3}
                          value={act.script || ""}
                          onChange={(e) => updateAction(idx, { script: e.target.value })}
                          placeholder="Enter shell commands…"
                          className="rounded-lg font-mono text-xs"
                        />
                      </div>
                    </div>
                  )}

                  {act.type === "send_sms" && (
                    <div className="space-y-3">
                      <div className="grid gap-3 sm:grid-cols-2">
                        <div>
                          <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                            Recipient
                          </label>
                          <Input
                            value={act.recipient || ""}
                            onChange={(e) => updateAction(idx, { recipient: e.target.value })}
                            placeholder={isInboundSMS ? "Phone number or {{sms.sender}}" : "Phone number"}
                            className="rounded-lg text-xs"
                          />
                        </div>
                        <div>
                          <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                            Outgoing SIM Slot
                          </label>
                          <RuleSelect
                            value={
                              !isInboundSMS && act.slot_mode === "same_as_incoming"
                                ? "active_data_slot"
                                : act.slot_mode || (isInboundSMS ? "same_as_incoming" : "active_data_slot")
                            }
                            ariaLabel="Outgoing SIM slot"
                            options={smsSlotOptions}
                            onChange={(v) => updateAction(idx, { slot_mode: v })}
                          />
                        </div>
                      </div>
                      <div>
                        <div className="mb-1.5 flex items-center justify-between gap-2">
                          <label
                            htmlFor={`action-template-${idx}`}
                            className="text-[11px] font-medium text-slate-600 dark:text-slate-400"
                          >
                            Message Template
                          </label>
                          <VariablePickerPopover
                            groups={templateVarGroups}
                            hint="Replaced with live event values when sending. Click any variable to insert."
                            onInsert={(tok) =>
                              insertIntoActionTextarea(templateRefKey, idx, "template", act.template || "", tok)
                            }
                          />
                        </div>
                        <Textarea
                          id={`action-template-${idx}`}
                          ref={(el) => {
                            textareaRefs.current[templateRefKey] = el;
                          }}
                          rows={2}
                          value={act.template || ""}
                          onChange={(e) => updateAction(idx, { template: e.target.value })}
                          placeholder="Enter message text…"
                          className="rounded-lg text-xs"
                        />
                      </div>
                    </div>
                  )}

                  {act.type === "switch_sim" && (
                    <div className="flex flex-wrap items-end gap-5">
                      <div className="w-56">
                        <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                          Target Data SIM
                        </label>
                        <RuleSelect
                          value={act.switch_target || "other_slot"}
                          ariaLabel="Target SIM slot"
                          options={[
                            { value: "other_slot", label: "Switch to Other Slot" },
                            { value: "slot_1", label: "SIM Slot 1" },
                            { value: "slot_2", label: "SIM Slot 2" },
                          ]}
                          onChange={(v) => updateAction(idx, { switch_target: v })}
                        />
                      </div>
                      <div className="flex h-9 items-center gap-2.5">
                        <Switch
                          checked={!!act.pin_priority}
                          onCheckedChange={(v) => updateAction(idx, { pin_priority: v })}
                          aria-label="Pin slot priority"
                        />
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          Pin slot priority
                        </span>
                      </div>
                    </div>
                  )}

                  {act.type === "webhook" && (
                    <div className="space-y-2">
                      <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                        Outbound Webhooks (dispatched concurrently)
                      </label>
                      {outboundWebhooks.length === 0 ? (
                        <div className="rounded-lg border border-dashed border-slate-300 bg-white/70 px-3 py-3 text-slate-500 dark:border-slate-700 dark:bg-slate-900/40 dark:text-slate-400">
                          No outbound webhooks configured yet. Create one in <strong>Automation → Webhooks</strong> first.
                        </div>
                      ) : (
                        <div className="grid gap-2 sm:grid-cols-2">
                          {outboundWebhooks.map((w) => {
                            const selected = (act.webhook_ids || []).includes(w.id);
                            return (
                              <button
                                key={w.id}
                                type="button"
                                onClick={() => {
                                  const cur = new Set(act.webhook_ids || []);
                                  if (selected) cur.delete(w.id);
                                  else cur.add(w.id);
                                  updateAction(idx, { webhook_ids: Array.from(cur) });
                                }}
                                className={cn(
                                  "flex cursor-pointer items-center gap-2.5 rounded-lg border px-3 py-2 text-left transition-colors",
                                  selected
                                    ? "border-blue-500/80 bg-blue-50/70 text-blue-950 dark:border-blue-500/60 dark:bg-blue-500/15 dark:text-slate-100"
                                    : "border-slate-200 bg-white text-slate-700 hover:border-slate-300 hover:bg-slate-50 dark:border-slate-700/80 dark:bg-slate-900/60 dark:text-slate-200 dark:hover:border-slate-600",
                                )}
                              >
                                <span
                                  className={cn(
                                    "flex h-4 w-4 shrink-0 items-center justify-center rounded border transition-colors",
                                    selected
                                      ? "border-blue-600 bg-blue-600 text-white dark:border-blue-500 dark:bg-blue-500"
                                      : "border-slate-300 bg-white dark:border-slate-600 dark:bg-slate-950",
                                  )}
                                >
                                  {selected && <Check className="h-3 w-3" />}
                                </span>
                                <span className="min-w-0 flex-1">
                                  <span className="flex items-center gap-1.5">
                                    <span className="truncate font-medium">{w.name}</span>
                                    <span className="shrink-0 font-mono text-[10px] text-slate-400">{w.rule_id}</span>
                                  </span>
                                  <span className="block truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                    {w.config.method || "POST"} {w.secret_meta.url_preview}
                                  </span>
                                </span>
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </CardContent>
      </Card>

      {/* Card 4: Execution & Rate Limiting */}
      <Card>
        <CardHeader className="pb-4">
          <CardTitle>Execution &amp; Rate Limiting</CardTitle>
          <CardDescription>
            Control rule chaining behavior and optionally limit how often this rule can fire.
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-5 sm:grid-cols-2">
          {ruleKind === "trigger" ? (
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                After this rule matches
              </label>
              <RuleSelect
                value={stopOnMatch ? "stop" : "continue"}
                ariaLabel="Rule match behavior"
                options={[
                  {
                    value: "continue",
                    label: "Continue evaluating remaining rules",
                    sublabel: "Subsequent lower-priority rules can also trigger",
                  },
                  {
                    value: "stop",
                    label: "Stop evaluating further rules",
                    sublabel: "Halt evaluation for this event once matched",
                  },
                ]}
                onChange={(v) => onChangeStopOnMatch(v === "stop")}
              />
            </div>
          ) : (
            <div className="rounded-lg border border-slate-200/80 bg-slate-50/70 p-3 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-950/50 dark:text-slate-400">
              <div className="font-medium text-slate-800 dark:text-slate-200">Independent Scheduled Evaluation</div>
              <p className="mt-1 text-[11px]">
                Scheduled rules run independently on their own cron ticks. Overlapping ticks while a previous run is
                still active are skipped automatically.
              </p>
            </div>
          )}

          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Rate Limit (set 0 to disable)
            </label>
            <div className="flex items-center gap-2">
              <div className="flex-1">
                <Input
                  type="number"
                  min={0}
                  value={rateLimitCount}
                  onChange={(e) => onChangeRateLimitCount(e.target.value)}
                  aria-label="Max triggers"
                  className="rounded-lg"
                />
              </div>
              <span className="shrink-0 text-xs text-slate-500 dark:text-slate-400">runs per</span>
              <div className="flex-1">
                <Input
                  type="number"
                  min={1}
                  value={rateLimitWindow}
                  onChange={(e) => onChangeRateLimitWindow(e.target.value)}
                  aria-label="Rate limit window seconds"
                  disabled={parsedRateLimitCount === 0}
                  className="rounded-lg"
                />
              </div>
              <span className="shrink-0 text-xs text-slate-500 dark:text-slate-400">sec</span>
            </div>
            <p className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
              {!rateLimitCountValid
                ? "Enter an integer >= 0 (0 disables rate limiting)."
                : parsedRateLimitCount === 0
                  ? "Rate limiting is disabled (0 = unlimited)."
                  : `At most ${parsedRateLimitCount} runs per ${
                      Number.isFinite(parsedRateLimitWindow) && parsedRateLimitWindow > 0 ? parsedRateLimitWindow : 300
                    } seconds.`}
            </p>
          </div>
        </CardContent>
      </Card>
      </fieldset>

      {saveError && (
        <div className="flex items-start gap-2 rounded-xl border border-red-200 bg-red-50/90 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/35 dark:text-red-300">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-600 dark:text-red-400" />
          <span>{saveError}</span>
        </div>
      )}

      {/* Bottom Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200/90 bg-white px-5 py-3.5 shadow-xs dark:border-slate-800 dark:bg-slate-900/70">
        <Button type="button" variant="secondary" size="sm" disabled={saving} onClick={onOpenDryRun}>
          <FlaskConical className="h-3.5 w-3.5" />
          Dry-Run Simulator
        </Button>

        <div className="flex items-center gap-2">
          <Button type="button" variant="ghost" disabled={saving} onClick={onCancel}>
            Cancel
          </Button>
          <Button
            type="submit"
            disabled={
              saving ||
              !rateLimitCountValid ||
              cronInvalid ||
              (editorMode === "visual" && diagError !== null) ||
              rawInvalid
            }
          >
            {saving ? "Saving…" : editingId ? "Save Changes" : "Create Rule"}
          </Button>
        </div>
      </div>
    </form>
  );
}
