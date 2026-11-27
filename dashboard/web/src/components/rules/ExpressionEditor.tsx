import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  Check,
  Code2,
  Copy,
  Info,
  SlidersHorizontal,
  X,
} from "lucide-react";
import {
  TRANSFORM_OPTIONS,
  WEBHOOK_HEADER_CUSTOM_SENTINEL,
  WEBHOOK_QUERY_CUSTOM_SENTINEL,
  changeLeafField,
  changeLeafOperator,
  changeLeafTransform,
  getAvailableFieldsForContext,
  getBoolLeafValue,
  getEffectiveLeafType,
  getFieldDef,
  getLeafOperatorKey,
  getOperatorsForLeaf,
  isDynamicWebhookHeaderField,
  isDynamicWebhookQueryField,
  isProbeBodyField,
  makeDefaultDNFForContext,
  makeDefaultLeafForInsert,
  type DNFLeaf,
  type DNFModel,
  type DiagnosticError,
  type RuleContext,
  type RuleKind,
  type TransformName,
  type TriggerSource,
} from "@/lib/rules";
import type { OutboundWebhookView } from "@/lib/webhooks";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/table";
import { ExpressionCode } from "./ExpressionCode";
import { RuleSelect, type RuleSelectOption } from "./RuleSelect";
import { ValueTagInput } from "./ValueTagInput";

function TransformPicker({
  value,
  onChange,
}: {
  value: TransformName;
  onChange: (next: TransformName) => void;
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
      setOpenUpward(spaceBelow < 220 && rect.top > spaceBelow);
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

  const active = value !== "";

  return (
    <div ref={containerRef} className="relative shrink-0">
      <button
        ref={buttonRef}
        type="button"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label="String transform"
        title={active ? `Transform: ${value}()` : "Apply string transform (lower, upper, len)"}
        onClick={() => setOpen((v) => !v)}
        className={cn(
          "inline-flex h-9 cursor-pointer items-center justify-center rounded-lg border font-mono text-xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/80",
          active
            ? "border-blue-300 bg-blue-50/80 px-2.5 font-medium text-blue-700 hover:bg-blue-100/70 dark:border-blue-500/40 dark:bg-blue-500/15 dark:text-blue-300 dark:hover:bg-blue-500/25"
            : open
              ? "w-9 border-blue-500 bg-white text-blue-600 ring-2 ring-blue-500/15 dark:border-blue-500 dark:bg-slate-950 dark:text-blue-400"
              : "w-9 border-slate-300/90 bg-white text-slate-400 hover:border-slate-400 hover:text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-500 dark:hover:border-slate-600 dark:hover:text-slate-200",
        )}
      >
        {active ? `${value}()` : <span className="italic">fx</span>}
      </button>

      {open && (
        <div
          role="listbox"
          className={cn(
            "absolute right-0 z-50 w-56 overflow-hidden rounded-lg border border-slate-200 bg-white p-1 shadow-lg dark:border-slate-700/90 dark:bg-slate-900 dark:shadow-2xl",
            openUpward ? "bottom-[calc(100%+4px)]" : "top-[calc(100%+4px)]",
          )}
        >
          <div className="px-2.5 pb-1 pt-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
            String Transform
          </div>
          {TRANSFORM_OPTIONS.map((opt) => {
            const isSelected = opt.value === value;
            return (
              <button
                key={opt.value || "raw"}
                type="button"
                role="option"
                aria-selected={isSelected}
                onClick={() => {
                  onChange(opt.value);
                  setOpen(false);
                  buttonRef.current?.focus();
                }}
                className={cn(
                  "flex w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-left transition-colors",
                  isSelected
                    ? "bg-blue-50 text-blue-700 dark:bg-blue-500/15 dark:text-blue-300"
                    : "text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800",
                )}
              >
                <span className="min-w-0 flex-1">
                  <span className={cn("block text-xs font-medium", opt.value && "font-mono")}>
                    {opt.label}
                  </span>
                  <span className="block text-[11px] text-slate-400 dark:text-slate-500">
                    {opt.description}
                  </span>
                </span>
                {isSelected && <Check className="h-3.5 w-3.5 shrink-0 text-blue-600 dark:text-blue-400" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

interface ExpressionEditorProps {
  ruleKind: RuleKind;
  triggerSource: TriggerSource;
  outboundWebhooks: OutboundWebhookView[];
  editorMode: "visual" | "raw";
  dnf: DNFModel;
  expression: string;
  isDNF: boolean;
  diagError: DiagnosticError | null;
  onUpdateDNF: (nextDNF: DNFModel, immediate?: boolean) => void;
  onChangeExpression: (nextExpression: string) => void;
  onSwitchToVisual: () => void;
  onSwitchToRaw: () => void;
}

const RAW_QUICK_OPERATORS = [
  { label: "and", insert: " and " },
  { label: "or", insert: " or " },
  { label: "not", insert: "not " },
  { label: "eq", insert: " eq " },
  { label: "ne", insert: " ne " },
  { label: "contains", insert: ' contains ""' },
  { label: "matches", insert: ' matches r#""#' },
  { label: "not matches", insert: ' not matches r#""#' },
  { label: "in {…}", insert: ' in {""}' },
  { label: "not in {…}", insert: " not in {200, 204}" },
  { label: "true", insert: "true" },
];

function NumericValueInput({
  value,
  placeholder,
  ariaLabel,
  onCommit,
}: {
  value: unknown;
  placeholder: string;
  ariaLabel: string;
  onCommit: (num: number) => void;
}) {
  const numericStr = value === undefined || value === null ? "" : String(value);
  const [draft, setDraft] = useState(numericStr);
  const [focused, setFocused] = useState(false);

  useEffect(() => {
    if (!focused) {
      setDraft(numericStr);
    }
  }, [numericStr, focused]);

  const invalid = draft.trim() !== "" && !/^-?\d+$/.test(draft.trim());

  return (
    <input
      type="text"
      inputMode="numeric"
      aria-label={ariaLabel}
      value={draft}
      placeholder={placeholder}
      onFocus={() => setFocused(true)}
      onBlur={() => {
        setFocused(false);
        const trimmed = draft.trim();
        if (/^-?\d+$/.test(trimmed)) {
          onCommit(parseInt(trimmed, 10));
        } else {
          setDraft(numericStr);
        }
      }}
      onChange={(e) => {
        const next = e.target.value;
        setDraft(next);
        const trimmed = next.trim();
        if (/^-?\d+$/.test(trimmed)) {
          onCommit(parseInt(trimmed, 10));
        }
      }}
      className={cn(
        "flex h-9 w-full rounded-lg border px-3 text-[13px] text-slate-900 placeholder:text-slate-400 transition-colors focus-visible:outline-none focus-visible:ring-2 dark:text-slate-100 dark:placeholder:text-slate-500",
        invalid
          ? "border-red-400 bg-white focus-visible:ring-red-500/20 dark:border-red-500/70 dark:bg-slate-950"
          : "border-slate-300/90 bg-white hover:border-slate-400 focus-visible:border-blue-500 focus-visible:ring-blue-500/20 dark:border-slate-700 dark:bg-slate-950 dark:hover:border-slate-600",
      )}
    />
  );
}

const RESERVED_HEADER_KEYS = new Set(["authorization", "proxy_authorization", "cookie"]);

export function ExpressionEditor({
  ruleKind,
  triggerSource,
  outboundWebhooks,
  editorMode,
  dnf,
  expression,
  isDNF,
  diagError,
  onUpdateDNF,
  onChangeExpression,
  onSwitchToVisual,
  onSwitchToRaw,
}: ExpressionEditorProps) {
  const [copied, setCopied] = useState(false);
  const rawTextareaRef = useRef<HTMLTextAreaElement | null>(null);

  const ruleCtx: RuleContext = useMemo(
    () => ({ kind: ruleKind, triggerSource }),
    [ruleKind, triggerSource],
  );

  const availableFields = useMemo(
    () => getAvailableFieldsForContext(ruleCtx, outboundWebhooks),
    [ruleCtx, outboundWebhooks],
  );

  const fieldOptions: RuleSelectOption[] = useMemo(
    () =>
      availableFields.map((f) => ({
        value: f.name,
        label: f.label,
        sublabel:
          f.name === WEBHOOK_HEADER_CUSTOM_SENTINEL
            ? "webhook.header.<name>"
            : f.name === WEBHOOK_QUERY_CUSTOM_SENTINEL
              ? "webhook.query.<param>"
              : f.name,
        badge: f.type,
        group: f.category,
      })),
    [availableFields],
  );

  const totalLeaves = useMemo(
    () => dnf.groups.reduce((sum, g) => sum + g.leaves.length, 0),
    [dnf],
  );

  const copyExpression = async () => {
    if (!expression) return;
    try {
      await navigator.clipboard.writeText(expression);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard unavailable in insecure context
    }
  };

  const insertAtCursor = (snippet: string) => {
    const el = rawTextareaRef.current;
    if (!el) {
      onChangeExpression(expression ? `${expression}${snippet}` : snippet);
      return;
    }
    const start = el.selectionStart ?? expression.length;
    const end = el.selectionEnd ?? expression.length;
    const next = expression.slice(0, start) + snippet + expression.slice(end);
    onChangeExpression(next);
    requestAnimationFrame(() => {
      el.focus();
      const pos = start + snippet.length;
      el.setSelectionRange(pos, pos);
    });
  };

  const toggleMatchAll = (enabled: boolean) => {
    if (enabled) {
      onUpdateDNF({ match_all: true, groups: [] }, true);
    } else {
      onUpdateDNF(makeDefaultDNFForContext(ruleCtx), true);
    }
  };

  const mutateLeaf = (gIdx: number, lIdx: number, updater: (leaf: DNFLeaf) => DNFLeaf, immediate = true) => {
    const next = structuredClone(dnf);
    next.match_all = false;
    next.groups[gIdx].leaves[lIdx] = updater(next.groups[gIdx].leaves[lIdx]);
    onUpdateDNF(next, immediate);
  };

  const insertAndAfter = (gIdx: number, lIdx: number) => {
    const next = structuredClone(dnf);
    next.match_all = false;
    const refLeaf = next.groups[gIdx].leaves[lIdx];
    next.groups[gIdx].leaves.splice(lIdx + 1, 0, makeDefaultLeafForInsert(ruleCtx, refLeaf));
    onUpdateDNF(next, true);
  };

  const appendOrGroup = () => {
    const next = structuredClone(dnf);
    next.match_all = false;
    next.groups.push({
      leaves: [makeDefaultLeafForInsert(ruleCtx)],
    });
    onUpdateDNF(next, true);
  };

  const removeLeaf = (gIdx: number, lIdx: number) => {
    if (totalLeaves <= 1) return;
    const next = structuredClone(dnf);
    if (next.groups[gIdx].leaves.length > 1) {
      next.groups[gIdx].leaves.splice(lIdx, 1);
    } else if (next.groups.length > 1) {
      next.groups.splice(gIdx, 1);
    }
    onUpdateDNF(next, true);
  };

  const renderDiagnosticSnippet = (err: DiagnosticError) => {
    if (!expression || err.end <= err.start || err.start < 0 || err.end > expression.length) {
      return null;
    }
    const before = expression.slice(Math.max(0, err.start - 24), err.start);
    const span = expression.slice(err.start, err.end);
    const after = expression.slice(err.end, Math.min(expression.length, err.end + 24));
    return (
      <div className="mt-1.5 overflow-x-auto rounded border border-red-200/80 bg-white/80 px-2.5 py-1 font-mono text-[11px] text-slate-600 dark:border-red-500/30 dark:bg-slate-950/60 dark:text-slate-300">
        {err.start > 24 && <span className="text-slate-400">…</span>}
        <span>{before}</span>
        <span className="rounded bg-red-100 px-0.5 font-semibold text-red-700 underline decoration-red-500 decoration-wavy dark:bg-red-500/25 dark:text-red-300">
          {span}
        </span>
        <span>{after}</span>
        {err.end + 24 < expression.length && <span className="text-slate-400">…</span>}
      </div>
    );
  };

  const headingTitle =
    ruleKind === "schedule" ? "When scheduled conditions match…" : "When trigger conditions match…";

  const rawPlaceholder =
    ruleKind === "schedule"
      ? 'cellular.slot1.data_available and on_router_request_status.wan_check not in {200, 204}'
      : triggerSource === "inbound_webhook"
        ? 'webhook.method eq "POST" and webhook.header.x_event eq "alert"'
        : '(sms.slot eq 1 and sms.body matches r#"data.*?(limit|exhausted)"#)';

  return (
    <Card>
      <CardHeader className="pb-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <CardTitle>{headingTitle}</CardTitle>
            <CardDescription className="mt-1">
              Build match conditions visually, match unconditionally (<code className="font-mono">true</code>), or switch
              to wirefilter syntax. Active HTTP probes short-circuit lazily after cheap conditions.
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {diagError ? (
              <Badge variant="destructive" className="gap-1">
                <AlertCircle className="h-3 w-3" />
                Invalid expression
              </Badge>
            ) : !isDNF ? (
              <Badge variant="warning">Raw AST (Non-DNF)</Badge>
            ) : (
              <Badge variant="success">Valid expression</Badge>
            )}
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-6">
        {editorMode === "visual" ? (
          <div className="space-y-4">
            {/* Always match (true) toggle */}
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200/80 bg-slate-50/70 px-3.5 py-2.5 dark:border-slate-800 dark:bg-slate-950/50">
              <div>
                <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                  Always match (<code className="font-mono">true</code>)
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  Skip field predicates and run actions every time this{" "}
                  {ruleKind === "schedule" ? "schedule fires" : "event triggers"}.
                </div>
              </div>
              <Switch
                checked={Boolean(dnf.match_all)}
                onCheckedChange={toggleMatchAll}
                aria-label="Always match true"
              />
            </div>

            {dnf.match_all ? (
              <div className="rounded-lg border border-dashed border-blue-300/80 bg-blue-50/40 px-4 py-5 text-center text-xs text-slate-600 dark:border-blue-500/30 dark:bg-blue-950/20 dark:text-slate-300">
                This rule evaluates to <code className="font-mono font-semibold">true</code> on every{" "}
                {ruleKind === "schedule" ? "scheduled tick" : "matching trigger"}. Toggle off above to add conditional
                predicates.
              </div>
            ) : (
              <div>
                {/* Desktop Column Headers */}
                <div className="mb-2 hidden grid-cols-[minmax(250px,1.4fr)_minmax(175px,0.9fr)_minmax(240px,1.6fr)_144px] items-center gap-x-3 md:grid">
                  <div className="text-xs font-medium text-slate-600 dark:text-slate-400">Field</div>
                  <div className="text-xs font-medium text-slate-600 dark:text-slate-400">Operator</div>
                  <div className="text-xs font-medium text-slate-600 dark:text-slate-400">Value</div>
                  <div />
                </div>

                <div>
                  {dnf.groups.map((grp, gIdx) => {
                    const isLastGroup = gIdx === dnf.groups.length - 1;
                    return (
                      <div key={gIdx}>
                        {/* Standalone OR separator pill between OR groups */}
                        {gIdx > 0 && (
                          <div className="my-4 flex items-center gap-3">
                            <span className="inline-flex h-7 min-w-[44px] items-center justify-center rounded-md border border-slate-200/90 bg-slate-100 px-2.5 text-xs font-medium text-slate-600 shadow-2xs dark:border-slate-700 dark:bg-slate-800/90 dark:text-slate-300">
                              Or
                            </span>
                            <div className="h-px flex-1 bg-slate-100 dark:bg-slate-800/80" />
                          </div>
                        )}

                        {/* AND rows within the same group */}
                        <div>
                          {grp.leaves.map((lf, lIdx) => {
                            const fieldDef = getFieldDef(lf.field, outboundWebhooks);
                            const effType = getEffectiveLeafType(lf, outboundWebhooks);
                            const isBool = effType === "Bool";
                            const isIn = lf.operator === "in";
                            const isRegex = lf.operator === "matches";
                            const hasNextInGroup = lIdx < grp.leaves.length - 1;
                            const isLastRowOverall = isLastGroup && !hasNextInGroup;

                            const opChoices = getOperatorsForLeaf(lf, outboundWebhooks);
                            const opKey = getLeafOperatorKey(lf, outboundWebhooks);
                            const opOptions: RuleSelectOption[] = opChoices.map((c) => ({
                              value: c.key,
                              label: c.label,
                              badge: c.symbol,
                            }));

                            const isHeaderLeaf = isDynamicWebhookHeaderField(lf.field);
                            const isQueryLeaf = isDynamicWebhookQueryField(lf.field);
                            const dynamicKey = isHeaderLeaf
                              ? lf.field.slice("webhook.header.".length)
                              : isQueryLeaf
                                ? lf.field.slice("webhook.query.".length)
                                : "";
                            const selectValue = isHeaderLeaf
                              ? WEBHOOK_HEADER_CUSTOM_SENTINEL
                              : isQueryLeaf
                                ? WEBHOOK_QUERY_CUSTOM_SENTINEL
                                : lf.field;

                            const selectOptionsWithCurrent: RuleSelectOption[] =
                              fieldOptions.some((o) => o.value === selectValue)
                                ? fieldOptions
                                : [
                                    ...fieldOptions,
                                    {
                                      value: lf.field,
                                      label: fieldDef.label,
                                      sublabel: lf.field,
                                      badge: fieldDef.type,
                                      group: fieldDef.category,
                                    },
                                  ];

                            const showTransform = fieldDef.type === "String" && !isProbeBodyField(lf.field);
                            const hasPresets =
                              !isBool &&
                              !lf.transform &&
                              fieldDef.presets &&
                              fieldDef.presets.length > 0 &&
                              (lf.operator === "eq" || lf.operator === "ne" || isIn);

                            const helperText = isBool
                              ? null
                              : isRegex
                                ? 'RE2 regex, e.g. "status":"ok" or data.*?(limit|exhausted)'
                                : isIn
                                  ? `Press Enter or comma to add · e.g. ${lf.transform === "len" ? "70, 160" : fieldDef.setExample}`
                                  : lf.transform === "len"
                                    ? "e.g. 160"
                                    : `e.g. ${fieldDef.example}`;

                            const headerForbidden =
                              isHeaderLeaf && RESERVED_HEADER_KEYS.has(dynamicKey.toLowerCase());

                            return (
                              <div
                                key={`${gIdx}-${lIdx}`}
                                className={cn(
                                  "grid grid-cols-1 gap-x-3 gap-y-2.5 rounded-lg border border-slate-200/80 bg-slate-50/50 p-3 md:grid-cols-[minmax(250px,1.4fr)_minmax(175px,0.9fr)_minmax(240px,1.6fr)_144px] md:rounded-none md:border-0 md:bg-transparent md:p-0 dark:border-slate-800 dark:bg-slate-950/40 md:dark:bg-transparent",
                                  !hasNextInGroup && "mb-0",
                                  hasNextInGroup && "mb-2.5 md:mb-0",
                                )}
                              >
                                {/* Column 1: Field (+ dynamic header/query key + optional String transform) + vertical AND connector */}
                                <div className="flex flex-col">
                                  <span className="mb-1 text-[11px] font-medium text-slate-500 md:hidden dark:text-slate-400">
                                    Field
                                  </span>
                                  <div className="flex items-center gap-1.5">
                                    <RuleSelect
                                      value={selectValue}
                                      options={selectOptionsWithCurrent}
                                      searchable
                                      searchPlaceholder="Search fields or probes…"
                                      ariaLabel="Condition field"
                                      onChange={(nextField) =>
                                        mutateLeaf(gIdx, lIdx, (cur) =>
                                          changeLeafField(cur, nextField, outboundWebhooks),
                                        )
                                      }
                                      className="min-w-0 flex-1"
                                      menuClassName="min-w-[290px]"
                                    />
                                    {showTransform && (
                                      <TransformPicker
                                        value={(lf.transform || "") as TransformName}
                                        onChange={(nextT) =>
                                          mutateLeaf(gIdx, lIdx, (cur) =>
                                            changeLeafTransform(cur, nextT, outboundWebhooks),
                                          )
                                        }
                                      />
                                    )}
                                  </div>

                                  {(isHeaderLeaf || isQueryLeaf) && (
                                    <div className="mt-1.5 space-y-1">
                                      <div className="flex items-center gap-1.5">
                                        <span className="shrink-0 font-mono text-[11px] text-slate-400">
                                          {isHeaderLeaf ? "webhook.header." : "webhook.query."}
                                        </span>
                                        <input
                                          type="text"
                                          aria-label={isHeaderLeaf ? "Header key name" : "Query parameter name"}
                                          value={dynamicKey}
                                          onChange={(e) => {
                                            const raw = isHeaderLeaf
                                              ? e.target.value.replace(/-/g, "_")
                                              : e.target.value;
                                            const cleaned = raw.replace(/[^A-Za-z0-9_]/g, "");
                                            const prefix = isHeaderLeaf ? "webhook.header." : "webhook.query.";
                                            mutateLeaf(
                                              gIdx,
                                              lIdx,
                                              (cur) => ({ ...cur, field: `${prefix}${cleaned}` }),
                                              false,
                                            );
                                          }}
                                          placeholder={isHeaderLeaf ? "x_event" : "action"}
                                          className="h-7 min-w-0 flex-1 rounded-md border border-slate-300/90 bg-white px-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                                        />
                                      </div>
                                      {headerForbidden && (
                                        <p className="text-[11px] text-red-600 dark:text-red-400">
                                          Sensitive header stripped on ingress; cannot be matched.
                                        </p>
                                      )}
                                    </div>
                                  )}

                                  {fieldDef.tooltip && (
                                    <div
                                      title={fieldDef.tooltip}
                                      className="mt-1.5 flex items-start gap-1 text-[11px] text-slate-500 dark:text-slate-400"
                                    >
                                      <Info className="mt-0.5 h-3 w-3 shrink-0 text-blue-500 dark:text-blue-400" />
                                      <span>{fieldDef.tooltip}</span>
                                    </div>
                                  )}

                                  {/* Cloudflare-style vertical hairline + And pill flush-aligned with Or */}
                                  {hasNextInGroup && (
                                    <div className="hidden flex-1 flex-col items-center self-start md:flex">
                                      <div className="h-2.5 w-px bg-slate-300 dark:bg-slate-700" />
                                      <span className="inline-flex h-6 min-w-[44px] items-center justify-center rounded-md border border-slate-200/90 bg-slate-50 px-2.5 text-[11px] font-medium text-slate-600 dark:border-slate-700 dark:bg-slate-800/90 dark:text-slate-300">
                                        And
                                      </span>
                                      <div className="min-h-[10px] w-px flex-1 bg-slate-300 dark:bg-slate-700" />
                                    </div>
                                  )}
                                </div>

                                {/* Column 2: Operator */}
                                <div className={cn(hasNextInGroup && "md:pb-3.5")}>
                                  <span className="mb-1 block text-[11px] font-medium text-slate-500 md:hidden dark:text-slate-400">
                                    Operator
                                  </span>
                                  <RuleSelect
                                    value={opKey}
                                    options={opOptions}
                                    disabled={isBool}
                                    ariaLabel="Condition operator"
                                    onChange={(nextKey) => {
                                      const choice = opChoices.find((c) => c.key === nextKey);
                                      if (choice) {
                                        mutateLeaf(gIdx, lIdx, (cur) =>
                                          changeLeafOperator(cur, choice, outboundWebhooks),
                                        );
                                      }
                                    }}
                                    menuClassName="min-w-[220px]"
                                  />
                                </div>

                                {/* Column 3: Value + helper hint / quick presets */}
                                <div className={cn(hasNextInGroup && "md:pb-3.5")}>
                                  <span className="mb-1 block text-[11px] font-medium text-slate-500 md:hidden dark:text-slate-400">
                                    Value
                                  </span>

                                  {isBool ? (
                                    <div className="flex h-9 items-center gap-2.5 px-0.5">
                                      <Switch
                                        checked={getBoolLeafValue(lf)}
                                        aria-label={`${fieldDef.label} value`}
                                        onCheckedChange={(checked) =>
                                          mutateLeaf(gIdx, lIdx, (cur) => ({
                                            negated: !checked,
                                            field: cur.field,
                                            operator: "bool",
                                          }))
                                        }
                                      />
                                      <span className="text-[13px] font-medium text-slate-700 dark:text-slate-300">
                                        {getBoolLeafValue(lf) ? "True" : "False"}
                                      </span>
                                    </div>
                                  ) : isIn ? (
                                    <ValueTagInput
                                      values={Array.isArray(lf.value) ? (lf.value as (string | number)[]) : []}
                                      valueType={effType === "Int" ? "Int" : "String"}
                                      ariaLabel="Condition set values"
                                      placeholder={
                                        effType === "Int" ? "Add integer, press Enter…" : "Add value, press Enter…"
                                      }
                                      onChange={(nextVals) =>
                                        mutateLeaf(gIdx, lIdx, (cur) => ({ ...cur, value: nextVals }), true)
                                      }
                                    />
                                  ) : effType === "Int" ? (
                                    <NumericValueInput
                                      value={lf.value}
                                      placeholder={lf.transform === "len" ? "Length (integer)" : fieldDef.placeholder}
                                      ariaLabel="Condition numeric value"
                                      onCommit={(num) =>
                                        mutateLeaf(gIdx, lIdx, (cur) => ({ ...cur, value: num }), false)
                                      }
                                    />
                                  ) : (
                                    <div className="relative">
                                      {isRegex && (
                                        <span className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 font-mono text-xs text-slate-400 dark:text-slate-500">
                                          /
                                        </span>
                                      )}
                                      <input
                                        type="text"
                                        aria-label="Condition value"
                                        value={String(lf.value ?? "")}
                                        onChange={(e) =>
                                          mutateLeaf(
                                            gIdx,
                                            lIdx,
                                            (cur) => ({ ...cur, value: e.target.value }),
                                            false,
                                          )
                                        }
                                        placeholder={isRegex ? "RE2 pattern…" : fieldDef.placeholder}
                                        className={cn(
                                          "flex h-9 w-full rounded-lg border border-slate-300/90 bg-white text-[13px] text-slate-900 placeholder:text-slate-400 transition-colors hover:border-slate-400 focus-visible:border-blue-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/20 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500 dark:hover:border-slate-600",
                                          isRegex ? "pl-5 pr-5 font-mono text-xs" : "px-3",
                                        )}
                                      />
                                      {isRegex && (
                                        <span className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 font-mono text-xs text-slate-400 dark:text-slate-500">
                                          /
                                        </span>
                                      )}
                                    </div>
                                  )}

                                  {/* Contextual helper / preset chips below value */}
                                  {(helperText || hasPresets) && (
                                    <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                                      {hasPresets ? (
                                        <>
                                          <span>Quick pick:</span>
                                          {fieldDef.presets!.map((preset) => {
                                            const isActive = isIn
                                              ? Array.isArray(lf.value) &&
                                                lf.value.some((v) => String(v) === String(preset.value))
                                              : String(lf.value) === String(preset.value);
                                            return (
                                              <button
                                                key={String(preset.value)}
                                                type="button"
                                                onClick={() =>
                                                  mutateLeaf(
                                                    gIdx,
                                                    lIdx,
                                                    (cur) => {
                                                      if (isIn) {
                                                        const existing = Array.isArray(cur.value)
                                                          ? (cur.value as (string | number)[])
                                                          : [];
                                                        const exists = existing.some(
                                                          (v) => String(v) === String(preset.value),
                                                        );
                                                        const nextVals = exists
                                                          ? existing.filter((v) => String(v) !== String(preset.value))
                                                          : [...existing, preset.value];
                                                        return { ...cur, value: nextVals };
                                                      }
                                                      return { ...cur, value: preset.value };
                                                    },
                                                    true,
                                                  )
                                                }
                                                className={cn(
                                                  "cursor-pointer rounded border px-1.5 py-0.5 text-[11px] font-medium transition-colors",
                                                  isActive
                                                    ? "border-blue-300 bg-blue-50 text-blue-700 dark:border-blue-500/40 dark:bg-blue-500/15 dark:text-blue-300"
                                                    : "border-slate-200 bg-slate-50 text-slate-600 hover:border-slate-300 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800/70 dark:text-slate-300 dark:hover:border-slate-600",
                                                )}
                                              >
                                                {preset.label}
                                              </button>
                                            );
                                          })}
                                        </>
                                      ) : (
                                        <span>{helperText}</span>
                                      )}
                                    </div>
                                  )}
                                </div>

                                {/* Column 4: Inline Row Actions (And / Or / Remove) */}
                                <div
                                  className={cn(
                                    "flex h-9 items-center justify-end gap-1.5",
                                    hasNextInGroup && "md:mb-3.5",
                                  )}
                                >
                                  <button
                                    type="button"
                                    onClick={() => insertAndAfter(gIdx, lIdx)}
                                    title="Add an AND condition below this row"
                                    className="inline-flex h-9 cursor-pointer items-center justify-center rounded-lg border border-slate-200/90 bg-white px-3 text-xs font-medium text-slate-700 transition-colors hover:border-slate-300 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:border-slate-600 dark:hover:bg-slate-800"
                                  >
                                    And
                                  </button>
                                  {isLastRowOverall ? (
                                    <button
                                      type="button"
                                      onClick={appendOrGroup}
                                      title="Add a new OR condition group"
                                      className="inline-flex h-9 cursor-pointer items-center justify-center rounded-lg border border-slate-200/90 bg-white px-3 text-xs font-medium text-slate-700 transition-colors hover:border-slate-300 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:border-slate-600 dark:hover:bg-slate-800"
                                    >
                                      Or
                                    </button>
                                  ) : (
                                    <div className="hidden w-[42px] md:block" aria-hidden="true" />
                                  )}
                                  <button
                                    type="button"
                                    disabled={totalLeaves <= 1}
                                    onClick={() => removeLeaf(gIdx, lIdx)}
                                    title={totalLeaves <= 1 ? "At least one condition is required" : "Remove condition"}
                                    aria-label="Remove condition"
                                    className="inline-flex h-9 w-8 cursor-pointer items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-red-50 hover:text-red-600 disabled:cursor-not-allowed disabled:opacity-30 disabled:hover:bg-transparent disabled:hover:text-slate-400 dark:text-slate-500 dark:hover:bg-red-950/40 dark:hover:text-red-400"
                                  >
                                    <X className="h-4 w-4" />
                                  </button>
                                </div>

                                {/* Mobile AND indicator */}
                                {hasNextInGroup && (
                                  <div className="flex items-center gap-2 pt-1 md:hidden">
                                    <span className="inline-flex h-6 items-center rounded border border-slate-200 bg-white px-2 text-[11px] font-medium text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300">
                                      And
                                    </span>
                                    <div className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        ) : (
          /* Raw Wirefilter Expression Editor */
          <div className="space-y-3">
            {!isDNF && (
              <div className="flex items-start gap-2.5 rounded-lg border border-amber-200/90 bg-amber-50/90 px-3.5 py-2.5 text-xs text-amber-800 dark:border-amber-500/30 dark:bg-amber-950/30 dark:text-amber-200">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                <div>
                  <span className="font-medium">Nested non-DNF logic detected.</span> This expression is valid and
                  editable here without data loss, but requires DNF structure (<code className="font-mono">OR</code> of{" "}
                  <code className="font-mono">AND</code> conditions, or <code className="font-mono">true</code>) to
                  switch back to the Visual Builder.
                </div>
              </div>
            )}

            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="raw-rule-expression"
                  className="text-xs font-semibold text-slate-800 dark:text-slate-200"
                >
                  Expression
                </label>
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={copyExpression}
                    className="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-slate-500 transition-colors hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                  >
                    {copied ? (
                      <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    {copied ? "Copied" : "Copy"}
                  </button>
                  <button
                    type="button"
                    onClick={onSwitchToVisual}
                    className="inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium text-blue-600 transition-colors hover:text-blue-700 hover:underline dark:text-blue-400 dark:hover:text-blue-300"
                  >
                    <SlidersHorizontal className="h-3.5 w-3.5" />
                    Use expression builder
                  </button>
                </div>
              </div>

              <textarea
                id="raw-rule-expression"
                ref={rawTextareaRef}
                value={expression}
                onChange={(e) => onChangeExpression(e.target.value)}
                rows={4}
                spellCheck={false}
                placeholder={rawPlaceholder}
                className={cn(
                  "flex min-h-[116px] w-full rounded-lg border bg-slate-50/70 px-3.5 py-3 font-mono text-[13px] leading-relaxed text-slate-900 placeholder:text-slate-400 transition-colors focus-visible:bg-white focus-visible:outline-none focus-visible:ring-2 dark:bg-slate-950/90 dark:text-slate-100 dark:placeholder:text-slate-500 dark:focus-visible:bg-slate-950",
                  diagError
                    ? "border-red-400 focus-visible:ring-red-500/20 dark:border-red-500/70"
                    : "border-slate-300/90 focus-visible:border-blue-500 focus-visible:ring-blue-500/20 dark:border-slate-700",
                )}
              />

              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                <span>
                  Supports wirefilter operators, infix <code className="font-mono">not in</code> /{" "}
                  <code className="font-mono">not matches</code>, RE2 regexes, and active HTTP probes.
                </span>
                <span className="font-mono">{expression.length} characters</span>
              </div>
            </div>

            {/* Context-filtered quick-insert field & operator reference chips */}
            <div className="rounded-lg border border-slate-200/80 bg-slate-50/60 p-3 dark:border-slate-800 dark:bg-slate-950/40">
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="mr-1 text-[11px] font-medium text-slate-500 dark:text-slate-400">Fields:</span>
                  {availableFields.map((f) => {
                    const insertVal =
                      f.name === WEBHOOK_HEADER_CUSTOM_SENTINEL
                        ? "webhook.header.x_event"
                        : f.name === WEBHOOK_QUERY_CUSTOM_SENTINEL
                          ? "webhook.query.action"
                          : f.name;
                    return (
                      <button
                        key={f.name}
                        type="button"
                        onClick={() => insertAtCursor(insertVal)}
                        title={f.tooltip ? `${f.label} (${f.type}) — ${f.tooltip}` : `${f.label} (${f.type})`}
                        className="cursor-pointer rounded border border-slate-200 bg-white px-2 py-0.5 font-mono text-[11px] text-sky-700 transition-colors hover:border-blue-300 hover:bg-blue-50/60 dark:border-slate-700 dark:bg-slate-900 dark:text-sky-300 dark:hover:border-blue-500/40 dark:hover:bg-blue-500/10"
                      >
                        {insertVal}
                      </button>
                    );
                  })}
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="mr-1 text-[11px] font-medium text-slate-500 dark:text-slate-400">Operators:</span>
                  {RAW_QUICK_OPERATORS.map((op) => (
                    <button
                      key={op.label}
                      type="button"
                      onClick={() => insertAtCursor(op.insert)}
                      className="cursor-pointer rounded border border-slate-200 bg-white px-2 py-0.5 font-mono text-[11px] text-slate-700 transition-colors hover:border-blue-300 hover:bg-blue-50/60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-blue-500/40 dark:hover:bg-blue-500/10"
                    >
                      {op.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Cloudflare-style Expression Preview section (Visual Mode) */}
        {editorMode === "visual" && (
          <div className="space-y-2 border-t border-slate-200/80 pt-5 dark:border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">Expression Preview</span>
              <div className="flex items-center gap-3.5">
                <button
                  type="button"
                  onClick={copyExpression}
                  className="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-slate-500 transition-colors hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                >
                  {copied ? (
                    <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copied ? "Copied" : "Copy"}
                </button>
                <button
                  type="button"
                  onClick={onSwitchToRaw}
                  className="inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium text-blue-600 transition-colors hover:text-blue-700 hover:underline dark:text-blue-400 dark:hover:text-blue-300"
                >
                  <Code2 className="h-3.5 w-3.5" />
                  Edit expression
                </button>
              </div>
            </div>

            <div className="rounded-lg border border-slate-200/80 bg-slate-50/90 px-4 py-3.5 text-[13px] leading-relaxed dark:border-slate-800 dark:bg-slate-950/80">
              <ExpressionCode expression={expression} />
            </div>

            <div className="flex justify-end">
              <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
                {expression.length} characters
              </span>
            </div>
          </div>
        )}

        {/* Inline Diagnostic Banner */}
        {diagError && (
          <div className="rounded-lg border border-red-200 bg-red-50/90 px-3.5 py-2.5 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/35 dark:text-red-300">
            <div className="flex items-start gap-2">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-600 dark:text-red-400" />
              <div className="min-w-0 flex-1">
                <div className="font-medium">
                  Syntax / Type Error
                  {diagError.end > diagError.start ? ` [${diagError.start}:${diagError.end}]` : ""}
                </div>
                <div className="mt-0.5 text-red-700/90 dark:text-red-300/90">{diagError.message}</div>
                {renderDiagnosticSnippet(diagError)}
              </div>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
