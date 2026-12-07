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
  RESERVED_HEADER_KEYS,
  TRANSFORM_OPTIONS,
  WEBHOOK_HEADER_CUSTOM_SENTINEL,
  WEBHOOK_QUERY_CUSTOM_SENTINEL,
  changeLeafField,
  changeLeafOperator,
  changeLeafTransform,
  getAllowedRawOperatorsForContext,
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
  parseSafeVisualInt,
  resolveRawCursorOperand,
  utf8ByteOffsetToUtf16Index,
  type DNFLeaf,
  type DNFModel,
  type DiagnosticError,
  type FieldDynamicSources,
  type FieldPreset,
  type RuleContext,
  type RuleKind,
  type TransformName,
  type TriggerSource,
} from "@/lib/rules";
import type { NetworkMonitorView } from "@/lib/monitors";
import type { InboundWebhookView, OutboundWebhookView } from "@/lib/webhooks";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { HelpPopover } from "@/components/ui/help-popover";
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
  inboundWebhooks?: InboundWebhookView[];
  monitors?: NetworkMonitorView[];
  simNames?: string[];
  editorMode: "visual" | "raw";
  dnf: DNFModel;
  expression: string;
  isDNF: boolean;
  diagError: DiagnosticError | null;
  rawInvalid?: boolean;
  onUpdateDNF: (nextDNF: DNFModel, immediate?: boolean) => void;
  onChangeExpression: (nextExpression: string) => void;
  onSwitchToVisual: () => void;
  onSwitchToRaw: () => void;
}

const RAW_LOGICAL_CHIPS = [
  { label: "and", insert: " and ", title: "Logical AND" },
  { label: "or", insert: " or ", title: "Logical OR" },
  { label: "not", insert: "not ", title: "Logical negation" },
  { label: "true", insert: "true", title: "Always match" },
];

const RAW_COMPARISON_CHIPS = [
  { key: "eq", label: "eq", insert: " eq " },
  { key: "ne", label: "ne", insert: " ne " },
  { key: "gt", label: "gt", insert: " gt " },
  { key: "ge", label: "ge", insert: " ge " },
  { key: "lt", label: "lt", insert: " lt " },
  { key: "le", label: "le", insert: " le " },
  { key: "contains", label: "contains", insert: ' contains ""' },
  { key: "!contains", label: "not contains", insert: ' not contains ""' },
  { key: "starts_with", label: "starts_with", insert: ' starts_with ""' },
  { key: "!starts_with", label: "not starts_with", insert: ' not starts_with ""' },
  { key: "ends_with", label: "ends_with", insert: ' ends_with ""' },
  { key: "!ends_with", label: "not ends_with", insert: ' not ends_with ""' },
  { key: "matches", label: "matches", insert: ' matches r#""#' },
  { key: "!matches", label: "not matches", insert: ' not matches r#""#' },
  { key: "in", label: "in {…}", insert: ' in {""}' },
  { key: "!in", label: "not in {…}", insert: ' not in {""}' },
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
  onCommit: (val: number | string) => void;
}) {
  const numericStr = value === undefined || value === null ? "" : String(value);
  const [draft, setDraft] = useState(numericStr);
  const [focused, setFocused] = useState(false);

  useEffect(() => {
    if (!focused) {
      setDraft(numericStr);
    }
  }, [numericStr, focused]);

  const trimmedDraft = draft.trim();
  const parsedSafe = parseSafeVisualInt(trimmedDraft);
  const isOutOfRangeInt = trimmedDraft !== "" && /^-?\d+$/.test(trimmedDraft) && parsedSafe === null;
  const invalid = trimmedDraft !== "" && parsedSafe === null;

  return (
    <div className="space-y-1">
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
          const safe = parseSafeVisualInt(trimmed);
          if (safe !== null) {
            onCommit(safe);
          } else if (trimmed === "" || trimmed === "-") {
            setDraft(numericStr);
          } else {
            onCommit(trimmed);
          }
        }}
        onChange={(e) => {
          const next = e.target.value;
          setDraft(next);
          const trimmed = next.trim();
          const safe = parseSafeVisualInt(trimmed);
          if (safe !== null) {
            onCommit(safe);
          } else if (trimmed !== "" && trimmed !== "-") {
            onCommit(trimmed);
          }
        }}
        className={cn(
          "flex h-9 w-full rounded-lg border px-3 text-[13px] text-slate-900 placeholder:text-slate-400 transition-colors focus-visible:outline-none focus-visible:ring-2 dark:text-slate-100 dark:placeholder:text-slate-500",
          invalid
            ? "border-red-400 bg-white focus-visible:ring-red-500/20 dark:border-red-500/70 dark:bg-slate-950"
            : "border-slate-300/90 bg-white hover:border-slate-400 focus-visible:border-blue-500 focus-visible:ring-blue-500/20 dark:border-slate-700 dark:bg-slate-950 dark:hover:border-slate-600",
        )}
      />
      {isOutOfRangeInt && (
        <p className="text-[11px] leading-tight text-red-600 dark:text-red-400">
          Exceeds Visual Builder safe integer range (±9,007,199,254,740,991). Enter a safe placeholder first, click Edit expression, then enter the 64-bit integer in Raw mode.
        </p>
      )}
    </div>
  );
}

export function ExpressionEditor({
  ruleKind,
  triggerSource,
  outboundWebhooks,
  inboundWebhooks,
  monitors,
  simNames,
  editorMode,
  dnf,
  expression,
  isDNF,
  diagError,
  rawInvalid = false,
  onUpdateDNF,
  onChangeExpression,
  onSwitchToVisual,
  onSwitchToRaw,
}: ExpressionEditorProps) {
  const [copied, setCopied] = useState(false);
  const rawTextareaRef = useRef<HTMLTextAreaElement | null>(null);
  const [rawCursorPos, setRawCursorPos] = useState<number>(expression.length);

  useEffect(() => {
    if (editorMode === "raw") {
      setRawCursorPos(expression.length);
    }
  }, [editorMode]); // eslint-disable-line react-hooks/exhaustive-deps

  const ruleCtx: RuleContext = useMemo(
    () => ({ kind: ruleKind, triggerSource }),
    [ruleKind, triggerSource],
  );

  const dynamicSources: FieldDynamicSources = useMemo(
    () => ({ outboundWebhooks, inboundWebhooks, monitors, simNames }),
    [outboundWebhooks, inboundWebhooks, monitors, simNames],
  );

  const availableFields = useMemo(
    () => getAvailableFieldsForContext(ruleCtx, dynamicSources),
    [ruleCtx, dynamicSources],
  );

  const allowedContextRawOps = useMemo(
    () => getAllowedRawOperatorsForContext(ruleCtx, dynamicSources),
    [ruleCtx, dynamicSources],
  );

  const clampedCursorPos = Math.min(rawCursorPos, expression.length);
  const cursorOperand = useMemo(
    () => resolveRawCursorOperand(expression.slice(0, clampedCursorPos), ruleCtx, dynamicSources),
    [expression, clampedCursorPos, ruleCtx, dynamicSources],
  );

  const visibleRawComparisonChips = useMemo(
    () => RAW_COMPARISON_CHIPS.filter((c) => allowedContextRawOps.has(c.key)),
    [allowedContextRawOps],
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
      const next = expression ? `${expression}${snippet}` : snippet;
      onChangeExpression(next);
      setRawCursorPos(next.length);
      return;
    }
    const start = el.selectionStart ?? expression.length;
    const end = el.selectionEnd ?? expression.length;
    const effectiveSnippet =
      snippet.startsWith(" ") && start > 0 && /\s$/.test(expression.slice(0, start))
        ? snippet.slice(1)
        : snippet;
    const next = expression.slice(0, start) + effectiveSnippet + expression.slice(end);
    const pos = start + effectiveSnippet.length;
    onChangeExpression(next);
    setRawCursorPos(pos);
    requestAnimationFrame(() => {
      el.focus();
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
    const start = utf8ByteOffsetToUtf16Index(expression, err.start);
    const end = utf8ByteOffsetToUtf16Index(expression, err.end);
    if (!expression || end <= start || start < 0 || end > expression.length) {
      return null;
    }
    const before = expression.slice(Math.max(0, start - 24), start);
    const span = expression.slice(start, end);
    const after = expression.slice(end, Math.min(expression.length, end + 24));
    return (
      <div className="mt-1.5 overflow-x-auto rounded border border-red-200/80 bg-white/80 px-2.5 py-1 font-mono text-[11px] text-slate-600 dark:border-red-500/30 dark:bg-slate-950/60 dark:text-slate-300">
        {start > 24 && <span className="text-slate-400">…</span>}
        <span>{before}</span>
        <span className="rounded bg-red-100 px-0.5 font-semibold text-red-700 underline decoration-red-500 decoration-wavy dark:bg-red-500/25 dark:text-red-300">
          {span}
        </span>
        <span>{after}</span>
        {end + 24 < expression.length && <span className="text-slate-400">…</span>}
      </div>
    );
  };

  const headingTitle =
    ruleKind === "schedule" ? "When scheduled conditions match…" : "When trigger conditions match…";

  return (
    <Card>
      <CardHeader className="pb-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-1.5">
              <CardTitle>{headingTitle}</CardTitle>
              <HelpPopover
                text="Passive SMS, webhook, network monitor, and cellular conditions run first. Active HTTP probes are only executed if earlier conditions do not already determine the result."
                label="Evaluation order info"
              />
            </div>
            <CardDescription className="mt-1">
              Build conditions visually, match unconditionally (<code className="font-mono">true</code>), or edit
              wirefilter syntax directly.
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
                  Skip conditions and run actions every time this{" "}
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
                Always evaluates to <code className="font-mono font-semibold">true</code>. Toggle off above to add
                conditions.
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
                            const fieldDef = getFieldDef(lf.field, dynamicSources);
                            const effType = getEffectiveLeafType(lf, dynamicSources);
                            const isBool = effType === "Bool";
                            const isIn = lf.operator === "in";
                            const isRegex = lf.operator === "matches";
                            const hasNextInGroup = lIdx < grp.leaves.length - 1;
                            const isLastRowOverall = isLastGroup && !hasNextInGroup;

                            const opChoices = getOperatorsForLeaf(lf, dynamicSources);
                            const opKey = getLeafOperatorKey(lf, dynamicSources);
                            const opOptions: RuleSelectOption[] = opChoices.map((c) => ({
                              value: c.key,
                              label: c.label,
                              badge: c.symbol,
                            }));
                            const operatorLocked = isBool || opOptions.length <= 1;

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

                            const showTransform =
                              fieldDef.type === "String" && !fieldDef.noTransform && !isProbeBodyField(lf.field);

                            const presetApplicable =
                              !isBool &&
                              !lf.transform &&
                              Boolean(fieldDef.presets && fieldDef.presets.length > 0) &&
                              (lf.operator === "eq" || lf.operator === "ne" || isIn);

                            const isPickOnly = Boolean(fieldDef.pickOnly && presetApplicable);
                            const hasQuickPick = Boolean(presetApplicable && !isPickOnly);

                            const pickOptions: FieldPreset[] = isPickOnly ? fieldDef.presets || [] : [];

                            const headerForbidden =
                              isHeaderLeaf && RESERVED_HEADER_KEYS.has(dynamicKey.toLowerCase());

                            const applyPresetClick = (preset: FieldPreset, preventEmptySet: boolean) => {
                              mutateLeaf(
                                gIdx,
                                lIdx,
                                (cur) => {
                                  if (isIn) {
                                    const existing = Array.isArray(cur.value)
                                      ? (cur.value as (string | number)[])
                                      : [];
                                    const exists = existing.some((v) => String(v) === String(preset.value));
                                    if (exists && preventEmptySet && existing.length <= 1) {
                                      return cur;
                                    }
                                    const nextVals = exists
                                      ? existing.filter((v) => String(v) !== String(preset.value))
                                      : [...existing, preset.value];
                                    return { ...cur, value: nextVals };
                                  }
                                  return { ...cur, value: preset.value };
                                },
                                true,
                              );
                            };

                            return (
                              <div
                                key={`${gIdx}-${lIdx}`}
                                className={cn(
                                  "grid grid-cols-1 gap-x-3 gap-y-2.5 rounded-lg border border-slate-200/80 bg-slate-50/50 p-3 md:grid-cols-[minmax(250px,1.4fr)_minmax(175px,0.9fr)_minmax(240px,1.6fr)_144px] md:rounded-none md:border-0 md:bg-transparent md:p-0 dark:border-slate-800 dark:bg-slate-950/40 md:dark:bg-transparent",
                                  !hasNextInGroup && "mb-0",
                                  hasNextInGroup && "mb-2.5 md:mb-0",
                                )}
                              >
                                {/* Column 1: Field (+ inline HelpPopover + optional String transform + dynamic key) */}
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
                                          changeLeafField(cur, nextField, dynamicSources),
                                        )
                                      }
                                      className="min-w-0 flex-1"
                                      menuClassName="min-w-[290px]"
                                    />
                                    {fieldDef.tooltip && (
                                      <HelpPopover
                                        text={fieldDef.tooltip}
                                        label={`${fieldDef.label} details`}
                                      />
                                    )}
                                    {showTransform && (
                                      <TransformPicker
                                        value={(lf.transform || "") as TransformName}
                                        onChange={(nextT) =>
                                          mutateLeaf(gIdx, lIdx, (cur) =>
                                            changeLeafTransform(cur, nextT, dynamicSources),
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
                                          placeholder={isHeaderLeaf ? "Header key" : "Parameter key"}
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
                                    disabled={operatorLocked}
                                    ariaLabel="Condition operator"
                                    onChange={(nextKey) => {
                                      const choice = opChoices.find((c) => c.key === nextKey);
                                      if (choice) {
                                        mutateLeaf(gIdx, lIdx, (cur) =>
                                          changeLeafOperator(cur, choice, dynamicSources),
                                        );
                                      }
                                    }}
                                    menuClassName="w-max min-w-full sm:min-w-[310px] max-w-[calc(100vw-2rem)]"
                                  />
                                </div>

                                {/* Column 3: Value (+ Quick Pick when applicable) */}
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
                                  ) : isPickOnly ? (
                                    <div
                                      role="group"
                                      aria-label={`${fieldDef.label} value`}
                                      className="flex min-h-9 flex-wrap items-center gap-1.5"
                                    >
                                      {pickOptions.map((preset) => {
                                        const isActive = isIn
                                          ? Array.isArray(lf.value) &&
                                            lf.value.some((v) => String(v) === String(preset.value))
                                          : String(lf.value) === String(preset.value);
                                        return (
                                          <button
                                            key={String(preset.value)}
                                            type="button"
                                            aria-pressed={isActive}
                                            title={preset.title}
                                            onClick={() => applyPresetClick(preset, true)}
                                            className={cn(
                                              "inline-flex h-9 cursor-pointer items-center gap-1.5 rounded-lg border px-3 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/80",
                                              isActive
                                                ? "border-blue-500 bg-blue-50 text-blue-700 shadow-2xs dark:border-blue-500/70 dark:bg-blue-500/20 dark:text-blue-200"
                                                : "border-slate-300/90 bg-white text-slate-600 hover:border-slate-400 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300 dark:hover:border-slate-600 dark:hover:bg-slate-900",
                                            )}
                                          >
                                            {isIn && isActive && <Check className="h-3 w-3 shrink-0" />}
                                            <span>{preset.label}</span>
                                          </button>
                                        );
                                      })}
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

                                  {/* Quick Pick chips (or minimal Enter/comma hint for free-form set inputs) */}
                                  {hasQuickPick ? (
                                    <div className="mt-1.5 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                                      <span>Quick Pick:</span>
                                      {fieldDef.presets!.map((preset) => {
                                        const isActive = isIn
                                          ? Array.isArray(lf.value) &&
                                            lf.value.some((v) => String(v) === String(preset.value))
                                          : String(lf.value) === String(preset.value);
                                        return (
                                          <button
                                            key={String(preset.value)}
                                            type="button"
                                            title={preset.title}
                                            onClick={() => applyPresetClick(preset, false)}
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
                                    </div>
                                  ) : (
                                    !isPickOnly &&
                                    isIn && (
                                      <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                                        Press Enter or comma to add
                                      </div>
                                    )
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
            {!isDNF && !diagError && (
              <div className="flex items-start gap-2.5 rounded-lg border border-amber-200/90 bg-amber-50/90 px-3.5 py-2.5 text-xs text-amber-800 dark:border-amber-500/30 dark:bg-amber-950/30 dark:text-amber-200">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                <div>
                  <span className="font-medium">Raw-only expression structure or 64-bit integer literal.</span> This
                  expression is valid and editable here without data loss, but switching back to the Visual Builder
                  requires DNF structure (<code className="font-mono">OR</code> of{" "}
                  <code className="font-mono">AND</code> conditions, or <code className="font-mono">true</code>) with
                  safe integers (±9,007,199,254,740,991).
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
                    disabled={rawInvalid}
                    onClick={onSwitchToVisual}
                    title={rawInvalid ? "Fix expression errors before switching to Visual Builder" : undefined}
                    className="inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium text-blue-600 transition-colors hover:text-blue-700 hover:underline disabled:cursor-not-allowed disabled:opacity-45 disabled:no-underline dark:text-blue-400 dark:hover:text-blue-300"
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
                onChange={(e) => {
                  setRawCursorPos(e.target.selectionStart ?? e.target.value.length);
                  onChangeExpression(e.target.value);
                }}
                onSelect={(e) => setRawCursorPos(e.currentTarget.selectionStart ?? expression.length)}
                onClick={(e) => setRawCursorPos(e.currentTarget.selectionStart ?? expression.length)}
                onKeyUp={(e) => setRawCursorPos(e.currentTarget.selectionStart ?? expression.length)}
                rows={4}
                spellCheck={false}
                placeholder="Enter wirefilter expression…"
                className={cn(
                  "flex min-h-[116px] w-full rounded-lg border bg-slate-50/70 px-3.5 py-3 font-mono text-[13px] leading-relaxed text-slate-900 placeholder:text-slate-400 transition-colors focus-visible:bg-white focus-visible:outline-none focus-visible:ring-2 dark:bg-slate-950/90 dark:text-slate-100 dark:placeholder:text-slate-500 dark:focus-visible:bg-slate-950",
                  diagError
                    ? "border-red-400 focus-visible:ring-red-500/20 dark:border-red-500/70"
                    : "border-slate-300/90 focus-visible:border-blue-500 focus-visible:ring-blue-500/20 dark:border-slate-700",
                )}
              />

              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                <span>
                  Supports wirefilter operators, infix <code className="font-mono">not contains</code> /{" "}
                  <code className="font-mono">not starts_with</code> / <code className="font-mono">not ends_with</code> /{" "}
                  <code className="font-mono">not in</code> / <code className="font-mono">not matches</code>, RE2 regexes, and active HTTP probes.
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
                  <span className="mr-1 text-[11px] font-medium text-slate-500 dark:text-slate-400">Logic:</span>
                  {RAW_LOGICAL_CHIPS.map((op) => (
                    <button
                      key={op.label}
                      type="button"
                      title={op.title}
                      onClick={() => insertAtCursor(op.insert)}
                      className="cursor-pointer rounded border border-slate-200 bg-white px-2 py-0.5 font-mono text-[11px] text-slate-700 transition-colors hover:border-blue-300 hover:bg-blue-50/60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-blue-500/40 dark:hover:bg-blue-500/10"
                    >
                      {op.label}
                    </button>
                  ))}
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="mr-1 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    {cursorOperand.status !== "none" ? `Operators (for ${cursorOperand.label}):` : "Operators:"}
                  </span>
                  {visibleRawComparisonChips.map((op) => {
                    const isIntTarget = cursorOperand.status === "valid" && cursorOperand.valueType === "Int";
                    const insertStr =
                      op.key === "in"
                        ? isIntTarget
                          ? " in {200 204}"
                          : ' in {""}'
                        : op.key === "!in"
                          ? isIntTarget
                            ? " not in {200 204}"
                            : ' not in {""}'
                          : op.insert;

                    let chipDisabled = false;
                    let chipTitle = "";
                    if (cursorOperand.status === "invalid") {
                      chipDisabled = true;
                      chipTitle = cursorOperand.reason;
                    } else if (cursorOperand.status === "valid") {
                      const allowedSet = new Set(cursorOperand.allowedOperators);
                      if (!allowedSet.has(op.key)) {
                        chipDisabled = true;
                        chipTitle =
                          cursorOperand.valueType === "Bool"
                            ? "Boolean fields are used directly (field or not field) without comparison operators"
                            : `Operator "${op.label}" is not allowed for ${cursorOperand.label}`;
                      }
                    }

                    return (
                      <button
                        key={op.key}
                        type="button"
                        disabled={chipDisabled}
                        title={chipTitle || undefined}
                        onClick={() => insertAtCursor(insertStr)}
                        className="cursor-pointer rounded border border-slate-200 bg-white px-2 py-0.5 font-mono text-[11px] text-slate-700 transition-colors hover:border-blue-300 hover:bg-blue-50/60 disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:border-slate-200 disabled:hover:bg-white dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-blue-500/40 dark:hover:bg-blue-500/10 dark:disabled:hover:border-slate-700 dark:disabled:hover:bg-slate-900"
                      >
                        {op.label}
                      </button>
                    );
                  })}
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
                  {diagError.end > diagError.start
                    ? ` [${utf8ByteOffsetToUtf16Index(expression, diagError.start)}:${utf8ByteOffsetToUtf16Index(expression, diagError.end)}]`
                    : ""}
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
