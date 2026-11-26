import type { HTMLAttributes } from "react";
import { cn } from "@/lib/utils";
import { normalizeSlot, type SimSlotDisplay } from "@/lib/sms";

export function SimChipIcon({
  slot,
  className,
}: {
  slot: number;
  className?: string;
}) {
  const s = normalizeSlot(slot);
  return (
    <svg
      viewBox="0 0 16 18"
      className={cn(
        "shrink-0",
        s === 1 ? "text-blue-600 dark:text-blue-500" : "text-violet-600 dark:text-violet-500",
        className,
      )}
      aria-hidden="true"
    >
      <path
        d="M3 1.25h6.6L14 5.65v10.1A1.5 1.5 0 0 1 12.5 17.25H3a1.5 1.5 0 0 1-1.5-1.5V2.75A1.5 1.5 0 0 1 3 1.25Z"
        fill="currentColor"
      />
      <text
        x="7.6"
        y="12.9"
        textAnchor="middle"
        fontSize="9.5"
        fontWeight="700"
        fill="#ffffff"
        fontFamily="ui-sans-serif, system-ui, -apple-system, sans-serif"
      >
        {s}
      </text>
    </svg>
  );
}

const SIM_BADGE_TONES: Record<1 | 2, string> = {
  1: "border-blue-200/90 bg-blue-50/90 text-blue-700 dark:border-blue-500/30 dark:bg-blue-500/15 dark:text-blue-300",
  2: "border-violet-200/90 bg-violet-50/90 text-violet-700 dark:border-violet-500/30 dark:bg-violet-500/15 dark:text-violet-300",
};

const SIM_SWITCH_ACTIVE: Record<1 | 2, string> = {
  1: "border-blue-300/90 bg-blue-50 text-blue-800 shadow-2xs ring-1 ring-blue-500/15 dark:border-blue-500/40 dark:bg-blue-500/20 dark:text-blue-200 dark:shadow-none",
  2: "border-violet-300/90 bg-violet-50 text-violet-800 shadow-2xs ring-1 ring-violet-500/15 dark:border-violet-500/40 dark:bg-violet-500/20 dark:text-violet-200 dark:shadow-none",
};

export function SimBadge({
  slot,
  name,
  compact = false,
  className,
  ...rest
}: {
  slot: number;
  name?: string;
  compact?: boolean;
} & Omit<HTMLAttributes<HTMLSpanElement>, "slot">) {
  const s = normalizeSlot(slot);
  const trimmedName = name?.trim() || "";
  const fullLabel = trimmedName ? `SIM ${s} · ${trimmedName}` : `SIM ${s}`;

  return (
    <span
      title={fullLabel}
      className={cn(
        "inline-flex max-w-full items-center gap-1 rounded-full border font-medium leading-none",
        compact ? "px-1.5 py-0.5 text-[10px]" : "px-2 py-0.5 text-[11px]",
        SIM_BADGE_TONES[s],
        className,
      )}
      {...rest}
    >
      <SimChipIcon slot={s} className={compact ? "h-3 w-2.5" : "h-3.5 w-3"} />
      <span className="shrink-0">SIM {s}</span>
      {trimmedName && !compact && (
        <span className="max-w-[110px] truncate opacity-80">· {trimmedName}</span>
      )}
    </span>
  );
}

/**
 * Inline segmented Dual-SIM switcher placed directly inside the conversation composer bar.
 */
export function SimSlotSwitcher({
  value,
  onChange,
  simMap,
  disabled = false,
}: {
  value: 1 | 2;
  onChange: (slot: 1 | 2) => void;
  simMap: Record<1 | 2, SimSlotDisplay>;
  disabled?: boolean;
}) {
  return (
    <div
      role="radiogroup"
      aria-label="Send via SIM slot"
      className="inline-flex items-center gap-1 rounded-xl border border-slate-200/90 bg-slate-100/80 p-0.5 dark:border-slate-800 dark:bg-slate-900/90"
    >
      {([1, 2] as const).map((slot) => {
        const info = simMap[slot];
        const active = value === slot;
        const offline = info.registered === false;
        const tooltipParts = [
          `Send via SIM ${slot}`,
          info.name && info.name,
          info.typeLabel && info.typeLabel,
          info.registered === true ? (info.activeData ? "Active Data" : "Standby") : null,
          offline ? "Not Registered" : null,
        ].filter(Boolean);

        return (
          <button
            key={slot}
            type="button"
            role="radio"
            aria-checked={active}
            disabled={disabled}
            title={tooltipParts.join(" · ")}
            onClick={() => onChange(slot)}
            data-testid={`composer-sim-${slot}`}
            className={cn(
              "inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-50",
              active
                ? SIM_SWITCH_ACTIVE[slot]
                : "border-transparent text-slate-600 hover:bg-white/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/80 dark:hover:text-slate-200",
            )}
          >
            <SimChipIcon slot={slot} className="h-3.5 w-3" />
            <span className="shrink-0">SIM {slot}</span>
            {info.name && (
              <span className="hidden max-w-[96px] truncate text-[11px] font-normal opacity-80 sm:inline">
                · {info.name}
              </span>
            )}
            {offline && (
              <span
                className="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500"
                aria-label="Not registered"
              />
            )}
          </button>
        );
      })}
    </div>
  );
}

/**
 * Two-card Dual-SIM picker used in the New Message dialog.
 */
export function SimSlotCards({
  value,
  onChange,
  simMap,
  disabled = false,
}: {
  value: 1 | 2;
  onChange: (slot: 1 | 2) => void;
  simMap: Record<1 | 2, SimSlotDisplay>;
  disabled?: boolean;
}) {
  return (
    <div role="radiogroup" aria-label="Choose SIM slot" className="grid grid-cols-2 gap-2.5">
      {([1, 2] as const).map((slot) => {
        const info = simMap[slot];
        const active = value === slot;
        const offline = info.registered === false;
        return (
          <button
            key={slot}
            type="button"
            role="radio"
            aria-checked={active}
            disabled={disabled}
            onClick={() => onChange(slot)}
            data-testid={`compose-dialog-sim-${slot}`}
            className={cn(
              "flex cursor-pointer items-start gap-2.5 rounded-xl border p-3 text-left transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-50",
              active
                ? SIM_SWITCH_ACTIVE[slot]
                : "border-slate-200 bg-slate-50/70 text-slate-700 hover:border-slate-300 hover:bg-slate-100/70 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300 dark:hover:border-slate-700 dark:hover:bg-slate-900",
            )}
          >
            <SimChipIcon slot={slot} className="mt-0.5 h-5 w-4" />
            <div className="min-w-0 flex-1">
              <div className="flex items-center justify-between gap-1.5">
                <span className="text-xs font-semibold">SIM {slot}</span>
                {info.registered !== null && (
                  <span
                    className={cn(
                      "rounded-full px-1.5 py-0.5 text-[10px] font-medium leading-none",
                      offline
                        ? "bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300"
                        : info.activeData
                          ? "bg-blue-100 text-blue-700 dark:bg-blue-500/20 dark:text-blue-300"
                          : "bg-emerald-100 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300",
                    )}
                  >
                    {offline ? "No Service" : info.activeData ? "Data" : "Standby"}
                  </span>
                )}
              </div>
              <div className="mt-0.5 truncate text-[11px] opacity-80">
                {info.name || (info.typeLabel ? info.typeLabel : `Slot ${slot}`)}
              </div>
              {info.name && info.typeLabel && (
                <div className="truncate text-[10px] opacity-65">{info.typeLabel}</div>
              )}
            </div>
          </button>
        );
      })}
    </div>
  );
}
