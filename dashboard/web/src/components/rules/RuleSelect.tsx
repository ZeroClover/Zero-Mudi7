import { useEffect, useMemo, useRef, useState } from "react";
import { Check, ChevronsUpDown, Search } from "lucide-react";
import { cn } from "@/lib/utils";

export interface RuleSelectOption {
  value: string;
  label: string;
  sublabel?: string;
  badge?: string;
  group?: string;
}

interface RuleSelectProps {
  value: string;
  options: RuleSelectOption[];
  onChange: (value: string) => void;
  placeholder?: string;
  searchable?: boolean;
  searchPlaceholder?: string;
  disabled?: boolean;
  compact?: boolean;
  showSublabelInTrigger?: boolean;
  ariaLabel?: string;
  className?: string;
  menuClassName?: string;
}

export function RuleSelect({
  value,
  options,
  onChange,
  placeholder = "Select…",
  searchable = false,
  searchPlaceholder = "Search…",
  disabled = false,
  compact = false,
  showSublabelInTrigger = false,
  ariaLabel,
  className,
  menuClassName,
}: RuleSelectProps) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(-1);
  const [openUpward, setOpenUpward] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const searchRef = useRef<HTMLInputElement | null>(null);

  const selected = useMemo(() => options.find((o) => o.value === value), [options, value]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return options;
    return options.filter(
      (o) =>
        o.label.toLowerCase().includes(q) ||
        (o.sublabel && o.sublabel.toLowerCase().includes(q)) ||
        (o.group && o.group.toLowerCase().includes(q)),
    );
  }, [options, query]);

  const grouped = useMemo(() => {
    const groups: { name: string | null; items: { option: RuleSelectOption; flatIndex: number }[] }[] = [];
    const byName = new Map<string | null, { name: string | null; items: { option: RuleSelectOption; flatIndex: number }[] }>();
    filtered.forEach((opt, idx) => {
      const gName = opt.group || null;
      let bucket = byName.get(gName);
      if (!bucket) {
        bucket = { name: gName, items: [] };
        byName.set(gName, bucket);
        groups.push(bucket);
      }
      bucket.items.push({ option: opt, flatIndex: idx });
    });
    return groups;
  }, [filtered]);

  useEffect(() => {
    if (!open) return;
    const handlePointerDown = (ev: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(ev.target as Node)) {
        setOpen(false);
      }
    };
    const handleEscape = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleEscape);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleEscape);
    };
  }, [open]);

  useEffect(() => {
    if (!open) {
      setQuery("");
      setActiveIndex(-1);
      return;
    }
    const selIdx = filtered.findIndex((o) => o.value === value);
    setActiveIndex(selIdx >= 0 ? selIdx : 0);

    if (triggerRef.current) {
      const rect = triggerRef.current.getBoundingClientRect();
      const spaceBelow = window.innerHeight - rect.bottom;
      setOpenUpward(spaceBelow < 280 && rect.top > spaceBelow);
    }

    if (searchable) {
      requestAnimationFrame(() => searchRef.current?.focus());
    }
  }, [open, searchable]); // eslint-disable-line react-hooks/exhaustive-deps

  const commitOption = (opt: RuleSelectOption) => {
    onChange(opt.value);
    setOpen(false);
    triggerRef.current?.focus();
  };

  const handleKeyDown = (ev: React.KeyboardEvent) => {
    if (disabled) return;
    if (!open) {
      if (ev.key === "ArrowDown" || ev.key === "ArrowUp" || ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        setOpen(true);
      }
      return;
    }
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      setActiveIndex((prev) => (filtered.length === 0 ? -1 : (prev + 1) % filtered.length));
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      setActiveIndex((prev) => (filtered.length === 0 ? -1 : (prev - 1 + filtered.length) % filtered.length));
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      if (activeIndex >= 0 && activeIndex < filtered.length) {
        commitOption(filtered[activeIndex]);
      }
    }
  };

  return (
    <div ref={containerRef} className={cn("relative", className)} onKeyDown={handleKeyDown}>
      <button
        ref={triggerRef}
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={ariaLabel}
        onClick={() => !disabled && setOpen((v) => !v)}
        className={cn(
          "flex h-9 w-full items-center justify-between gap-2 rounded-lg border text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/80",
          compact ? "px-2.5 text-xs" : "px-3 text-[13px]",
          disabled
            ? "cursor-not-allowed border-slate-200/80 bg-slate-50 text-slate-400 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-500"
            : open
              ? "cursor-pointer border-blue-500 bg-white text-slate-900 ring-2 ring-blue-500/15 dark:border-blue-500 dark:bg-slate-950 dark:text-slate-100"
              : "cursor-pointer border-slate-300/90 bg-white text-slate-900 hover:border-slate-400 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:hover:border-slate-600",
        )}
      >
        <span className="flex min-w-0 flex-1 items-center gap-1.5 truncate">
          {selected ? (
            <>
              <span className="truncate font-normal">{selected.label}</span>
              {showSublabelInTrigger && selected.sublabel && (
                <span className="hidden truncate font-mono text-[11px] text-slate-400 xl:inline dark:text-slate-500">
                  {selected.sublabel}
                </span>
              )}
            </>
          ) : (
            <span className="truncate text-slate-400 dark:text-slate-500">{placeholder}</span>
          )}
        </span>
        <ChevronsUpDown className="h-3.5 w-3.5 shrink-0 text-slate-400 dark:text-slate-500" />
      </button>

      {open && (
        <div
          role="listbox"
          className={cn(
            "absolute left-0 z-50 w-full min-w-[210px] overflow-hidden rounded-lg border border-slate-200 bg-white shadow-lg dark:border-slate-700/90 dark:bg-slate-900 dark:shadow-2xl",
            openUpward ? "bottom-[calc(100%+4px)]" : "top-[calc(100%+4px)]",
            menuClassName,
          )}
        >
          {searchable && (
            <div className="border-b border-slate-100 p-1.5 dark:border-slate-800">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                <input
                  ref={searchRef}
                  type="text"
                  value={query}
                  onChange={(e) => {
                    setQuery(e.target.value);
                    setActiveIndex(0);
                  }}
                  placeholder={searchPlaceholder}
                  className="h-8 w-full rounded-md border border-slate-200 bg-slate-50/70 pl-8 pr-2.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500"
                />
              </div>
            </div>
          )}

          <div className="max-h-64 overflow-y-auto p-1">
            {filtered.length === 0 ? (
              <div className="px-2.5 py-4 text-center text-xs text-slate-400 dark:text-slate-500">
                No matching options
              </div>
            ) : (
              grouped.map((group, gIdx) => (
                <div key={group.name ?? `g-${gIdx}`} className={gIdx > 0 ? "mt-1 border-t border-slate-100 pt-1 dark:border-slate-800" : ""}>
                  {group.name && (
                    <div className="px-2.5 pb-1 pt-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
                      {group.name}
                    </div>
                  )}
                  {group.items.map(({ option, flatIndex }) => {
                    const isSelected = option.value === value;
                    const isActive = flatIndex === activeIndex;
                    return (
                      <button
                        key={option.value}
                        type="button"
                        role="option"
                        aria-selected={isSelected}
                        onMouseEnter={() => setActiveIndex(flatIndex)}
                        onClick={() => commitOption(option)}
                        className={cn(
                          "flex w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-left transition-colors",
                          isSelected
                            ? "bg-blue-50 text-blue-700 dark:bg-blue-500/15 dark:text-blue-300"
                            : isActive
                              ? "bg-slate-100 text-slate-900 dark:bg-slate-800 dark:text-slate-100"
                              : "text-slate-700 dark:text-slate-200",
                        )}
                      >
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-[13px] leading-snug">{option.label}</span>
                          {option.sublabel && (
                            <span
                              className={cn(
                                "block truncate font-mono text-[11px]",
                                isSelected ? "text-blue-600/80 dark:text-blue-300/80" : "text-slate-400 dark:text-slate-500",
                              )}
                            >
                              {option.sublabel}
                            </span>
                          )}
                        </span>
                        <span className="flex shrink-0 items-center gap-1.5">
                          {option.badge && (
                            <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-500 dark:bg-slate-800 dark:text-slate-400">
                              {option.badge}
                            </span>
                          )}
                          {isSelected && <Check className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />}
                        </span>
                      </button>
                    );
                  })}
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
