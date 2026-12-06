import { useRef, useState } from "react";
import { X } from "lucide-react";
import { parseSafeVisualInt } from "@/lib/rules";
import { cn } from "@/lib/utils";

interface ValueTagInputProps {
  values: (string | number)[];
  valueType: "String" | "Int";
  onChange: (nextValues: (string | number)[]) => void;
  placeholder?: string;
  ariaLabel?: string;
}

export function ValueTagInput({
  values,
  valueType,
  onChange,
  placeholder,
  ariaLabel,
}: ValueTagInputProps) {
  const [draft, setDraft] = useState("");
  const [focused, setFocused] = useState(false);
  const [draftError, setDraftError] = useState("");
  const inputRef = useRef<HTMLInputElement | null>(null);

  const commitTokens = (raw: string) => {
    const parts = raw
      .split(/[,\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length === 0) {
      setDraft("");
      setDraftError("");
      return;
    }

    const existingSet = new Set(values.map((v) => String(v)));
    const added: (string | number)[] = [];
    for (const p of parts) {
      if (valueType === "Int") {
        if (!/^-?\d+$/.test(p)) {
          setDraftError("Not added — enter integer values only");
          return;
        }
        const n = parseSafeVisualInt(p);
        if (n === null) {
          setDraftError("Not added — integer exceeds safe range (±9,007,199,254,740,991); use Raw mode");
          return;
        }
        if (!existingSet.has(String(n))) {
          existingSet.add(String(n));
          added.push(n);
        }
      } else {
        if (!existingSet.has(p)) {
          existingSet.add(p);
          added.push(p);
        }
      }
    }

    setDraft("");
    setDraftError("");
    if (added.length > 0) {
      onChange([...values, ...added]);
    }
  };

  const removeAt = (idx: number) => {
    const next = values.filter((_, i) => i !== idx);
    onChange(next);
  };

  const handleKeyDown = (ev: React.KeyboardEvent<HTMLInputElement>) => {
    if (ev.key === "Enter" || ev.key === "," || ev.key === "Tab") {
      if (draft.trim()) {
        ev.preventDefault();
        commitTokens(draft);
      } else if (ev.key === "Enter" || ev.key === ",") {
        ev.preventDefault();
      }
    } else if (ev.key === "Backspace" && !draft && values.length > 0) {
      ev.preventDefault();
      removeAt(values.length - 1);
    }
  };

  const handlePaste = (ev: React.ClipboardEvent<HTMLInputElement>) => {
    const text = ev.clipboardData.getData("text");
    if (text && (text.includes(",") || text.includes("\n"))) {
      ev.preventDefault();
      commitTokens(draft ? `${draft},${text}` : text);
    }
  };

  return (
    <div>
      <div
        onClick={() => inputRef.current?.focus()}
        className={cn(
          "flex min-h-9 w-full cursor-text items-start justify-between gap-1.5 rounded-lg border px-2 py-1 transition-colors",
          draftError
            ? "border-red-400 bg-white ring-2 ring-red-500/15 dark:border-red-500/70 dark:bg-slate-950"
            : focused
              ? "border-blue-500 bg-white ring-2 ring-blue-500/15 dark:border-blue-500 dark:bg-slate-950"
              : "border-slate-300/90 bg-white hover:border-slate-400 dark:border-slate-700 dark:bg-slate-950 dark:hover:border-slate-600",
        )}
      >
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5 py-0.5">
          {values.map((item, idx) => (
            <span
              key={`${String(item)}-${idx}`}
              className="inline-flex max-w-full items-center gap-1 rounded-md border border-slate-200/90 bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            >
              <span className="truncate">{String(item)}</span>
              <button
                type="button"
                aria-label={`Remove ${String(item)}`}
                onClick={(e) => {
                  e.stopPropagation();
                  removeAt(idx);
                }}
                className="rounded p-0.5 text-slate-400 transition-colors hover:bg-slate-200 hover:text-slate-700 dark:text-slate-400 dark:hover:bg-slate-700 dark:hover:text-slate-100"
              >
                <X className="h-3 w-3" />
              </button>
            </span>
          ))}

          <input
            ref={inputRef}
            type="text"
            inputMode={valueType === "Int" ? "numeric" : "text"}
            value={draft}
            aria-label={ariaLabel}
            onFocus={() => setFocused(true)}
            onBlur={() => {
              setFocused(false);
              if (draft.trim()) {
                commitTokens(draft);
              }
            }}
            onChange={(e) => {
              setDraft(e.target.value);
              if (draftError) setDraftError("");
            }}
            onKeyDown={handleKeyDown}
            onPaste={handlePaste}
            placeholder={values.length === 0 ? placeholder || "Type a value and press Enter…" : "Add value…"}
            className="h-6 min-w-[96px] flex-1 bg-transparent px-1 text-[13px] text-slate-900 placeholder:text-slate-400 focus:outline-none dark:text-slate-100 dark:placeholder:text-slate-500"
          />
        </div>

        {values.length > 0 && (
          <button
            type="button"
            title="Clear all values"
            aria-label="Clear all values"
            onClick={(e) => {
              e.stopPropagation();
              onChange([]);
              setDraft("");
              setDraftError("");
            }}
            className="mt-1 shrink-0 rounded p-1 text-slate-400 transition-colors hover:bg-slate-100 hover:text-slate-600 dark:hover:bg-slate-800 dark:hover:text-slate-300"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        )}
      </div>
      {draftError && (
        <p className="mt-1 text-[11px] text-red-600 dark:text-red-400">{draftError}</p>
      )}
    </div>
  );
}
