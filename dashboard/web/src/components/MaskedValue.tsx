import { useState } from "react";
import { Eye, EyeOff } from "lucide-react";
import { maskIdentifier, maskPhoneNumber } from "@/lib/pii";

export function MaskedValue({
  value,
  kind = "id",
  emptyText = "—",
}: {
  value?: string | null;
  kind?: "id" | "phone";
  emptyText?: string;
}) {
  const [revealed, setRevealed] = useState(false);
  if (!value) {
    return <span className="font-mono text-xs text-slate-400 dark:text-slate-500">{emptyText}</span>;
  }
  const display = revealed
    ? value
    : kind === "phone"
      ? maskPhoneNumber(value)
      : maskIdentifier(value);

  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-xs text-slate-800 dark:text-slate-200">
      <span data-testid={revealed ? "pii-revealed" : "pii-masked"}>{display}</span>
      <button
        type="button"
        onClick={() => setRevealed((v) => !v)}
        className="rounded p-0.5 text-slate-500 hover:bg-slate-200/80 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
        title={revealed ? "Hide value" : "Reveal value"}
        aria-label={revealed ? "Hide sensitive value" : "Reveal sensitive value"}
      >
        {revealed ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
      </button>
    </span>
  );
}
