import { Input, Textarea } from "@/components/ui/input";

export type SecretMode = "inherit" | "replace" | "clear";

export interface SecretFieldState {
  mode: SecretMode;
  value: string;
  present: boolean;
}

export function toSecretPayload(f: SecretFieldState): { mode: SecretMode; value: string } {
  if (!f.present && f.mode === "replace" && f.value.trim() === "") {
    return { mode: "clear", value: "" };
  }
  return { mode: f.mode, value: f.value };
}

export function SecretFieldEditor({
  label,
  state,
  onChange,
  multiline,
  isPassword,
  placeholder,
  allowClear = true,
}: {
  label: string;
  state: SecretFieldState;
  onChange: (next: SecretFieldState) => void;
  multiline?: boolean;
  isPassword?: boolean;
  placeholder?: string;
  allowClear?: boolean;
}) {
  const modes: SecretMode[] = allowClear ? ["inherit", "replace", "clear"] : ["inherit", "replace"];

  return (
    <div className="space-y-1.5 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label className="text-xs font-medium text-slate-700 dark:text-slate-300">{label}</label>
        {!state.present ? (
          <span className="text-[11px] text-slate-500">Not Set</span>
        ) : (
          <div className="flex items-center gap-1 text-[11px]">
            {modes.map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => onChange({ ...state, mode: m })}
                className={`cursor-pointer rounded px-2 py-0.5 transition-colors ${
                  state.mode === m
                    ? "bg-blue-600 text-white"
                    : "bg-slate-200/80 text-slate-600 hover:text-slate-900 dark:bg-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                }`}
              >
                {m === "inherit" ? "Keep Existing" : m === "replace" ? "Replace" : "Clear"}
              </button>
            ))}
          </div>
        )}
      </div>
      {state.mode === "replace" ? (
        multiline ? (
          <Textarea
            value={state.value}
            onChange={(e) => onChange({ ...state, value: e.target.value })}
            rows={3}
            placeholder={placeholder || "Paste private key..."}
            className="font-mono text-xs"
          />
        ) : (
          <Input
            type={isPassword ? "password" : "text"}
            value={state.value}
            onChange={(e) => onChange({ ...state, value: e.target.value })}
            placeholder={placeholder || "Enter secret value..."}
          />
        )
      ) : (
        <p className="text-xs text-slate-500">
          {state.mode === "inherit"
            ? "Existing encrypted value will be preserved server-side."
            : "Field will be cleared on save."}
        </p>
      )}
    </div>
  );
}
