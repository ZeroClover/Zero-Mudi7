import { Monitor, Moon, Sun } from "lucide-react";
import { useTheme, type ThemePreference } from "@/lib/theme";
import { cn } from "@/lib/utils";

const OPTIONS: {
  value: ThemePreference;
  label: string;
  title: string;
  icon: typeof Sun;
}[] = [
  { value: "light", label: "Light", title: "Light theme", icon: Sun },
  { value: "dark", label: "Dark", title: "Dark theme", icon: Moon },
  { value: "system", label: "Auto", title: "System theme (auto)", icon: Monitor },
];

export function ThemeSwitcher({
  showLabels = false,
  className,
}: {
  showLabels?: boolean;
  className?: string;
}) {
  const { theme, setTheme } = useTheme();

  return (
    <div
      role="radiogroup"
      aria-label="Color theme"
      className={cn(
        "inline-flex items-center rounded-lg border border-slate-200/90 bg-slate-100 p-0.5 dark:border-slate-800 dark:bg-slate-900",
        className,
      )}
    >
      {OPTIONS.map((opt) => {
        const Icon = opt.icon;
        const active = theme === opt.value;
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={active}
            aria-label={opt.title}
            title={opt.title}
            onClick={() => setTheme(opt.value)}
            className={cn(
              "inline-flex cursor-pointer items-center justify-center gap-1 rounded-md text-xs font-medium transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500",
              showLabels ? "px-2.5 py-1" : "h-7 w-7",
              active
                ? "bg-white text-slate-900 shadow-xs ring-1 ring-slate-200/90 dark:bg-slate-800 dark:text-slate-100 dark:shadow-none dark:ring-slate-700"
                : "text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100",
            )}
          >
            <Icon className="h-3.5 w-3.5 shrink-0" />
            {showLabels && <span>{opt.label}</span>}
          </button>
        );
      })}
    </div>
  );
}
