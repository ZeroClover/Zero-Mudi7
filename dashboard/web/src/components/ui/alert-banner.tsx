import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

const VARIANTS = {
  error:
    "border-red-200 bg-red-50 text-red-700 dark:border-red-500/40 dark:bg-red-950/40 dark:text-red-300",
  warning:
    "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/40 dark:bg-amber-950/30 dark:text-amber-200",
  success:
    "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-950/30 dark:text-emerald-300",
  info:
    "border-blue-200 bg-blue-50 text-blue-700 dark:border-blue-500/40 dark:bg-blue-950/30 dark:text-blue-200",
} as const;

export function AlertBanner({
  variant = "error",
  icon,
  children,
  className,
}: {
  variant?: keyof typeof VARIANTS;
  icon?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex items-center gap-2 rounded-lg border px-4 py-2.5 text-xs", VARIANTS[variant], className)}>
      {icon}
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  );
}
