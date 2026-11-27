import { useMemo } from "react";
import { tokenizeExpression, type HighlightToken } from "@/lib/rules";
import { cn } from "@/lib/utils";

const TOKEN_CLASSES: Record<HighlightToken["type"], string> = {
  keyword: "font-semibold text-violet-700 dark:text-violet-400",
  operator: "font-medium text-blue-700 dark:text-blue-400",
  field: "text-sky-700 dark:text-sky-300",
  func: "text-indigo-600 dark:text-indigo-300",
  string: "text-emerald-700 dark:text-emerald-400",
  number: "text-amber-700 dark:text-amber-300",
  punct: "text-slate-400 dark:text-slate-500",
  plain: "text-slate-800 dark:text-slate-200",
};

export function ExpressionCode({
  expression,
  className,
}: {
  expression: string;
  className?: string;
}) {
  const tokens = useMemo(() => tokenizeExpression(expression), [expression]);

  if (!expression) {
    return (
      <span className={cn("font-mono text-slate-400 italic dark:text-slate-500", className)}>
        (empty expression)
      </span>
    );
  }

  return (
    <code className={cn("font-mono break-words whitespace-pre-wrap", className)}>
      {tokens.map((tok, i) => (
        <span key={i} className={TOKEN_CLASSES[tok.type]}>
          {tok.text}
        </span>
      ))}
    </code>
  );
}
