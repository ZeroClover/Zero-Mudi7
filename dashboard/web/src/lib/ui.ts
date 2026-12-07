import { useCallback, useEffect, useRef, useState, type RefObject } from "react";
import { ApiError } from "@/lib/api";

export function usePopoverDismiss(
  open: boolean,
  containerRef: RefObject<HTMLElement | null>,
  onClose: () => void,
  focusRef?: RefObject<HTMLElement | null>,
) {
  useEffect(() => {
    if (!open) return;
    const onPointerDown = (ev: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(ev.target as Node)) {
        onClose();
      }
    };
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        onClose();
        focusRef?.current?.focus();
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open, containerRef, onClose, focusRef]);
}

export function useFlipUpward(
  open: boolean,
  anchorRef: RefObject<HTMLElement | null>,
  minSpaceBelow: number,
): boolean {
  const [openUpward, setOpenUpward] = useState(false);
  useEffect(() => {
    if (!open || !anchorRef.current) return;
    const rect = anchorRef.current.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom;
    setOpenUpward(spaceBelow < minSpaceBelow && rect.top > spaceBelow);
  }, [open, anchorRef, minSpaceBelow]);
  return openUpward;
}

export function useCopyFeedback(durationMs = 1800) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const timerRef = useRef<number | null>(null);

  useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    },
    [],
  );

  const copy = useCallback(
    async (text: string, key = "default") => {
      try {
        await navigator.clipboard.writeText(text);
        setCopiedKey(key);
        if (timerRef.current !== null) window.clearTimeout(timerRef.current);
        timerRef.current = window.setTimeout(() => setCopiedKey(null), durationMs);
      } catch {
        // Ignore clipboard denial
      }
    },
    [durationMs],
  );

  return { copiedKey, copy };
}

export function moveArrayItem<T>(items: T[], index: number, delta: -1 | 1): T[] | null {
  const target = index + delta;
  if (target < 0 || target >= items.length) return null;
  const next = [...items];
  [next[index], next[target]] = [next[target], next[index]];
  return next;
}

export function parseHeadersText(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const idx = rawLine.indexOf(":");
    if (idx <= 0) continue;
    const k = rawLine.slice(0, idx).trim();
    if (k) out[k] = rawLine.slice(idx + 1).trim();
  }
  return out;
}

export function extractConflictRefs<T extends { name: string }>(err: unknown): T[] {
  if (!(err instanceof ApiError) || err.status !== 409 || !err.data || typeof err.data !== "object") {
    return [];
  }
  const usedBy = (err.data as { used_by?: unknown }).used_by;
  return Array.isArray(usedBy) ? (usedBy as T[]) : [];
}

export function formatConflictMessage(
  err: unknown,
  fallback: string,
  formatPrefix?: (refs: string) => string,
  formatRef: (ref: { name: string; usage?: string }) => string = (r) => r.name,
): string {
  if (err instanceof ApiError && err.status === 409) {
    const refs = extractConflictRefs<{ name: string; usage?: string }>(err)
      .map(formatRef)
      .filter(Boolean)
      .join(", ");
    if (formatPrefix) return formatPrefix(refs);
    const errText =
      err.data && typeof err.data === "object" && typeof (err.data as { error?: unknown }).error === "string"
        ? (err.data as { error: string }).error
        : err.message;
    return refs ? `${errText} (Referenced by: ${refs})` : errText;
  }
  return err instanceof Error ? err.message : fallback;
}
