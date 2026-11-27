import { useEffect, useId, useRef, useState } from "react";
import { Info } from "lucide-react";
import { cn } from "@/lib/utils";

interface HelpPopoverProps {
  text: string;
  label?: string;
  align?: "left" | "right";
  className?: string;
}

export function HelpPopover({
  text,
  label = "Field information",
  align = "left",
  className,
}: HelpPopoverProps) {
  const [hovered, setHovered] = useState(false);
  const [pinned, setPinned] = useState(false);
  const [openUpward, setOpenUpward] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const buttonRef = useRef<HTMLButtonElement | null>(null);
  const closeTimerRef = useRef<number | null>(null);
  const tooltipId = useId();

  const open = hovered || pinned;

  const clearCloseTimer = () => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
  };

  useEffect(() => clearCloseTimer, []);

  useEffect(() => {
    if (!open || !buttonRef.current) return;
    const rect = buttonRef.current.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom;
    setOpenUpward(spaceBelow < 140 && rect.top > spaceBelow);
  }, [open]);

  useEffect(() => {
    if (!pinned) return;
    const handlePointerDown = (ev: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(ev.target as Node)) {
        setPinned(false);
        setHovered(false);
      }
    };
    const handleEscape = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        setPinned(false);
        setHovered(false);
        buttonRef.current?.focus();
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleEscape);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleEscape);
    };
  }, [pinned]);

  const handleMouseEnter = () => {
    clearCloseTimer();
    setHovered(true);
  };

  const handleMouseLeave = () => {
    clearCloseTimer();
    closeTimerRef.current = window.setTimeout(() => {
      setHovered(false);
    }, 120);
  };

  return (
    <div
      ref={containerRef}
      className={cn("relative inline-flex shrink-0 items-center", className)}
      onMouseEnter={handleMouseEnter}
      onMouseLeave={handleMouseLeave}
    >
      <button
        ref={buttonRef}
        type="button"
        aria-label={label}
        aria-expanded={open}
        aria-describedby={open ? tooltipId : undefined}
        onClick={() => setPinned((v) => !v)}
        onBlur={(ev) => {
          if (!pinned && !containerRef.current?.contains(ev.relatedTarget as Node | null)) {
            setHovered(false);
          }
        }}
        className={cn(
          "inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded-md transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/80",
          open
            ? "bg-blue-50 text-blue-600 dark:bg-blue-500/15 dark:text-blue-400"
            : "text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:text-slate-500 dark:hover:bg-slate-800 dark:hover:text-slate-200",
        )}
      >
        <Info className="h-3.5 w-3.5" />
      </button>

      {open && (
        <div
          id={tooltipId}
          role="tooltip"
          className={cn(
            "absolute z-50 w-64 rounded-lg border border-slate-200 bg-white px-3 py-2 text-[11px] leading-relaxed text-slate-600 shadow-lg dark:border-slate-700/90 dark:bg-slate-900 dark:text-slate-300 dark:shadow-2xl",
            align === "right" ? "right-0" : "left-0",
            openUpward ? "bottom-[calc(100%+6px)]" : "top-[calc(100%+6px)]",
          )}
        >
          {text}
        </div>
      )}
    </div>
  );
}
