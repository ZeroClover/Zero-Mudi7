import { AlertTriangle, CheckCircle2, X, XCircle } from "lucide-react";
import { formatMonitorReason, formatMonitorStatus, formatProbeState } from "@/lib/format";
import { describeConfiguredProbe, type MonitorTestResult, type ProbeConfig, type ProbeDiagnostic } from "@/lib/monitors";
import { Badge } from "@/components/ui/badge";

export function monitorStatusBadgeVariant(
  status: string,
): "success" | "warning" | "destructive" | "secondary" {
  switch (status) {
    case "online":
    case "healthy":
    case "pass":
      return "success";
    case "degraded":
    case "router_unreachable":
    case "telemetry_unavailable":
      return "warning";
    case "offline":
    case "failed":
    case "fail":
    case "interface_down":
      return "destructive";
    default:
      return "secondary";
  }
}

function extractTargetHost(p: ProbeDiagnostic): string {
  const target = (p.target || "").trim();
  if (!target) return "";
  if (p.type === "http") {
    try {
      return new URL(target).hostname.replace(/^\[|\]$/g, "");
    } catch {
      return target;
    }
  }
  if (p.type === "tcp") {
    if (target.startsWith("[")) {
      const end = target.indexOf("]");
      return end > 1 ? target.slice(1, end) : target;
    }
    const lastColon = target.lastIndexOf(":");
    return lastColon > 0 ? target.slice(0, lastColon) : target;
  }
  return target;
}

function shouldShowResolvedIP(p: ProbeDiagnostic): boolean {
  if (!p.resolved_ip) return false;
  if (p.type === "dns") return true;
  const host = extractTargetHost(p);
  return host.toLowerCase() !== p.resolved_ip.toLowerCase();
}

export function ProbeDiagnosticRow({ p }: { p: ProbeDiagnostic }) {
  const showReason = p.state !== "pass" && Boolean(p.reason);
  const showResolved = shouldShowResolvedIP(p);
  const showLatency = p.state !== "fail" || p.latency_ms > 0;

  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200/80 bg-slate-50/70 px-3 py-2 text-xs dark:border-slate-800 dark:bg-slate-950/50">
      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
        <Badge variant={monitorStatusBadgeVariant(p.state)}>{formatProbeState(p.state)}</Badge>
        <span className="rounded bg-slate-200/75 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-slate-600 dark:bg-slate-800 dark:text-slate-300">
          {p.type}
        </span>
        {p.name && (
          <span className="truncate font-medium text-slate-800 dark:text-slate-200">{p.name}</span>
        )}
        <span className="truncate font-mono text-[11px] text-slate-600 dark:text-slate-400">
          {p.target}
        </span>
      </div>

      <div className="flex flex-wrap items-center gap-2.5 text-[11px] text-slate-600 dark:text-slate-400">
        {showReason && (
          <span
            className={
              p.state === "fail"
                ? "font-medium text-red-600 dark:text-red-400"
                : "font-medium text-amber-700 dark:text-amber-300"
            }
          >
            {formatMonitorReason(p.reason)}
          </span>
        )}
        {p.http_status && p.http_status > 0 ? (
          <span className="font-mono text-slate-700 dark:text-slate-300">HTTP {p.http_status}</span>
        ) : null}
        {p.type === "icmp" && (
          <span className="font-mono tabular-nums">{p.loss_pct ?? 0}% loss</span>
        )}
        {showResolved && (
          <span className="font-mono text-slate-500 dark:text-slate-400">→ {p.resolved_ip}</span>
        )}
        {showLatency && (
          <span className="font-mono tabular-nums text-slate-700 dark:text-slate-300">
            {p.latency_ms} ms
          </span>
        )}
      </div>
    </div>
  );
}

export function ConfiguredProbeRow({
  probe,
  statusLabel,
}: {
  probe: ProbeConfig;
  statusLabel?: string;
}) {
  const { target, meta } = describeConfiguredProbe(probe);
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200/70 bg-slate-50/50 px-3 py-2 text-xs dark:border-slate-800/80 dark:bg-slate-950/40">
      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
        <span className="rounded bg-slate-200/75 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-slate-600 dark:bg-slate-800 dark:text-slate-300">
          {probe.type}
        </span>
        {probe.name && (
          <span className="truncate font-medium text-slate-800 dark:text-slate-200">{probe.name}</span>
        )}
        <span className="truncate font-mono text-[11px] text-slate-600 dark:text-slate-400">
          {target || "—"}
        </span>
      </div>
      <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400">
        <span>{meta}</span>
        {statusLabel && (
          <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-500 dark:bg-slate-800/80 dark:text-slate-400">
            {statusLabel}
          </span>
        )}
      </div>
    </div>
  );
}

export function MonitorTestResultCard({
  title = "Live Check Result",
  result,
  onDismiss,
  keyPrefix,
}: {
  title?: string;
  result: MonitorTestResult;
  onDismiss?: () => void;
  keyPrefix: string;
}) {
  const variant = monitorStatusBadgeVariant(result.outcome);
  const showReason =
    result.outcome !== "healthy" &&
    Boolean(result.reason) &&
    result.reason !== "none" &&
    result.reason !== result.outcome;

  const contextParts: string[] = [];
  if (result.slot > 0) contextParts.push(`SIM ${result.slot}`);
  contextParts.push(result.interface || "Default route");
  contextParts.push(`${result.duration_ms} ms`);

  return (
    <div className="space-y-2.5 rounded-lg border border-slate-200/90 bg-slate-50/80 p-3.5 text-xs dark:border-slate-800 dark:bg-slate-950/60">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            {variant === "success" ? (
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
            ) : variant === "warning" ? (
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
            ) : (
              <XCircle className="h-4 w-4 shrink-0 text-red-600 dark:text-red-400" />
            )}
            <span className="font-semibold text-slate-900 dark:text-slate-100">{title}</span>
            <Badge variant={variant}>{formatMonitorStatus(result.outcome)}</Badge>
            {showReason && (
              <span className="text-slate-700 dark:text-slate-300">{formatMonitorReason(result.reason)}</span>
            )}
          </div>
          <p className="text-[11px] text-slate-500 dark:text-slate-400">
            One-shot diagnostic — does not change monitor status or trigger rules.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
            {contextParts.join(" · ")}
          </span>
          {onDismiss && (
            <button
              type="button"
              onClick={onDismiss}
              aria-label="Dismiss test result"
              className="cursor-pointer rounded-md p-1 text-slate-400 transition-colors hover:bg-slate-200/70 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      {result.message && (
        <p className="rounded-md border border-slate-200/80 bg-white/80 px-2.5 py-1.5 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-300">
          {result.message}
        </p>
      )}

      {result.probes && result.probes.length > 0 && (
        <div className="space-y-1.5">
          {result.probes.map((p) => (
            <ProbeDiagnosticRow key={`${keyPrefix}-${p.index}-${p.target}`} p={p} />
          ))}
        </div>
      )}
    </div>
  );
}
