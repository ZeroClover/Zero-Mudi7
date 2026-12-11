import type { SSEStatus } from "@/lib/sse";

const ACRONYMS = new Set([
  "API", "DNS", "HTTP", "ICMP", "ID", "IP", "LTE", "MSISDN", "NR",
  "OK", "RAT", "SIM", "SMS", "SSH", "TCP", "TLS", "TOFU", "UDP", "URL", "WAN",
]);

const localDateTimeFmt = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "numeric",
  day: "numeric",
  hour: "numeric",
  minute: "2-digit",
  second: "2-digit",
});

export function formatLocalDateTime(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : localDateTimeFmt.format(d);
}

export function humanizeToken(value?: string | null): string {
  if (!value) return "—";
  const parts = value.trim().split(/[_\s-]+/).filter(Boolean);
  if (parts.length === 0) return "—";
  return parts
    .map((part) => {
      const upper = part.toUpperCase();
      if (ACRONYMS.has(upper)) return upper;
      if (part.toLowerCase() === "esim") return "eSIM";
      return part.charAt(0).toUpperCase() + part.slice(1).toLowerCase();
    })
    .join(" ");
}

export function capitalizeSentence(value?: string | null): string {
  if (!value) return "";
  return /^[a-z]/.test(value) ? value.charAt(0).toUpperCase() + value.slice(1) : value;
}

function makeFormatter(overrides: Record<string, string>, emptyFallback = "—") {
  return (value?: string | null): string => {
    if (!value) return emptyFallback;
    return overrides[value] || humanizeToken(value);
  };
}

export const formatSSEStatus = (status: SSEStatus): string => humanizeToken(status);
export const formatEndpointHealth = makeFormatter({}, "Unprobed");
export const formatSwitchState = makeFormatter({ timeout: "Timed Out" }, "Idle");
export function switchStateBannerVariant(state?: string | null): "info" | "success" | "warning" {
  if (state === "completed") return "success";
  if (state === "timeout") return "warning";
  return "info";
}
export const formatHookState = makeFormatter({});
export const formatCredentialType = makeFormatter({});
export const formatAuthType = makeFormatter({}, "None");
export const formatSmsStatus = makeFormatter({});
export const formatAuditStatus = makeFormatter({ skipped_stale: "Skipped (Stale)" });
export const formatMonitorStatus = makeFormatter(
  {
    router_unreachable: "Router SSH Unreachable",
    telemetry_unavailable: "Modem Telemetry Unavailable",
    interface_down: "Cellular Interface Down",
  },
  "Unknown",
);
export const formatMonitorPausedReason = makeFormatter(
  {
    router_unreachable: "Router SSH Unreachable",
    telemetry_unavailable: "Modem Telemetry Unavailable",
    switching: "SIM Switch in Progress",
    post_switch_grace: "Post-Switch Grace",
    cellular_recovery: "Cellular Recovery in Progress",
  },
  "",
);
export const formatMonitorExecutor = makeFormatter({
  router_cellular: "Cellular Data",
  router_default: "Default WAN Route",
});
export const formatMonitorPolicy = makeFormatter({
  any_pass: "Any probe passes",
  all_pass: "All probes must pass",
});
export const formatProbeState = makeFormatter({
  pass: "Pass",
  degraded: "Degraded",
  fail: "Fail",
});

export function formatHookBaseline(baseline?: string | null): string {
  if (!baseline) return "—";
  return baseline === "stock" ? "Stock" : baseline;
}

export function formatRouterHashValue(val?: string | null): string {
  return !val || val === "missing" ? "Missing" : val;
}

export const formatErrorCode = makeFormatter(
  {
    skipped_overlap: "Overlap Skipped",
    skipped_stale: "Stale SMS",
    blocked_self_msisdn: "Self MSISDN",
    skipped_target_unregistered: "Target Slot Unregistered",
    skipped_not_active_slot: "Not Active Data Slot",
    skipped_transition_in_progress: "Transition Already in Progress",
    skipped_send_not_confirmed: "SMS Delivery Unconfirmed",
    unknown_incoming_slot: "Unknown Incoming SMS Slot",
    send_timeout: "SMS Send Timed Out",
    reconnect_failed: "Reconnect Failed",
    reconnect_timeout: "Reconnect Timed Out",
    nonzero_exit: "Non-Zero Exit",
    timeout: "Timed Out",
  },
  "",
);

export const formatActionType = makeFormatter({
  exec_shell: "Shell Script",
  delay: "Delay",
  reconnect_data: "Reconnect Data",
  manual_switch: "Manual SIM Switch",
  set_slot_type: "Set Slot Mode",
});

export const formatTriggerType = makeFormatter({ schedule: "Scheduled" });

export const formatMonitorReason = makeFormatter({
  none: "Healthy",
  ok: "OK",
  interface_down: "Cellular Interface Down",
  http_failed: "HTTP Check Failed",
  dns_failed: "DNS Check Failed",
  icmp_failed: "ICMP Ping Failed",
  tcp_failed: "TCP Port Check Failed",
  multi_failed: "Multiple Probes Failed",
  high_latency: "High Latency",
  packet_loss: "Packet Loss Exceeded",
  status_mismatch: "Unexpected HTTP Status",
  dns: "DNS Lookup Failed",
  dns_server_unavailable: "Carrier DNS Unavailable",
  dns_truncated: "DNS Response Truncated",
  address_family_unavailable: "IPv4/IPv6 Family Unavailable",
  icmp_loss: "100% Packet Loss",
  icmp_high_loss: "Packet Loss Threshold Exceeded",
  connect: "Connection Failed",
  tls: "TLS Handshake Failed",
  timeout: "Timed Out",
  invalid_probe_output: "Invalid Probe Output",
});

export const formatSchedulePreset = makeFormatter(
  { every_10m: "Every 10 minutes", every_minute: "Every minute", custom: "Custom Cron" },
  "Custom Cron",
);

export function formatAuditRuleName(ruleName?: string | null): string {
  if (!ruleName) return "—";
  if (ruleName === "manual_control") return "Manual Control";
  if (ruleName === "stale_cutoff") return "Stale Cutoff";
  return ruleName;
}

export const formatDryRunStatus = makeFormatter({
  blocked_self_msisdn: "Blocked (Self MSISDN)",
  skipped_target_unregistered: "Skipped (Target Unregistered)",
  skipped_not_active_slot: "Skipped (Not Active Data Slot)",
});
