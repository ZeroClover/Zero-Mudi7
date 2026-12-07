import type { SSEStatus } from "@/lib/sse";

const ACRONYMS = new Set([
  "API",
  "DNS",
  "HTTP",
  "ICMP",
  "ID",
  "IP",
  "LTE",
  "MSISDN",
  "NR",
  "OK",
  "RAT",
  "SIM",
  "SMS",
  "SSH",
  "TCP",
  "TLS",
  "TOFU",
  "URL",
]);

export function humanizeToken(value?: string | null): string {
  if (!value) return "—";
  const parts = value
    .trim()
    .split(/[_\s-]+/)
    .filter(Boolean);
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
  if (/^[a-z]/.test(value)) {
    return value.charAt(0).toUpperCase() + value.slice(1);
  }
  return value;
}

const SSE_STATUS_LABELS: Record<SSEStatus, string> = {
  connecting: "Connecting",
  connected: "Connected",
  disconnected: "Disconnected",
};

export function formatSSEStatus(status: SSEStatus): string {
  return SSE_STATUS_LABELS[status] || humanizeToken(status);
}

const ENDPOINT_HEALTH_LABELS: Record<string, string> = {
  healthy: "Healthy",
  unhealthy: "Unhealthy",
  unprobed: "Unprobed",
};

export function formatEndpointHealth(status?: string | null): string {
  if (!status) return "Unprobed";
  return ENDPOINT_HEALTH_LABELS[status] || humanizeToken(status);
}

const SWITCH_STATE_LABELS: Record<string, string> = {
  idle: "Idle",
  reconnecting_after_switch: "Reconnecting After Switch",
  completed: "Completed",
  timeout: "Timed Out",
};

export function formatSwitchState(state?: string | null): string {
  if (!state) return "Idle";
  return SWITCH_STATE_LABELS[state] || humanizeToken(state);
}

const HOOK_STATE_LABELS: Record<string, string> = {
  stock: "Stock",
  modified: "Modified",
  ineligible: "Ineligible",
};

export function formatHookState(state?: string | null): string {
  if (!state) return "—";
  return HOOK_STATE_LABELS[state] || humanizeToken(state);
}

export function formatHookBaseline(baseline?: string | null): string {
  if (!baseline) return "—";
  if (baseline === "stock") return "Stock";
  return baseline;
}

export function formatRouterHashValue(val?: string | null): string {
  if (!val || val === "missing") return "Missing";
  return val;
}

const CREDENTIAL_TYPE_LABELS: Record<string, string> = {
  ssh: "SSH",
  webhook: "Webhook",
};

export function formatCredentialType(type?: string | null): string {
  if (!type) return "—";
  return CREDENTIAL_TYPE_LABELS[type] || humanizeToken(type);
}

const AUTH_TYPE_LABELS: Record<string, string> = {
  none: "None",
  bearer: "Bearer",
  basic: "Basic",
  header: "Header",
};

export function formatAuthType(authType?: string | null): string {
  if (!authType) return "None";
  return AUTH_TYPE_LABELS[authType] || humanizeToken(authType);
}

const SMS_STATUS_LABELS: Record<string, string> = {
  queued: "Queued",
  sending: "Sending",
  sent: "Sent",
  failed: "Failed",
  received: "Received",
  stored: "Stored",
};

export function formatSmsStatus(status?: string | null): string {
  if (!status) return "—";
  return SMS_STATUS_LABELS[status] || humanizeToken(status);
}

const AUDIT_STATUS_LABELS: Record<string, string> = {
  success: "Success",
  failed: "Failed",
  blocked: "Blocked",
  skipped: "Skipped",
  skipped_stale: "Skipped (Stale)",
  rate_limited: "Rate Limited",
};

export function formatAuditStatus(status?: string | null): string {
  if (!status) return "—";
  return AUDIT_STATUS_LABELS[status] || humanizeToken(status);
}

const ERROR_CODE_LABELS: Record<string, string> = {
  cellular_snapshot_unavailable: "Cellular Snapshot Unavailable",
  esim_status_unavailable: "eSIM Status Unavailable",
  skipped_overlap: "Overlap Skipped",
  rate_limited: "Rate Limited",
  skipped_stale: "Stale SMS",
  sender_unavailable: "Sender Unavailable",
  invalid_recipient: "Invalid Recipient",
  blocked_self_msisdn: "Self MSISDN",
  send_failed: "Send Failed",
  cellular_unavailable: "Cellular Unavailable",
  skipped_target_unregistered: "Target Slot Unregistered",
  switch_failed: "Switch Failed",
  switch_timeout: "Switch Timeout",
  switch_superseded: "Switch Superseded",
  runner_unavailable: "Runner Unavailable",
  unsupported_action: "Unsupported Action",
  invalid_webhook_credential: "Invalid Webhook Credential",
  invalid_outbound_webhook: "Invalid Outbound Webhook",
  webhooks_service_unavailable: "Webhooks Service Unavailable",
  invalid_webhook_url: "Invalid Webhook URL",
  webhook_request_failed: "Webhook Request Failed",
  webhook_http_error: "Webhook HTTP Error",
  no_router_connection: "No Router Connection",
  invalid_shell: "Invalid Shell",
  missing_credential: "Missing Credential",
  invalid_credential: "Invalid Credential",
  ssh_dial_failed: "SSH Dial Failed",
  invalid_target: "Invalid Target",
  exec_start_failed: "Exec Start Failed",
  nonzero_exit: "Non-Zero Exit",
  timeout: "Timed Out",
  transport_error: "Transport Error",
};

export function formatErrorCode(code?: string | null): string {
  if (!code) return "";
  return ERROR_CODE_LABELS[code] || humanizeToken(code);
}

const ACTION_TYPE_LABELS: Record<string, string> = {
  exec_shell: "Shell Script",
  send_sms: "Send SMS",
  switch_sim: "Switch SIM",
  webhook: "Webhook",
  schedule: "Schedule",
  manual_switch: "Manual SIM Switch",
  set_slot_type: "Set Slot Mode",
  rule_evaluation: "Rule Evaluation",
  rate_limit: "Rate Limit",
};

export function formatActionType(actionType?: string | null): string {
  if (!actionType) return "—";
  return ACTION_TYPE_LABELS[actionType] || humanizeToken(actionType);
}

const TRIGGER_TYPE_LABELS: Record<string, string> = {
  inbound_sms: "Inbound SMS",
  inbound_webhook: "Inbound Webhook",
  network_monitor: "Network Monitor",
  schedule: "Scheduled",
  manual_control: "Manual Control",
};

export function formatTriggerType(triggerType?: string | null): string {
  if (!triggerType) return "—";
  return TRIGGER_TYPE_LABELS[triggerType] || humanizeToken(triggerType);
}

const MONITOR_STATUS_LABELS: Record<string, string> = {
  online: "Online",
  degraded: "Degraded",
  offline: "Offline",
  unknown: "Unknown",
  healthy: "Healthy",
  failed: "Failed",
  interface_down: "Interface Down",
  router_unreachable: "Router Unreachable",
  telemetry_unavailable: "Telemetry Unavailable",
};

export function formatMonitorStatus(status?: string | null): string {
  if (!status) return "Unknown";
  return MONITOR_STATUS_LABELS[status] || humanizeToken(status);
}

const MONITOR_PAUSED_REASON_LABELS: Record<string, string> = {
  router_unreachable: "Router Unreachable",
  telemetry_unavailable: "Telemetry Unavailable",
  switching: "SIM Switch Pending",
  post_switch_grace: "Post-Switch Grace",
};

export function formatMonitorPausedReason(reason?: string | null): string {
  if (!reason) return "";
  return MONITOR_PAUSED_REASON_LABELS[reason] || humanizeToken(reason);
}

const MONITOR_REASON_LABELS: Record<string, string> = {
  none: "Healthy",
  ok: "OK",
  interface_down: "Interface Down",
  http_failed: "HTTP Failed",
  dns_failed: "DNS Failed",
  icmp_failed: "ICMP Failed",
  tcp_failed: "TCP Failed",
  high_latency: "High Latency",
  packet_loss: "Packet Loss",
  multi_failed: "Multiple Probes Failed",
  address_family_unavailable: "Address Family Unavailable",
  status_mismatch: "HTTP Status Mismatch",
  dns: "DNS Lookup Failed",
  dns_server_unavailable: "Carrier DNS Unavailable",
  icmp_loss: "ICMP 100% Packet Loss",
  connect: "Connection Failed",
  tls: "TLS Error",
  http_timeout: "HTTP Timeout",
  http_status_mismatch: "HTTP Status Mismatch",
  http_error: "HTTP Error",
  dns_timeout: "DNS Timeout",
  dns_truncated: "DNS Truncated (TC=1)",
  icmp_timeout: "ICMP Timeout",
  icmp_high_loss: "ICMP Packet Loss Exceeded",
  tcp_timeout: "TCP Timeout",
  tcp_connect_failed: "TCP Connect Failed",
  latency_exceeded: "Latency Exceeded",
  timeout: "Timed Out",
};

export function formatMonitorReason(reason?: string | null): string {
  if (!reason) return "—";
  return MONITOR_REASON_LABELS[reason] || humanizeToken(reason);
}

const SCHEDULE_PRESET_LABELS: Record<string, string> = {
  daily: "Daily",
  hourly: "Hourly",
  every_10m: "Every 10 minutes",
  every_minute: "Every minute",
  custom: "Custom Cron",
};

export function formatSchedulePreset(preset?: string | null): string {
  if (!preset) return "Custom Cron";
  return SCHEDULE_PRESET_LABELS[preset] || humanizeToken(preset);
}

const SYSTEM_RULE_NAME_LABELS: Record<string, string> = {
  manual_control: "Manual Control",
  stale_cutoff: "Stale Cutoff",
};

export function formatAuditRuleName(ruleName?: string | null): string {
  if (!ruleName) return "—";
  return SYSTEM_RULE_NAME_LABELS[ruleName] || ruleName;
}

const DRY_RUN_STATUS_LABELS: Record<string, string> = {
  ready: "Ready",
  blocked_self_msisdn: "Blocked (Self MSISDN)",
  invalid_recipient: "Invalid Recipient",
  skipped_target_unregistered: "Skipped (Target Unregistered)",
  error: "Error",
};

export function formatDryRunStatus(status?: string | null): string {
  if (!status) return "—";
  return DRY_RUN_STATUS_LABELS[status] || humanizeToken(status);
}
