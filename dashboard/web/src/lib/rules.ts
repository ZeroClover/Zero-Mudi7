import type { NetworkMonitorView } from "@/lib/monitors";
import type { InboundWebhookView, OutboundWebhookView } from "@/lib/webhooks";
import ruleFieldConstraints from "./rule-field-constraints.json";

export type FieldValueType = "String" | "Int" | "Bool";
export type TransformName = "" | "lower" | "upper" | "len";
export type RuleKind = "trigger" | "schedule";
export type TriggerSource = "inbound_sms" | "inbound_webhook" | "network_monitor" | "";
export type SchedulePreset = "daily" | "hourly" | "every_10m" | "every_minute" | "custom";

export interface RuleContext {
  kind: RuleKind;
  triggerSource: TriggerSource;
}

export interface DNFLeaf {
  negated: boolean;
  field: string;
  transform?: string;
  operator: string;
  value?: unknown;
}

export interface DNFGroup {
  leaves: DNFLeaf[];
}

export interface DNFModel {
  match_all?: boolean;
  groups: DNFGroup[];
}

export interface DiagnosticError {
  start: number;
  end: number;
  message: string;
}

export interface ActionConfig {
  type: "exec_shell" | "send_sms" | "delay" | "reconnect_data" | "switch_sim" | "webhook";
  recipient?: string;
  slot_mode?: string;
  template?: string;
  wait_for_sent?: boolean;
  delay_seconds?: number;
  switch_target?: string;
  pin_priority?: boolean;
  target?: string;
  container_shell?: string;
  credential_id?: string;
  script?: string;
  timeout_seconds?: number;
  webhook_ids?: string[];
}

export interface AutomationRule {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  kind: RuleKind;
  trigger_source: TriggerSource;
  inbound_webhook_id: string;
  network_monitor_id: string;
  schedule_preset: SchedulePreset | "";
  cron_expression: string;
  expression: string;
  stop_on_match: boolean;
  rate_limit_count: number;
  rate_limit_window_seconds: number;
  actions: ActionConfig[];
  is_dnf: boolean;
  expression_valid?: boolean;
  expression_error?: string;
}

export interface AuditEntry {
  id: string;
  execution_id: string;
  trigger_type: string;
  trigger_ref: string;
  sms_id: string;
  rule_id: string;
  rule_name: string;
  action_index: number;
  action_type: string;
  status: string;
  duration_ms: number;
  exit_code?: number;
  http_status?: number;
  stdout_bytes: number;
  stderr_bytes: number;
  error_code?: string;
  created_at: string;
}

export interface CronValidateResult {
  valid: boolean;
  timezone?: string;
  next_runs?: string[];
  error?: string;
}

export interface DryRunResult {
  valid: boolean;
  diagnostic?: DiagnosticError;
  matched: boolean;
  captures: string[];
  trace: {
    expression: string;
    result: boolean;
    skipped?: boolean;
    notice?: string;
    captures?: string[];
  }[];
  action_previews: {
    action_index: number;
    action_type: string;
    status: string;
    detail?: string;
    recipient?: string;
    slot?: number;
    body_preview?: string;
    shell_target?: string;
    shell_interp?: string;
    webhooks?: {
      webhook_id?: string;
      webhook_name?: string;
      rule_id?: string;
      credential_name?: string;
      method: string;
      url_preview: string;
      header_names?: string[];
      body_preview: string;
    }[];
  }[];
}

export interface FieldPreset {
  label: string;
  value: string | number;
  title?: string;
}

export type FieldCategory =
  | "SMS"
  | "Inbound Webhook"
  | "Network Monitor"
  | "Cellular"
  | "Router HTTP Probe"
  | "Device HTTP Probe";

export interface RuleFieldDef {
  name: string;
  label: string;
  category: FieldCategory;
  type: FieldValueType;
  placeholder: string;
  presets?: FieldPreset[];
  pickOnly?: boolean;
  allowedOperators?: string[];
  defaultOperator?: string;
  tooltip?: string;
  noTransform?: boolean;
  probeBodyOnly?: boolean;
}

export interface FieldDynamicSources {
  outboundWebhooks?: OutboundWebhookView[];
  inboundWebhooks?: InboundWebhookView[];
  monitors?: NetworkMonitorView[];
  simNames?: string[];
}

export const SCHEDULE_PRESET_CRON: Record<Exclude<SchedulePreset, "custom">, string> = {
  daily: "0 0 * * *",
  hourly: "0 * * * *",
  every_10m: "*/10 * * * *",
  every_minute: "* * * * *",
};

export const WEBHOOK_HEADER_CUSTOM_SENTINEL = "webhook.header.__custom__";
export const WEBHOOK_QUERY_CUSTOM_SENTINEL = "webhook.query.__custom__";
export const RESERVED_HEADER_KEYS = new Set(["authorization", "proxy_authorization", "cookie"]);

export type StaticFieldName = keyof typeof ruleFieldConstraints.static_fields;
type DynamicFamilyName = keyof typeof ruleFieldConstraints.dynamic_families;

interface ConstraintSpec {
  type: string;
  allowed_operators: string[];
  allow_transforms: boolean;
  allowed_int_values?: number[];
  allowed_string_values?: string[];
}

interface StaticFieldUIMeta {
  label: string;
  category: FieldCategory;
  placeholder: string;
  defaultOperator?: string;
  tooltip?: string;
  openPresets?: FieldPreset[];
  enumLabels?: Record<string, string>;
}

/**
 * Complete sender TOA values emitted by Mudi 7's smstools3 (3.1.21) explain_toa() in From_TOA headers.
 * Format: "<HEX> <TON>, <NPI>". Note upstream smstools3 spells subscriber as "subsciber".
 */
export const MUDI7_TOA_PRESETS: FieldPreset[] = (
  [
    ["International (91)", "91 international, ISDN/telephone"],
    ["Alphanumeric (D0)", "D0 alphanumeric, unknown"],
    ["National (A1)", "A1 national, ISDN/telephone"],
    ["Unknown / Short Code (81)", "81 unknown, ISDN/telephone"],
    ["Unknown (80)", "80 unknown, unknown"],
    ["Network Specific (B1)", "B1 network specific, ISDN/telephone"],
    ["Subscriber (C1)", "C1 subsciber, ISDN/telephone"],
    ["Abbreviated (E1)", "E1 abbreviated, ISDN/telephone"],
  ] as const
).map(([label, value]) => ({ label, value, title: value }));

const CONTENT_TYPE_PRESETS: FieldPreset[] = [
  "application/json",
  "text/plain",
  "application/x-www-form-urlencoded",
  "multipart/form-data",
].map((value) => ({ label: value, value }));

const PROBE_STATUS_PRESETS: FieldPreset[] = [
  { label: "200 OK", value: 200 },
  { label: "204 No Content", value: 204 },
  { label: "0 (Timeout/Err)", value: 0 },
];

const STATIC_FIELD_UI_META: Record<StaticFieldName, StaticFieldUIMeta> = {
  "sms.body": { label: "SMS Body", category: "SMS", placeholder: "Enter message text", defaultOperator: "contains" },
  "sms.sender": { label: "SMS Sender", category: "SMS", placeholder: "Enter sender number or ID", defaultOperator: "eq" },
  "sms.sender.toa": {
    label: "Sender Type (TOA)",
    category: "SMS",
    placeholder: "Select or enter TOA value",
    openPresets: MUDI7_TOA_PRESETS,
    defaultOperator: "eq",
    tooltip: "Sender Type of Address from Mudi 7 smstools3 (From_TOA header).",
  },
  "sms.slot": { label: "Incoming SIM Slot", category: "SMS", placeholder: "", defaultOperator: "eq", enumLabels: { "1": "SIM 1", "2": "SIM 2" } },
  "sms.sim_name": { label: "Incoming SIM Name", category: "SMS", placeholder: "Enter SIM label", defaultOperator: "eq" },
  "sms.length": { label: "SMS Length", category: "SMS", placeholder: "Character count", defaultOperator: "gt" },
  "webhook.rule_id": { label: "Webhook Rule ID", category: "Inbound Webhook", placeholder: "Enter webhook rule ID", defaultOperator: "eq" },
  "webhook.name": { label: "Webhook Name", category: "Inbound Webhook", placeholder: "Enter webhook name", defaultOperator: "eq" },
  "webhook.method": { label: "HTTP Method", category: "Inbound Webhook", placeholder: "", defaultOperator: "eq" },
  "webhook.body": { label: "Request Body", category: "Inbound Webhook", placeholder: "Enter payload text", defaultOperator: "contains" },
  "webhook.query": { label: "Raw Query String", category: "Inbound Webhook", placeholder: "Enter raw query string", defaultOperator: "contains" },
  "webhook.content_type": {
    label: "Content-Type",
    category: "Inbound Webhook",
    placeholder: "Enter MIME media type",
    openPresets: CONTENT_TYPE_PRESETS,
    defaultOperator: "eq",
    tooltip: "Lowercased MIME type with charset parameters stripped.",
  },
  "monitor.rule_id": { label: "Monitor Rule ID", category: "Network Monitor", placeholder: "wan_health", defaultOperator: "eq" },
  "monitor.name": { label: "Monitor Name", category: "Network Monitor", placeholder: "WAN Health", defaultOperator: "eq" },
  "monitor.status": {
    label: "Monitor Status",
    category: "Network Monitor",
    placeholder: "offline",
    defaultOperator: "eq",
    enumLabels: { online: "Online", degraded: "Degraded", offline: "Offline" },
  },
  "monitor.prev_status": {
    label: "Previous Monitor Status",
    category: "Network Monitor",
    placeholder: "online",
    defaultOperator: "eq",
    enumLabels: { unknown: "Unknown", online: "Online", degraded: "Degraded", offline: "Offline" },
  },
  "monitor.reason": {
    label: "Failure / Status Reason",
    category: "Network Monitor",
    placeholder: "http_failed",
    defaultOperator: "eq",
    enumLabels: {
      none: "None",
      interface_down: "Interface Down",
      http_failed: "HTTP Failed",
      dns_failed: "DNS Failed",
      icmp_failed: "ICMP Failed",
      tcp_failed: "TCP Failed",
      high_latency: "High Latency",
      packet_loss: "Packet Loss",
      multi_failed: "Multiple Failed",
    },
  },
  "monitor.slot": {
    label: "Monitor SIM Slot",
    category: "Network Monitor",
    placeholder: "1",
    defaultOperator: "eq",
    tooltip: "Runtime value 0 when slot is unavailable never matches 1 or 2.",
    enumLabels: { "1": "Slot 1", "2": "Slot 2" },
  },
  "monitor.interface": {
    label: "Monitor Network Interface",
    category: "Network Monitor",
    placeholder: "rmnet_data0",
    defaultOperator: "eq",
    tooltip: "Dynamic rmnet_data* cellular interface, or empty string for router_default.",
  },
  "monitor.consecutive_failures": { label: "Consecutive Failures", category: "Network Monitor", placeholder: "3", defaultOperator: "ge" },
  "monitor.failed_count": { label: "Failed Probe Count", category: "Network Monitor", placeholder: "1", defaultOperator: "ge" },
  "monitor.passed_count": { label: "Passed Probe Count", category: "Network Monitor", placeholder: "1", defaultOperator: "eq" },
  "monitor.latency_ms": { label: "Probe Latency (ms)", category: "Network Monitor", placeholder: "800", defaultOperator: "gt" },
  "monitor.packet_loss_pct": { label: "Packet Loss (%)", category: "Network Monitor", placeholder: "50", defaultOperator: "ge" },
  "cellular.active_slot": { label: "Active Data SIM Slot", category: "Cellular", placeholder: "", defaultOperator: "eq", enumLabels: { "1": "SIM 1", "2": "SIM 2" } },
  "cellular.failover_enabled": { label: "SIM Failover Enabled", category: "Cellular", placeholder: "" },
  "cellular.rat": {
    label: "Cellular Network (RAT)",
    category: "Cellular",
    placeholder: "",
    defaultOperator: "eq",
    tooltip: "Active radio technology reported by the Mudi 7 modem.",
  },
  "cellular.slot1.sim_available": { label: "Slot 1 SIM Detected", category: "Cellular", placeholder: "", tooltip: "True when a SIM card is inserted in Slot 1." },
  "cellular.slot2.sim_available": { label: "Slot 2 SIM Detected", category: "Cellular", placeholder: "", tooltip: "True when Slot 2 has a physical SIM or an installed eSIM profile." },
  "cellular.esim.available": { label: "Built-In eSIM Available", category: "Cellular", placeholder: "", tooltip: "True when Slot 2 is in eSIM mode with at least one installed profile." },
  "cellular.slot1.registered": { label: "Slot 1 Network Registered", category: "Cellular", placeholder: "", tooltip: "Slot 1 is registered on a cellular network (does not test internet access)." },
  "cellular.slot2.registered": { label: "Slot 2 Network Registered", category: "Cellular", placeholder: "", tooltip: "Slot 2 is registered on a cellular network (does not test internet access)." },
  "cellular.slot1.data_available": { label: "Slot 1 Data Bearer Ready", category: "Cellular", placeholder: "", tooltip: "Slot 1 is the active data slot with an IP address. Pair with an HTTP probe to test internet access." },
  "cellular.slot2.data_available": { label: "Slot 2 Data Bearer Ready", category: "Cellular", placeholder: "", tooltip: "Slot 2 is the active data slot with an IP address. Pair with an HTTP probe to test internet access." },
};

function buildStaticFieldDef(name: StaticFieldName): RuleFieldDef {
  const spec = ruleFieldConstraints.static_fields[name] as ConstraintSpec;
  const meta = STATIC_FIELD_UI_META[name];
  const hasIntEnum = Array.isArray(spec.allowed_int_values) && spec.allowed_int_values.length > 0;
  const hasStrEnum = Array.isArray(spec.allowed_string_values) && spec.allowed_string_values.length > 0;
  const presets: FieldPreset[] | undefined = hasIntEnum
    ? spec.allowed_int_values!.map((v) => ({ label: meta.enumLabels?.[String(v)] ?? String(v), value: v }))
    : hasStrEnum
      ? spec.allowed_string_values!.map((v) => ({ label: meta.enumLabels?.[v] ?? v, value: v }))
      : meta.openPresets;

  return {
    name,
    label: meta.label,
    category: meta.category,
    type: spec.type as FieldValueType,
    placeholder: meta.placeholder,
    presets,
    pickOnly: hasIntEnum || hasStrEnum,
    allowedOperators: [...spec.allowed_operators],
    defaultOperator: meta.defaultOperator,
    tooltip: meta.tooltip,
    noTransform: !spec.allow_transforms,
  };
}

function getDynamicFamilySpec(family: DynamicFamilyName): ConstraintSpec {
  return ruleFieldConstraints.dynamic_families[family] as ConstraintSpec;
}

export const RULE_FIELDS: RuleFieldDef[] = (Object.keys(STATIC_FIELD_UI_META) as StaticFieldName[]).map(
  buildStaticFieldDef,
);
const STATIC_FIELD_MAP = new Map<string, RuleFieldDef>(RULE_FIELDS.map((f) => [f.name, f]));

export const DEFAULT_DNF: DNFModel = {
  groups: [{ leaves: [{ negated: false, field: "sms.slot", operator: "eq", value: 1 }] }],
};

export function makeDefaultDNFForContext(ctx: RuleContext): DNFModel {
  if (ctx.kind === "schedule") {
    return { groups: [{ leaves: [{ negated: false, field: "cellular.slot1.data_available", operator: "bool" }] }] };
  }
  if (ctx.triggerSource === "inbound_webhook") {
    return { groups: [{ leaves: [{ negated: false, field: "webhook.method", operator: "eq", value: "POST" }] }] };
  }
  if (ctx.triggerSource === "network_monitor") {
    return { groups: [{ leaves: [{ negated: false, field: "monitor.status", operator: "eq", value: "offline" }] }] };
  }
  return structuredClone(DEFAULT_DNF);
}

export function makeDefaultExpressionForContext(ctx: RuleContext): string {
  if (ctx.kind === "schedule") return "cellular.slot1.data_available";
  if (ctx.triggerSource === "inbound_webhook") return 'webhook.method eq "POST"';
  if (ctx.triggerSource === "network_monitor") return 'monitor.status eq "offline"';
  return "sms.slot eq 1";
}

export interface OperatorChoice {
  key: string;
  operator: string;
  negated: boolean;
  label: string;
  symbol?: string;
}

const STRING_OPERATORS: OperatorChoice[] = [
  { key: "eq", operator: "eq", negated: false, label: "equals", symbol: "eq" },
  { key: "ne", operator: "ne", negated: false, label: "does not equal", symbol: "ne" },
  { key: "contains", operator: "contains", negated: false, label: "contains", symbol: "contains" },
  { key: "!contains", operator: "contains", negated: true, label: "does not contain", symbol: "not contains" },
  { key: "starts_with", operator: "starts_with", negated: false, label: "starts with", symbol: "starts_with" },
  { key: "!starts_with", operator: "starts_with", negated: true, label: "does not start with", symbol: "not starts_with" },
  { key: "ends_with", operator: "ends_with", negated: false, label: "ends with", symbol: "ends_with" },
  { key: "!ends_with", operator: "ends_with", negated: true, label: "does not end with", symbol: "not ends_with" },
  { key: "matches", operator: "matches", negated: false, label: "matches regex", symbol: "matches" },
  { key: "!matches", operator: "matches", negated: true, label: "does not match regex", symbol: "not matches" },
  { key: "in", operator: "in", negated: false, label: "is in", symbol: "in {…}" },
  { key: "!in", operator: "in", negated: true, label: "is not in", symbol: "not in {…}" },
];

const INT_OPERATORS: OperatorChoice[] = [
  { key: "eq", operator: "eq", negated: false, label: "equals", symbol: "eq" },
  { key: "ne", operator: "ne", negated: false, label: "does not equal", symbol: "ne" },
  { key: "gt", operator: "gt", negated: false, label: "greater than", symbol: ">" },
  { key: "ge", operator: "ge", negated: false, label: "greater than or equal to", symbol: ">=" },
  { key: "lt", operator: "lt", negated: false, label: "less than", symbol: "<" },
  { key: "le", operator: "le", negated: false, label: "less than or equal to", symbol: "<=" },
  { key: "in", operator: "in", negated: false, label: "is in", symbol: "in {…}" },
  { key: "!in", operator: "in", negated: true, label: "is not in", symbol: "not in {…}" },
];

const LEN_ALLOWED_SET = new Set<string>(ruleFieldConstraints.len_operators);
const LEN_INT_OPERATORS: OperatorChoice[] = INT_OPERATORS.filter((o) => LEN_ALLOWED_SET.has(o.key));
const BOOL_OPERATORS: OperatorChoice[] = [{ key: "bool", operator: "bool", negated: false, label: "equals", symbol: "bool" }];

export const TRANSFORM_OPTIONS: { value: TransformName; label: string; shortLabel: string; description: string }[] = [
  { value: "", label: "Original value", shortLabel: "Raw", description: "No transform" },
  { value: "lower", label: "lower()", shortLabel: "lower()", description: "Convert text to lowercase" },
  { value: "upper", label: "upper()", shortLabel: "upper()", description: "Convert text to uppercase" },
  { value: "len", label: "len()", shortLabel: "len()", description: "Character length (Int)" },
];

export interface ActionVariableGroup {
  group: string;
  items: { token: string; description: string }[];
}

type VarRow = [shell: string, tpl: string | null, desc: string, tplDesc?: string];

const TRIGGER_VAR_TABLES: Record<
  "sms" | "schedule" | "monitor" | "webhook",
  { group: string; rows: VarRow[] }
> = {
  sms: {
    group: "SMS",
    rows: [
      ["$SMS_SENDER", "{{sms.sender}}", "Sender number or ID"],
      ["$SMS_BODY", "{{sms.body}}", "Message text"],
      ["$SMS_SLOT", "{{sms.slot}}", "Receiving SIM slot (1 or 2)"],
      ["$SMS_SIM_NAME", "{{sms.sim_name}}", "Receiving SIM label"],
      ["$SMS_SENDER_TOA", null, "Sender address type (TOA)"],
      ["$SMS_TIMESTAMP", "{{sms.timestamp}}", "Received timestamp"],
      ["$SMS_ID", null, "Internal message ID"],
    ],
  },
  schedule: {
    group: "Schedule",
    rows: [
      ["$SCHEDULE_CRON", "{{schedule.cron}}", "Cron expression"],
      ["$SCHEDULE_FIRED_AT", "{{schedule.fired_at}}", "Trigger timestamp (RFC 3339)"],
    ],
  },
  monitor: {
    group: "Network Monitor",
    rows: [
      ["$MONITOR_RULE_ID", "{{monitor.rule_id}}", "Monitor rule ID"],
      ["$MONITOR_NAME", "{{monitor.name}}", "Monitor display name"],
      ["$MONITOR_STATUS", "{{monitor.status}}", "Current status (online/degraded/offline)"],
      ["$MONITOR_PREV_STATUS", "{{monitor.prev_status}}", "Previous status"],
      ["$MONITOR_REASON", "{{monitor.reason}}", "Aggregated failure/degraded reason"],
      ["$MONITOR_SLOT", "{{monitor.slot}}", "Monitored SIM slot (1/2/0)"],
      ["$MONITOR_INTERFACE", "{{monitor.interface}}", "Bound rmnet_data* interface"],
      ["$MONITOR_CONSECUTIVE_FAILURES", "{{monitor.consecutive_failures}}", "Consecutive failed rounds (resets on pass/degraded)", "Consecutive failed rounds"],
      ["$MONITOR_FAILED_COUNT", "{{monitor.failed_count}}", "Failed probes in round"],
      ["$MONITOR_PASSED_COUNT", "{{monitor.passed_count}}", "Passed probes in round"],
      ["$MONITOR_LATENCY_MS", "{{monitor.latency_ms}}", "Max observed latency (ms)", "Max latency (ms)"],
      ["$MONITOR_PACKET_LOSS_PCT", "{{monitor.packet_loss_pct}}", "Max observed packet loss (%)", "Max packet loss (%)"],
    ],
  },
  webhook: {
    group: "Inbound Webhook",
    rows: [
      ["$WEBHOOK_RULE_ID", null, "Inbound webhook rule ID"],
      ["$WEBHOOK_NAME", "{{webhook.name}}", "Inbound webhook name"],
      ["$WEBHOOK_METHOD", "{{webhook.method}}", "HTTP method"],
      ["$WEBHOOK_BODY", "{{webhook.body}}", "Request body"],
      ["$WEBHOOK_QUERY", "{{webhook.query}}", "Raw query string"],
      ["$WEBHOOK_CONTENT_TYPE", null, "Normalized Content-Type"],
    ],
  },
};

function contextVarKey(ctx: RuleContext): keyof typeof TRIGGER_VAR_TABLES {
  if (ctx.kind === "schedule") return "schedule";
  if (ctx.triggerSource === "inbound_sms") return "sms";
  if (ctx.triggerSource === "network_monitor") return "monitor";
  return "webhook";
}

export function getShellVariableGroups(ctx: RuleContext): ActionVariableGroup[] {
  const tbl = TRIGGER_VAR_TABLES[contextVarKey(ctx)];
  return [
    { group: tbl.group, items: tbl.rows.map(([token, , description]) => ({ token, description })) },
    {
      group: "Cellular & Captures",
      items: [
        { token: "$CELLULAR_ACTIVE_SLOT", description: "Active data SIM slot (1 or 2)" },
        { token: "$CELLULAR_RAT", description: "Current cellular network (RAT)" },
        { token: "$MATCH_0", description: "Regex full match ($MATCH_1..9 for groups)" },
      ],
    },
    {
      group: "Event Metadata",
      items: [
        { token: "$AUTOMATION_TRIGGER_TYPE", description: "Trigger source identifier" },
        { token: "$AUTOMATION_EVENT_JSON", description: "Full event payload as JSON" },
      ],
    },
  ];
}

export function getTemplateVariableGroups(ctx: RuleContext): ActionVariableGroup[] {
  const tbl = TRIGGER_VAR_TABLES[contextVarKey(ctx)];
  return [
    {
      group: tbl.group,
      items: tbl.rows
        .filter((row): row is [string, string, string, string?] => row[1] !== null)
        .map(([, token, desc, tplDesc]) => ({ token, description: tplDesc ?? desc })),
    },
    {
      group: "Cellular & Captures",
      items: [
        { token: "{{cellular.active_slot}}", description: "Active data SIM slot (1 or 2)" },
        { token: "{{cellular.rat}}", description: "Current cellular network (RAT)" },
        { token: "{{regex.1}}", description: "First regex capture group ({{regex.0}}..{{regex.9}})" },
      ],
    },
  ];
}

export function isProbeStatusField(fieldName: string): boolean {
  return /^on_(?:router|device)_request_status\.[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$/.test(fieldName);
}

export function isProbeBodyField(fieldName: string): boolean {
  return /^on_(?:router|device)_request_body\.[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$/.test(fieldName);
}

export function isDynamicWebhookHeaderField(fieldName: string): boolean {
  return fieldName.startsWith("webhook.header.");
}

export function isDynamicWebhookQueryField(fieldName: string): boolean {
  return fieldName.startsWith("webhook.query.");
}

function makeProbeFieldDef(
  executor: "router" | "device",
  kind: "status" | "body",
  ruleId: string,
  displayName?: string,
): RuleFieldDef {
  const isRouter = executor === "router";
  const prefix = isRouter ? "Router" : "Device";
  const category: FieldCategory = isRouter ? "Router HTTP Probe" : "Device HTTP Probe";
  const labelTarget = displayName ?? ruleId;

  if (kind === "status") {
    const spec = getDynamicFamilySpec("probe_status");
    return {
      name: `on_${executor}_request_status.${ruleId}`,
      label: `${prefix} Probe Status · ${labelTarget}`,
      category,
      type: spec.type as FieldValueType,
      placeholder: "HTTP status code",
      allowedOperators: [...spec.allowed_operators],
      noTransform: !spec.allow_transforms,
      defaultOperator: "eq",
      presets: PROBE_STATUS_PRESETS,
      tooltip: displayName
        ? `Sends "${displayName}" from ${isRouter ? "the Mudi 7 router" : "this dashboard host"} and returns its HTTP status (0 on timeout/error).`
        : undefined,
    };
  }

  const spec = getDynamicFamilySpec("probe_body");
  return {
    name: `on_${executor}_request_body.${ruleId}`,
    label: `${prefix} Probe Body · ${labelTarget}`,
    category,
    type: spec.type as FieldValueType,
    placeholder: "RE2 pattern…",
    allowedOperators: [...spec.allowed_operators],
    defaultOperator: "matches",
    noTransform: !spec.allow_transforms,
    probeBodyOnly: true,
    tooltip: displayName
      ? `Matches an RE2 regex against the first 64 KiB of the ${isRouter ? "router" : "host"} probe response for "${displayName}".`
      : undefined,
  };
}

function makeDynamicWebhookFieldDef(kind: "header" | "query", fieldName: string, sentinel = false): RuleFieldDef {
  const isHeader = kind === "header";
  const spec = getDynamicFamilySpec(isHeader ? "webhook.header.*" : "webhook.query.*");
  const key = fieldName.slice(isHeader ? "webhook.header.".length : "webhook.query.".length);
  const label = sentinel
    ? isHeader
      ? "HTTP Header (webhook.header.<name>)"
      : "Query Parameter (webhook.query.<param>)"
    : key && key !== "__custom__"
      ? `${isHeader ? "Header" : "Query Param"}: ${key}`
      : isHeader
        ? "HTTP Header"
        : "Query Parameter";
  return {
    name: fieldName,
    label,
    category: "Inbound Webhook",
    type: spec.type as FieldValueType,
    placeholder: isHeader ? "Header value" : "Query parameter value",
    allowedOperators: [...spec.allowed_operators],
    noTransform: !spec.allow_transforms,
    defaultOperator: "eq",
    tooltip: isHeader
      ? "Matches a header name with hyphens replaced by underscores. Auth and Cookie headers are stripped."
      : "Matches a URL query parameter by key name.",
  };
}

export function buildProbeFields(outboundWebhooks: OutboundWebhookView[]): RuleFieldDef[] {
  const result: RuleFieldDef[] = [];
  for (const w of outboundWebhooks) {
    result.push(
      makeProbeFieldDef("router", "status", w.rule_id, w.name),
      makeProbeFieldDef("router", "body", w.rule_id, w.name),
      makeProbeFieldDef("device", "status", w.rule_id, w.name),
      makeProbeFieldDef("device", "body", w.rule_id, w.name),
    );
  }
  return result;
}

function enrichStaticField(field: RuleFieldDef, sources?: FieldDynamicSources): RuleFieldDef {
  if (!sources) return field;
  let values: string[] | undefined;
  switch (field.name) {
    case "sms.sim_name":
      values = sources.simNames;
      break;
    case "webhook.rule_id":
      values = sources.inboundWebhooks?.map((iw) => iw.rule_id);
      break;
    case "webhook.name":
      values = sources.inboundWebhooks?.map((iw) => iw.name);
      break;
    case "monitor.rule_id":
      values = sources.monitors?.map((m) => m.rule_id);
      break;
    case "monitor.name":
      values = sources.monitors?.map((m) => m.name);
      break;
  }
  if (values && values.length > 0) {
    return { ...field, presets: values.map((v) => ({ label: v, value: v })) };
  }
  return field;
}

const CATEGORY_TRIGGER_MAP: Partial<Record<FieldCategory, { source: TriggerSource; label: string }>> = {
  SMS: { source: "inbound_sms", label: "Inbound SMS" },
  "Inbound Webhook": { source: "inbound_webhook", label: "Inbound Webhook" },
  "Network Monitor": { source: "network_monitor", label: "Network Monitor" },
};

export function getAvailableFieldsForContext(
  ctx: RuleContext,
  sources: OutboundWebhookView[] | FieldDynamicSources = [],
): RuleFieldDef[] {
  const normSources: FieldDynamicSources = Array.isArray(sources) ? { outboundWebhooks: sources } : sources;
  const outboundWebhooks = normSources.outboundWebhooks || [];

  const staticFields = RULE_FIELDS.filter((f) => {
    const req = CATEGORY_TRIGGER_MAP[f.category];
    return !req || (ctx.kind === "trigger" && ctx.triggerSource === req.source);
  }).map((f) => enrichStaticField(f, normSources));

  const dynamicWebhookFields: RuleFieldDef[] =
    ctx.kind === "trigger" && ctx.triggerSource === "inbound_webhook"
      ? [
          makeDynamicWebhookFieldDef("header", WEBHOOK_HEADER_CUSTOM_SENTINEL, true),
          makeDynamicWebhookFieldDef("query", WEBHOOK_QUERY_CUSTOM_SENTINEL, true),
        ]
      : [];

  return [...staticFields, ...dynamicWebhookFields, ...buildProbeFields(outboundWebhooks)];
}

export function getFieldDef(
  fieldName: string,
  sources: OutboundWebhookView[] | FieldDynamicSources = [],
): RuleFieldDef {
  const normSources: FieldDynamicSources = Array.isArray(sources) ? { outboundWebhooks: sources } : sources;
  const found = STATIC_FIELD_MAP.get(fieldName);
  if (found) return enrichStaticField(found, normSources);

  if (isDynamicWebhookHeaderField(fieldName)) return makeDynamicWebhookFieldDef("header", fieldName);
  if (isDynamicWebhookQueryField(fieldName)) return makeDynamicWebhookFieldDef("query", fieldName);

  const isStatus = isProbeStatusField(fieldName);
  if (isStatus || isProbeBodyField(fieldName)) {
    const executor: "router" | "device" = fieldName.startsWith("on_router_") ? "router" : "device";
    const ruleId = fieldName.slice(fieldName.indexOf(".") + 1);
    const matched = (normSources.outboundWebhooks || []).find((w) => w.rule_id === ruleId);
    return makeProbeFieldDef(executor, isStatus ? "status" : "body", ruleId, matched?.name);
  }

  return {
    name: fieldName,
    label: fieldName,
    category: "Cellular",
    type: "String",
    placeholder: "",
    allowedOperators: [],
    noTransform: true,
  };
}

export function getEffectiveLeafType(
  leaf: DNFLeaf,
  sources: OutboundWebhookView[] | FieldDynamicSources = [],
  fieldDef?: RuleFieldDef,
): FieldValueType {
  const def = fieldDef ?? getFieldDef(leaf.field, sources);
  return def.type === "String" && !def.noTransform && leaf.transform === "len" ? "Int" : def.type;
}

export function getLeafOperatorKey(
  leaf: DNFLeaf,
  sources: OutboundWebhookView[] | FieldDynamicSources = [],
  fieldDef?: RuleFieldDef,
): string {
  return getEffectiveLeafType(leaf, sources, fieldDef) === "Bool"
    ? "bool"
    : `${leaf.negated ? "!" : ""}${leaf.operator}`;
}

export function getBaseOperatorsForField(fieldDef: RuleFieldDef, transform?: string): OperatorChoice[] {
  if (fieldDef.type === "Bool") {
    return !transform && fieldDef.allowedOperators?.includes("bool") ? BOOL_OPERATORS : [];
  }
  if (transform) {
    if (fieldDef.type !== "String" || fieldDef.noTransform) return [];
    if (transform === "len") return LEN_INT_OPERATORS;
    if (transform !== "lower" && transform !== "upper") return [];
  }
  if (!fieldDef.allowedOperators || fieldDef.allowedOperators.length === 0) return [];
  const pool = fieldDef.type === "Int" ? INT_OPERATORS : STRING_OPERATORS;
  const allowed = new Set(fieldDef.allowedOperators);
  return pool.filter((o) => allowed.has(o.key));
}

const MAX_SAFE_VISUAL_BIGINT = BigInt("9007199254740991");
const MIN_SAFE_VISUAL_BIGINT = BigInt("-9007199254740991");

/**
 * Parses an exact integer string only when it fits within IEEE-754 safe integer bounds (±9007199254740991).
 */
export function parseSafeVisualInt(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) return null;
  try {
    const big = BigInt(trimmed);
    return big >= MIN_SAFE_VISUAL_BIGINT && big <= MAX_SAFE_VISUAL_BIGINT ? Number(big) : null;
  } catch {
    return null;
  }
}

export function getOperatorsForLeaf(
  leaf: DNFLeaf,
  sources: OutboundWebhookView[] | FieldDynamicSources = [],
  fieldDef?: RuleFieldDef,
): OperatorChoice[] {
  return getBaseOperatorsForField(fieldDef ?? getFieldDef(leaf.field, sources), leaf.transform);
}

export function getBoolLeafValue(leaf: DNFLeaf): boolean {
  return !leaf.negated;
}

export function changeLeafField(
  leaf: DNFLeaf,
  nextFieldName: string,
  sources: OutboundWebhookView[] | FieldDynamicSources = [],
): DNFLeaf {
  let resolvedName = nextFieldName;
  if (nextFieldName === WEBHOOK_HEADER_CUSTOM_SENTINEL) {
    resolvedName = isDynamicWebhookHeaderField(leaf.field) ? leaf.field : "webhook.header.x_event";
  } else if (nextFieldName === WEBHOOK_QUERY_CUSTOM_SENTINEL) {
    resolvedName = isDynamicWebhookQueryField(leaf.field) ? leaf.field : "webhook.query.action";
  }

  const nextField = getFieldDef(resolvedName, sources);
  const prevType = getEffectiveLeafType(leaf, sources);

  if (nextField.probeBodyOnly) {
    return {
      negated: leaf.operator === "matches" ? leaf.negated : false,
      field: nextField.name,
      operator: "matches",
      value: typeof leaf.value === "string" ? leaf.value : "",
    };
  }
  if (nextField.type === "Bool") {
    return { negated: false, field: nextField.name, operator: "bool" };
  }
  if (isProbeStatusField(nextField.name)) {
    return { negated: false, field: nextField.name, operator: "eq", value: 200 };
  }

  const nextTransform = nextField.type === "String" && !nextField.noTransform ? leaf.transform : undefined;
  const nextEffType: FieldValueType =
    nextField.type === "String" && nextTransform === "len" ? "Int" : nextField.type;
  const allowedOps = getBaseOperatorsForField(nextField, nextTransform);
  const prevOpKey = `${leaf.negated ? "!" : ""}${leaf.operator}`;
  const matchingOp = allowedOps.find((o) => o.key === prevOpKey);

  if (nextField.pickOnly && nextField.presets && nextField.presets.length > 0) {
    const chosenOp = matchingOp || allowedOps.find((o) => o.key === nextField.defaultOperator) || allowedOps[0];
    const presetVals = new Set(nextField.presets.map((p) => String(p.value)));
    if (chosenOp.operator === "in") {
      const existing = Array.isArray(leaf.value)
        ? (leaf.value as (string | number)[]).filter((v) => presetVals.has(String(v)))
        : [];
      return {
        negated: chosenOp.negated,
        field: nextField.name,
        operator: chosenOp.operator,
        value: existing.length > 0 ? existing : [nextField.presets[0].value],
      };
    }
    const kept =
      leaf.value !== undefined && leaf.value !== null && presetVals.has(String(leaf.value))
        ? nextField.presets.find((p) => String(p.value) === String(leaf.value))!.value
        : nextField.presets[0].value;
    return { negated: chosenOp.negated, field: nextField.name, operator: chosenOp.operator, value: kept };
  }

  if (prevType === nextEffType && matchingOp && !isProbeBodyField(leaf.field)) {
    return { ...leaf, field: nextField.name, transform: nextTransform };
  }

  const defaultChoice = allowedOps.find((o) => o.key === nextField.defaultOperator) || allowedOps[0];
  if (!defaultChoice) {
    return {
      negated: false,
      field: nextField.name,
      transform: nextTransform,
      operator: "eq",
      value: nextEffType === "Int" ? 0 : "",
    };
  }
  return {
    negated: defaultChoice.negated,
    field: nextField.name,
    transform: nextTransform,
    operator: defaultChoice.operator,
    value: defaultChoice.operator === "in" ? (nextEffType === "Int" ? [0] : []) : nextEffType === "Int" ? 0 : "",
  };
}

export function changeLeafTransform(
  leaf: DNFLeaf,
  nextTransform: TransformName,
  sources: OutboundWebhookView[] | FieldDynamicSources = [],
): DNFLeaf {
  const fieldDef = getFieldDef(leaf.field, sources);
  if (fieldDef.noTransform || isProbeBodyField(leaf.field)) {
    return { ...leaf, transform: undefined };
  }
  const prevType = getEffectiveLeafType(leaf, sources, fieldDef);
  const nextLeaf: DNFLeaf = { ...leaf, transform: nextTransform || undefined };
  const nextType = getEffectiveLeafType(nextLeaf, sources, fieldDef);
  const allowedOps = getBaseOperatorsForField(fieldDef, nextLeaf.transform);
  const curKey = `${leaf.negated ? "!" : ""}${leaf.operator}`;
  const matchingOp = allowedOps.find((o) => o.key === curKey);

  if (prevType === nextType && matchingOp) return nextLeaf;

  if (nextType === "Int") {
    const chosenOp = matchingOp || allowedOps.find((o) => o.key === "gt") || allowedOps[0];
    const safeInt = parseSafeVisualInt(String(leaf.value ?? ""));
    return {
      ...nextLeaf,
      negated: chosenOp ? chosenOp.negated : false,
      operator: chosenOp ? chosenOp.operator : "eq",
      value: safeInt !== null ? safeInt : 0,
    };
  }

  const chosenOp =
    matchingOp ||
    allowedOps.find((o) => o.key === fieldDef.defaultOperator) ||
    allowedOps.find((o) => o.key === "contains") ||
    allowedOps[0];
  if (!chosenOp) {
    return {
      ...nextLeaf,
      negated: false,
      operator: "eq",
      value: leaf.value === undefined || leaf.value === null ? "" : String(leaf.value),
    };
  }
  if (chosenOp.operator === "in") {
    const strs = Array.isArray(leaf.value) ? leaf.value.map((v) => String(v)) : [];
    return { ...nextLeaf, negated: chosenOp.negated, operator: "in", value: strs.length > 0 ? strs : [""] };
  }
  return {
    ...nextLeaf,
    negated: chosenOp.negated,
    operator: chosenOp.operator,
    value: leaf.value === undefined || leaf.value === null ? "" : String(leaf.value),
  };
}

export function changeLeafOperator(
  leaf: DNFLeaf,
  choice: OperatorChoice,
  sources: OutboundWebhookView[] | FieldDynamicSources = [],
): DNFLeaf {
  const fieldDef = getFieldDef(leaf.field, sources);
  const effType = getEffectiveLeafType(leaf, sources, fieldDef);
  if (effType === "Bool") {
    return { negated: !getBoolLeafValue(leaf), field: leaf.field, operator: "bool" };
  }

  const wasIn = leaf.operator === "in";
  const willBeIn = choice.operator === "in";
  const fallbackVal = fieldDef.presets?.[0]?.value ?? (effType === "Int" ? 0 : "");
  let nextValue = leaf.value;

  if (!wasIn && willBeIn) {
    if (effType === "Int") {
      const safeInt = parseSafeVisualInt(String(leaf.value ?? ""));
      nextValue = [safeInt !== null ? safeInt : typeof fallbackVal === "number" ? fallbackVal : 0];
    } else {
      const str = String(leaf.value ?? "").trim();
      nextValue = str ? [str] : fieldDef.pickOnly && fallbackVal !== "" ? [fallbackVal] : [];
    }
  } else if (wasIn && !willBeIn) {
    const arr = Array.isArray(leaf.value) ? leaf.value : [];
    if (effType === "Int") {
      const safeFirst = arr.length > 0 ? parseSafeVisualInt(String(arr[0] ?? "")) : null;
      nextValue = safeFirst !== null ? safeFirst : typeof fallbackVal === "number" ? fallbackVal : 0;
    } else {
      nextValue = arr.length > 0 ? String(arr[0]) : String(fallbackVal);
    }
  }

  return { ...leaf, operator: choice.operator, negated: choice.negated, value: nextValue };
}

export function makeDefaultLeafForInsert(ctx: RuleContext, referenceLeaf?: DNFLeaf): DNFLeaf {
  if (ctx.kind === "schedule") {
    return referenceLeaf?.field === "cellular.slot1.data_available"
      ? { negated: false, field: "cellular.slot2.registered", operator: "bool" }
      : { negated: false, field: "cellular.slot1.data_available", operator: "bool" };
  }
  if (ctx.triggerSource === "inbound_webhook") {
    return { negated: false, field: "webhook.body", operator: "contains", value: "" };
  }
  if (ctx.triggerSource === "network_monitor") {
    return referenceLeaf?.field === "monitor.status"
      ? { negated: false, field: "monitor.slot", operator: "eq", value: 1 }
      : { negated: false, field: "monitor.status", operator: "eq", value: "offline" };
  }
  if (referenceLeaf?.field === "sms.body") {
    return { negated: false, field: "sms.sender", operator: "eq", value: "" };
  }
  return { negated: false, field: "sms.body", operator: "contains", value: "" };
}

export interface ReferencedProbe {
  executor: "router" | "device";
  ruleId: string;
  key: string;
}

export function extractReferencedProbes(expr: string): ReferencedProbe[] {
  const seen = new Set<string>();
  const out: ReferencedProbe[] = [];
  const re = /\bon_(router|device)_request_(?:status|body)\.([a-z0-9](?:[a-z0-9_]*[a-z0-9])?)\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(expr)) !== null) {
    const executor = m[1] as "router" | "device";
    const ruleId = m[2];
    const key = `${executor}:${ruleId}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push({ executor, ruleId, key });
    }
  }
  return out;
}

export interface HighlightToken {
  type: "keyword" | "operator" | "field" | "func" | "string" | "number" | "punct" | "plain";
  text: string;
}

const KEYWORDS = new Set(["and", "or", "not", "true", "false"]);
const OPERATORS = new Set([
  "eq", "ne", "lt", "le", "gt", "ge", "contains", "starts_with", "ends_with", "matches", "in",
]);
const FUNCS = new Set(["lower", "upper", "len"]);
const FIELD_PREFIX_RE =
  /^(?:sms|cellular|webhook|monitor|on_router_request_status|on_router_request_body|on_device_request_status|on_device_request_body)\./;

export function tokenizeExpression(expr: string): HighlightToken[] {
  const tokens: HighlightToken[] = [];
  const pattern =
    /r#"[\s\S]*?"#|"(?:\\.|[^"\\])*"|\b(?:sms|cellular|webhook|monitor|on_router_request_status|on_router_request_body|on_device_request_status|on_device_request_body)\.[A-Za-z0-9_.]+\b|\b[a-z_]+\b(?=\s*\()|\b\d+\b|&&|\|\||==|!=|<=|>=|[<>!(){},]|\b[A-Za-z_][A-Za-z0-9_]*\b|\s+|./g;

  let match: RegExpExecArray | null;
  while ((match = pattern.exec(expr)) !== null) {
    const text = match[0];
    let type: HighlightToken["type"] = "plain";
    if (text.startsWith('"') || text.startsWith('r#"')) type = "string";
    else if (FIELD_PREFIX_RE.test(text)) type = "field";
    else if (/^\d+$/.test(text)) type = "number";
    else if (KEYWORDS.has(text)) type = "keyword";
    else if (OPERATORS.has(text) || /^(?:&&|\|\||==|!=|<=|>=|[<>!])$/.test(text)) type = "operator";
    else if (FUNCS.has(text)) type = "func";
    else if (/^[(){},]$/.test(text)) type = "punct";
    tokens.push({ type, text });
  }
  return tokens;
}

export function utf8ByteOffsetToUtf16Index(text: string, byteOffset: number): number {
  if (byteOffset <= 0) return 0;
  let bytes = 0;
  for (let i = 0; i < text.length; ) {
    if (bytes >= byteOffset) return i;
    const cp = text.codePointAt(i)!;
    const utf8Len = cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4;
    if (bytes + utf8Len > byteOffset) return i;
    bytes += utf8Len;
    i += cp > 0xffff ? 2 : 1;
  }
  return text.length;
}

export type RawCursorOperandResult =
  | { status: "none" }
  | { status: "invalid"; label: string; reason: string }
  | { status: "valid"; label: string; valueType: FieldValueType; allowedOperators: string[] };

const VALID_RULE_ID_RE = /^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$/;
const VALID_DYNAMIC_KEY_RE = /^[A-Za-z0-9_]+$/;
const VALID_TRANSFORMS = new Set(["lower", "upper", "len"]);
const RAW_NON_FN_KEYWORDS = new Set([...KEYWORDS, ...OPERATORS]);

function maskStringLiteralsBeforeCursor(input: string): string | null {
  let out = "";
  let i = 0;
  const n = input.length;
  while (i < n) {
    const ch = input[i];
    if (ch === "r" && i + 1 < n && (input[i + 1] === '"' || input[i + 1] === "#")) {
      let j = i + 1;
      let hashes = 0;
      while (j < n && input[j] === "#") {
        hashes++;
        j++;
      }
      if (j < n && input[j] === '"') {
        const closing = '"' + "#".repeat(hashes);
        const endIdx = input.indexOf(closing, j + 1);
        if (endIdx < 0) return null;
        out += " __STR__ ";
        i = endIdx + closing.length;
        continue;
      }
    }
    if (ch === '"') {
      i++;
      let closed = false;
      while (i < n) {
        if (input[i] === "\\") {
          i += 2;
          continue;
        }
        if (input[i] === '"') {
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) return null;
      out += " __STR__ ";
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function findMatchingOpenParen(s: string): number {
  let depth = 0;
  for (let i = s.length - 1; i >= 0; i--) {
    if (s[i] === ")") depth++;
    else if (s[i] === "(" && --depth === 0) return i;
  }
  return -1;
}

interface ParsedTrailingOperand {
  fnChain: string[];
  fieldName: string;
  label: string;
}

function parseExactOperand(raw: string): ParsedTrailingOperand | null {
  const s = raw.trim();
  if (!s) return null;

  if (s.endsWith(")")) {
    const openIdx = findMatchingOpenParen(s);
    if (openIdx < 0) return null;
    if (openIdx === 0) return parseExactOperand(s.slice(1, -1));

    const prefix = s.slice(0, openIdx).trimEnd();
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(prefix) && !RAW_NON_FN_KEYWORDS.has(prefix)) {
      const inner = parseExactOperand(s.slice(openIdx + 1, -1));
      if (!inner) return null;
      return { fnChain: [prefix, ...inner.fnChain], fieldName: inner.fieldName, label: `${prefix}(${inner.label})` };
    }
    return null;
  }

  return /^[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z0-9_.]+$/.test(s) ? { fnChain: [], fieldName: s, label: s } : null;
}

function extractTrailingOperandText(masked: string): string | null {
  const s = masked.trimEnd();
  if (!s) return null;

  if (s.endsWith(")")) {
    const openIdx = findMatchingOpenParen(s);
    if (openIdx < 0) return null;

    let startIdx = openIdx;
    let fnScan = openIdx;
    while (fnScan > 0 && /\s/.test(s[fnScan - 1])) fnScan--;
    let identStart = fnScan;
    while (identStart > 0 && /[A-Za-z0-9_]/.test(s[identStart - 1])) identStart--;
    const candIdent = s.slice(identStart, fnScan);
    if (candIdent && /^[A-Za-z_][A-Za-z0-9_]*$/.test(candIdent) && !RAW_NON_FN_KEYWORDS.has(candIdent)) {
      if (identStart > 0 && !/[\s(!&|=<>},]/.test(s[identStart - 1])) return null;
      startIdx = identStart;
    } else if (!candIdent && fnScan > 0 && !/[\s(!&|=<>},]/.test(s[fnScan - 1])) {
      return null;
    }
    return s.slice(startIdx);
  }

  const m = s.match(/(?:^|[\s(!&|=<>},])([A-Za-z_][A-Za-z0-9_]*\.[A-Za-z0-9_.]+)$/);
  return m ? m[1] : null;
}

function unavailableFieldReason(fieldName: string, ctx: RuleContext, requiredLabel: string): string {
  return ctx.kind === "schedule"
    ? `${fieldName} is unavailable in scheduled rules`
    : `${fieldName} is only available in ${requiredLabel} rules`;
}

function resolveFieldInContext(
  fieldName: string,
  ctx: RuleContext,
  sources?: OutboundWebhookView[] | FieldDynamicSources,
): { def: RuleFieldDef } | { reason: string } {
  const normSources: FieldDynamicSources = Array.isArray(sources) ? { outboundWebhooks: sources } : sources || {};
  const outboundWebhooks = normSources.outboundWebhooks || [];
  const staticDef = STATIC_FIELD_MAP.get(fieldName);

  if (staticDef) {
    const req = CATEGORY_TRIGGER_MAP[staticDef.category];
    if (req && !(ctx.kind === "trigger" && ctx.triggerSource === req.source)) {
      return { reason: unavailableFieldReason(fieldName, ctx, req.label) };
    }
    return { def: enrichStaticField(staticDef, normSources) };
  }

  if (isDynamicWebhookHeaderField(fieldName) || isDynamicWebhookQueryField(fieldName)) {
    if (!(ctx.kind === "trigger" && ctx.triggerSource === "inbound_webhook")) {
      return { reason: unavailableFieldReason(fieldName, ctx, "Inbound Webhook") };
    }
    const isHeader = isDynamicWebhookHeaderField(fieldName);
    const key = fieldName.slice(isHeader ? "webhook.header.".length : "webhook.query.".length);
    if (!VALID_DYNAMIC_KEY_RE.test(key)) {
      return { reason: `Invalid webhook ${isHeader ? "header" : "query parameter"} name "${key}"` };
    }
    if (isHeader && RESERVED_HEADER_KEYS.has(key.toLowerCase())) {
      return { reason: `Header "${key.toLowerCase()}" is forbidden in rule expressions for security` };
    }
    return { def: getFieldDef(fieldName, normSources) };
  }

  if (isProbeStatusField(fieldName) || isProbeBodyField(fieldName)) {
    const ruleId = fieldName.slice(fieldName.indexOf(".") + 1);
    if (!ruleId || ruleId.length > 64 || !VALID_RULE_ID_RE.test(ruleId)) {
      return { reason: `Invalid outbound webhook rule_id "${ruleId}"` };
    }
    if (!outboundWebhooks.some((w) => w.rule_id === ruleId)) {
      return { reason: `Unknown outbound webhook rule_id "${ruleId}"` };
    }
    return { def: getFieldDef(fieldName, normSources) };
  }

  return { reason: `Unknown or unavailable field "${fieldName}"` };
}

export function resolveRawCursorOperand(
  beforeCursor: string,
  ctx: RuleContext,
  sources?: OutboundWebhookView[] | FieldDynamicSources,
): RawCursorOperandResult {
  const masked = maskStringLiteralsBeforeCursor(beforeCursor);
  if (masked === null) return { status: "none" };
  const tail = extractTrailingOperandText(masked);
  if (!tail) return { status: "none" };
  const parsed = parseExactOperand(tail);
  if (!parsed) return { status: "none" };

  const resolved = resolveFieldInContext(parsed.fieldName, ctx, sources);
  if ("reason" in resolved) return { status: "invalid", label: parsed.label, reason: resolved.reason };
  const fieldDef = resolved.def;

  if (parsed.fnChain.length > 0) {
    for (let i = parsed.fnChain.length - 1; i >= 0; i--) {
      const fn = parsed.fnChain[i];
      if (!VALID_TRANSFORMS.has(fn)) {
        return { status: "invalid", label: parsed.label, reason: `Unknown function ${fn}()` };
      }
      if (fieldDef.type !== "String" || fieldDef.noTransform) {
        return { status: "invalid", label: parsed.label, reason: `Function ${fn}() is not allowed on ${parsed.fieldName}` };
      }
      if (i < parsed.fnChain.length - 1 && parsed.fnChain[i + 1] === "len") {
        return { status: "invalid", label: parsed.label, reason: `Function ${fn}() requires a String argument, got Int from len()` };
      }
    }
    const outerFn = parsed.fnChain[0];
    if (outerFn === "len") {
      return {
        status: "valid",
        label: parsed.label,
        valueType: "Int",
        allowedOperators: [...ruleFieldConstraints.len_operators],
      };
    }
    return {
      status: "valid",
      label: parsed.label,
      valueType: "String",
      allowedOperators: getBaseOperatorsForField(fieldDef, outerFn).map((o) => o.key),
    };
  }

  if (fieldDef.type === "Bool") {
    return { status: "valid", label: parsed.label, valueType: "Bool", allowedOperators: [] };
  }

  return {
    status: "valid",
    label: parsed.label,
    valueType: fieldDef.type,
    allowedOperators: getBaseOperatorsForField(fieldDef).map((o) => o.key),
  };
}

export function getAllowedRawOperatorsForContext(
  ctx: RuleContext,
  sources?: OutboundWebhookView[] | FieldDynamicSources,
): Set<string> {
  const fields = getAvailableFieldsForContext(ctx, sources);
  const allowed = new Set<string>();
  let hasTransformableString = false;

  for (const f of fields) {
    if (f.type === "String" && !f.noTransform) hasTransformableString = true;
    for (const op of f.allowedOperators || []) {
      if (op !== "bool") allowed.add(op);
    }
  }
  if (hasTransformableString) {
    for (const op of ruleFieldConstraints.len_operators) allowed.add(op);
  }
  return allowed;
}
