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
  type: "exec_shell" | "send_sms" | "switch_sim" | "webhook";
  recipient?: string;
  slot_mode?: string;
  template?: string;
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
  /** When true, value is selected solely via Quick Pick buttons (no text/number input). */
  pickOnly?: boolean;
  /** Restrict visual-builder operator choices to these operator keys. */
  allowedOperators?: string[];
  /** Default operator key when switching to this field. */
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
export const MUDI7_TOA_PRESETS: FieldPreset[] = [
  {
    label: "International (91)",
    value: "91 international, ISDN/telephone",
    title: "91 international, ISDN/telephone",
  },
  {
    label: "Alphanumeric (D0)",
    value: "D0 alphanumeric, unknown",
    title: "D0 alphanumeric, unknown",
  },
  {
    label: "National (A1)",
    value: "A1 national, ISDN/telephone",
    title: "A1 national, ISDN/telephone",
  },
  {
    label: "Unknown / Short Code (81)",
    value: "81 unknown, ISDN/telephone",
    title: "81 unknown, ISDN/telephone",
  },
  {
    label: "Unknown (80)",
    value: "80 unknown, unknown",
    title: "80 unknown, unknown",
  },
  {
    label: "Network Specific (B1)",
    value: "B1 network specific, ISDN/telephone",
    title: "B1 network specific, ISDN/telephone",
  },
  {
    label: "Subscriber (C1)",
    value: "C1 subsciber, ISDN/telephone",
    title: "C1 subsciber, ISDN/telephone",
  },
  {
    label: "Abbreviated (E1)",
    value: "E1 abbreviated, ISDN/telephone",
    title: "E1 abbreviated, ISDN/telephone",
  },
];

const STATIC_FIELD_ORDER: readonly StaticFieldName[] = [
  "sms.body",
  "sms.sender",
  "sms.sender.toa",
  "sms.slot",
  "sms.sim_name",
  "sms.length",
  "webhook.rule_id",
  "webhook.name",
  "webhook.method",
  "webhook.body",
  "webhook.query",
  "webhook.content_type",
  "monitor.rule_id",
  "monitor.name",
  "monitor.status",
  "monitor.prev_status",
  "monitor.reason",
  "monitor.slot",
  "monitor.interface",
  "monitor.consecutive_failures",
  "monitor.failed_count",
  "monitor.passed_count",
  "monitor.latency_ms",
  "monitor.packet_loss_pct",
  "cellular.active_slot",
  "cellular.failover_enabled",
  "cellular.rat",
  "cellular.slot1.sim_available",
  "cellular.slot2.sim_available",
  "cellular.esim.available",
  "cellular.slot1.registered",
  "cellular.slot2.registered",
  "cellular.slot1.data_available",
  "cellular.slot2.data_available",
];

const STATIC_FIELD_UI_META: Record<StaticFieldName, StaticFieldUIMeta> = {
  "sms.body": {
    label: "SMS Body",
    category: "SMS",
    placeholder: "Enter message text",
    defaultOperator: "contains",
  },
  "sms.sender": {
    label: "SMS Sender",
    category: "SMS",
    placeholder: "Enter sender number or ID",
    defaultOperator: "eq",
  },
  "sms.sender.toa": {
    label: "Sender Type (TOA)",
    category: "SMS",
    placeholder: "Select or enter TOA value",
    openPresets: MUDI7_TOA_PRESETS,
    defaultOperator: "eq",
    tooltip: "Sender Type of Address from Mudi 7 smstools3 (From_TOA header).",
  },
  "sms.slot": {
    label: "Incoming SIM Slot",
    category: "SMS",
    placeholder: "",
    defaultOperator: "eq",
    enumLabels: { "1": "SIM 1", "2": "SIM 2" },
  },
  "sms.sim_name": {
    label: "Incoming SIM Name",
    category: "SMS",
    placeholder: "Enter SIM label",
    defaultOperator: "eq",
  },
  "sms.length": {
    label: "SMS Length",
    category: "SMS",
    placeholder: "Character count",
    defaultOperator: "gt",
  },
  "webhook.rule_id": {
    label: "Webhook Rule ID",
    category: "Inbound Webhook",
    placeholder: "Enter webhook rule ID",
    defaultOperator: "eq",
  },
  "webhook.name": {
    label: "Webhook Name",
    category: "Inbound Webhook",
    placeholder: "Enter webhook name",
    defaultOperator: "eq",
  },
  "webhook.method": {
    label: "HTTP Method",
    category: "Inbound Webhook",
    placeholder: "",
    defaultOperator: "eq",
  },
  "webhook.body": {
    label: "Request Body",
    category: "Inbound Webhook",
    placeholder: "Enter payload text",
    defaultOperator: "contains",
  },
  "webhook.query": {
    label: "Raw Query String",
    category: "Inbound Webhook",
    placeholder: "Enter raw query string",
    defaultOperator: "contains",
  },
  "webhook.content_type": {
    label: "Content-Type",
    category: "Inbound Webhook",
    placeholder: "Enter MIME media type",
    openPresets: [
      { label: "application/json", value: "application/json" },
      { label: "text/plain", value: "text/plain" },
      { label: "application/x-www-form-urlencoded", value: "application/x-www-form-urlencoded" },
      { label: "multipart/form-data", value: "multipart/form-data" },
    ],
    defaultOperator: "eq",
    tooltip: "Lowercased MIME type with charset parameters stripped.",
  },
  "cellular.active_slot": {
    label: "Active Data SIM Slot",
    category: "Cellular",
    placeholder: "",
    defaultOperator: "eq",
    enumLabels: { "1": "SIM 1", "2": "SIM 2" },
  },
  "cellular.failover_enabled": {
    label: "SIM Failover Enabled",
    category: "Cellular",
    placeholder: "",
  },
  "cellular.rat": {
    label: "Cellular Network (RAT)",
    category: "Cellular",
    placeholder: "",
    defaultOperator: "eq",
    tooltip: "Active radio technology reported by the Mudi 7 modem.",
  },
  "cellular.slot1.sim_available": {
    label: "Slot 1 SIM Detected",
    category: "Cellular",
    placeholder: "",
    tooltip: "True when a SIM card is inserted in Slot 1.",
  },
  "cellular.slot2.sim_available": {
    label: "Slot 2 SIM Detected",
    category: "Cellular",
    placeholder: "",
    tooltip: "True when Slot 2 has a physical SIM or an installed eSIM profile.",
  },
  "cellular.esim.available": {
    label: "Built-In eSIM Available",
    category: "Cellular",
    placeholder: "",
    tooltip: "True when Slot 2 is in eSIM mode with at least one installed profile.",
  },
  "cellular.slot1.registered": {
    label: "Slot 1 Network Registered",
    category: "Cellular",
    placeholder: "",
    tooltip: "Slot 1 is registered on a cellular network (does not test internet access).",
  },
  "cellular.slot2.registered": {
    label: "Slot 2 Network Registered",
    category: "Cellular",
    placeholder: "",
    tooltip: "Slot 2 is registered on a cellular network (does not test internet access).",
  },
  "cellular.slot1.data_available": {
    label: "Slot 1 Data Bearer Ready",
    category: "Cellular",
    placeholder: "",
    tooltip: "Slot 1 is the active data slot with an IP address. Pair with an HTTP probe to test internet access.",
  },
  "cellular.slot2.data_available": {
    label: "Slot 2 Data Bearer Ready",
    category: "Cellular",
    placeholder: "",
    tooltip: "Slot 2 is the active data slot with an IP address. Pair with an HTTP probe to test internet access.",
  },
  "monitor.rule_id": {
    label: "Monitor Rule ID",
    category: "Network Monitor",
    placeholder: "wan_health",
    defaultOperator: "eq",
  },
  "monitor.name": {
    label: "Monitor Name",
    category: "Network Monitor",
    placeholder: "WAN Health",
    defaultOperator: "eq",
  },
  "monitor.status": {
    label: "Monitor Status",
    category: "Network Monitor",
    placeholder: "offline",
    defaultOperator: "eq",
    enumLabels: {
      online: "Online",
      degraded: "Degraded",
      offline: "Offline",
    },
  },
  "monitor.prev_status": {
    label: "Previous Monitor Status",
    category: "Network Monitor",
    placeholder: "online",
    defaultOperator: "eq",
    enumLabels: {
      unknown: "Unknown",
      online: "Online",
      degraded: "Degraded",
      offline: "Offline",
    },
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
    enumLabels: {
      "1": "Slot 1",
      "2": "Slot 2",
    },
  },
  "monitor.interface": {
    label: "Monitor Network Interface",
    category: "Network Monitor",
    placeholder: "rmnet_data0",
    defaultOperator: "eq",
    tooltip: "Dynamic rmnet_data* cellular interface, or empty string for router_default.",
  },
  "monitor.consecutive_failures": {
    label: "Consecutive Failures",
    category: "Network Monitor",
    placeholder: "3",
    defaultOperator: "ge",
  },
  "monitor.failed_count": {
    label: "Failed Probe Count",
    category: "Network Monitor",
    placeholder: "1",
    defaultOperator: "ge",
  },
  "monitor.passed_count": {
    label: "Passed Probe Count",
    category: "Network Monitor",
    placeholder: "1",
    defaultOperator: "eq",
  },
  "monitor.latency_ms": {
    label: "Probe Latency (ms)",
    category: "Network Monitor",
    placeholder: "800",
    defaultOperator: "gt",
  },
  "monitor.packet_loss_pct": {
    label: "Packet Loss (%)",
    category: "Network Monitor",
    placeholder: "50",
    defaultOperator: "ge",
  },
};

function buildStaticFieldDef(name: StaticFieldName): RuleFieldDef {
  const spec = ruleFieldConstraints.static_fields[name] as ConstraintSpec;
  const meta = STATIC_FIELD_UI_META[name];
  const hasIntEnum = Array.isArray(spec.allowed_int_values) && spec.allowed_int_values.length > 0;
  const hasStrEnum = Array.isArray(spec.allowed_string_values) && spec.allowed_string_values.length > 0;
  const presets: FieldPreset[] | undefined = hasIntEnum
    ? spec.allowed_int_values!.map((v) => ({
        label: meta.enumLabels?.[String(v)] ?? String(v),
        value: v,
      }))
    : hasStrEnum
      ? spec.allowed_string_values!.map((v) => ({
          label: meta.enumLabels?.[v] ?? v,
          value: v,
        }))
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

const ALL_STATIC_FIELD_NAMES = Object.keys(STATIC_FIELD_UI_META) as StaticFieldName[];
const ORDERED_STATIC_FIELDS: StaticFieldName[] = [
  ...STATIC_FIELD_ORDER,
  ...ALL_STATIC_FIELD_NAMES.filter((k) => !STATIC_FIELD_ORDER.includes(k)),
];
export const RULE_FIELDS: RuleFieldDef[] = ORDERED_STATIC_FIELDS.map(buildStaticFieldDef);
const STATIC_FIELD_MAP = new Map<string, RuleFieldDef>(RULE_FIELDS.map((f) => [f.name, f]));

export const DEFAULT_DNF: DNFModel = {
  groups: [{ leaves: [{ negated: false, field: "sms.slot", operator: "eq", value: 1 }] }],
};

export function makeDefaultDNFForContext(ctx: RuleContext): DNFModel {
  if (ctx.kind === "schedule") {
    return {
      groups: [{ leaves: [{ negated: false, field: "cellular.slot1.data_available", operator: "bool" }] }],
    };
  }
  if (ctx.triggerSource === "inbound_webhook") {
    return {
      groups: [{ leaves: [{ negated: false, field: "webhook.method", operator: "eq", value: "POST" }] }],
    };
  }
  if (ctx.triggerSource === "network_monitor") {
    return {
      groups: [{ leaves: [{ negated: false, field: "monitor.status", operator: "eq", value: "offline" }] }],
    };
  }
  return structuredClone(DEFAULT_DNF);
}

export function makeDefaultExpressionForContext(ctx: RuleContext): string {
  if (ctx.kind === "schedule") {
    return "cellular.slot1.data_available";
  }
  if (ctx.triggerSource === "inbound_webhook") {
    return 'webhook.method eq "POST"';
  }
  if (ctx.triggerSource === "network_monitor") {
    return 'monitor.status eq "offline"';
  }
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

const BOOL_OPERATORS: OperatorChoice[] = [
  { key: "bool", operator: "bool", negated: false, label: "equals", symbol: "bool" },
];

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

export function getShellVariableGroups(ctx: RuleContext): ActionVariableGroup[] {
  const isInboundSMS = ctx.kind === "trigger" && ctx.triggerSource === "inbound_sms";
  const isSchedule = ctx.kind === "schedule";

  const triggerGroup: ActionVariableGroup = isInboundSMS
    ? {
        group: "SMS",
        items: [
          { token: "$SMS_SENDER", description: "Sender number or ID" },
          { token: "$SMS_BODY", description: "Message text" },
          { token: "$SMS_SLOT", description: "Receiving SIM slot (1 or 2)" },
          { token: "$SMS_SIM_NAME", description: "Receiving SIM label" },
          { token: "$SMS_SENDER_TOA", description: "Sender address type (TOA)" },
          { token: "$SMS_TIMESTAMP", description: "Received timestamp" },
          { token: "$SMS_ID", description: "Internal message ID" },
        ],
      }
    : isSchedule
      ? {
          group: "Schedule",
          items: [
            { token: "$SCHEDULE_CRON", description: "Cron expression" },
            { token: "$SCHEDULE_FIRED_AT", description: "Trigger timestamp (RFC 3339)" },
          ],
        }
      : ctx.kind === "trigger" && ctx.triggerSource === "network_monitor"
        ? {
            group: "Network Monitor",
            items: [
              { token: "$MONITOR_RULE_ID", description: "Monitor rule ID" },
              { token: "$MONITOR_NAME", description: "Monitor display name" },
              { token: "$MONITOR_STATUS", description: "Current status (online/degraded/offline)" },
              { token: "$MONITOR_PREV_STATUS", description: "Previous status" },
              { token: "$MONITOR_REASON", description: "Aggregated failure/degraded reason" },
              { token: "$MONITOR_SLOT", description: "Monitored SIM slot (1/2/0)" },
              { token: "$MONITOR_INTERFACE", description: "Bound rmnet_data* interface" },
              { token: "$MONITOR_CONSECUTIVE_FAILURES", description: "Consecutive failed rounds (resets on pass/degraded)" },
              { token: "$MONITOR_FAILED_COUNT", description: "Failed probes in round" },
              { token: "$MONITOR_PASSED_COUNT", description: "Passed probes in round" },
              { token: "$MONITOR_LATENCY_MS", description: "Max observed latency (ms)" },
              { token: "$MONITOR_PACKET_LOSS_PCT", description: "Max observed packet loss (%)" },
            ],
          }
        : {
          group: "Inbound Webhook",
          items: [
            { token: "$WEBHOOK_RULE_ID", description: "Inbound webhook rule ID" },
            { token: "$WEBHOOK_NAME", description: "Inbound webhook name" },
            { token: "$WEBHOOK_METHOD", description: "HTTP method" },
            { token: "$WEBHOOK_BODY", description: "Request body" },
            { token: "$WEBHOOK_QUERY", description: "Raw query string" },
            { token: "$WEBHOOK_CONTENT_TYPE", description: "Normalized Content-Type" },
          ],
        };

  return [
    triggerGroup,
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
  const isInboundSMS = ctx.kind === "trigger" && ctx.triggerSource === "inbound_sms";
  const isSchedule = ctx.kind === "schedule";

  const triggerGroup: ActionVariableGroup = isInboundSMS
    ? {
        group: "SMS",
        items: [
          { token: "{{sms.sender}}", description: "Sender number or ID" },
          { token: "{{sms.body}}", description: "Message text" },
          { token: "{{sms.slot}}", description: "Receiving SIM slot (1 or 2)" },
          { token: "{{sms.sim_name}}", description: "Receiving SIM label" },
          { token: "{{sms.timestamp}}", description: "Received timestamp" },
        ],
      }
    : isSchedule
      ? {
          group: "Schedule",
          items: [
            { token: "{{schedule.cron}}", description: "Cron expression" },
            { token: "{{schedule.fired_at}}", description: "Trigger timestamp (RFC 3339)" },
          ],
        }
      : ctx.kind === "trigger" && ctx.triggerSource === "network_monitor"
        ? {
            group: "Network Monitor",
            items: [
              { token: "{{monitor.rule_id}}", description: "Monitor rule ID" },
              { token: "{{monitor.name}}", description: "Monitor display name" },
              { token: "{{monitor.status}}", description: "Current status (online/degraded/offline)" },
              { token: "{{monitor.prev_status}}", description: "Previous status" },
              { token: "{{monitor.reason}}", description: "Aggregated failure/degraded reason" },
              { token: "{{monitor.slot}}", description: "Monitored SIM slot (1/2/0)" },
              { token: "{{monitor.interface}}", description: "Bound rmnet_data* interface" },
              { token: "{{monitor.consecutive_failures}}", description: "Consecutive failed rounds" },
              { token: "{{monitor.failed_count}}", description: "Failed probes in round" },
              { token: "{{monitor.passed_count}}", description: "Passed probes in round" },
              { token: "{{monitor.latency_ms}}", description: "Max latency (ms)" },
              { token: "{{monitor.packet_loss_pct}}", description: "Max packet loss (%)" },
            ],
          }
        : {
          group: "Inbound Webhook",
          items: [
            { token: "{{webhook.name}}", description: "Inbound webhook name" },
            { token: "{{webhook.method}}", description: "HTTP method" },
            { token: "{{webhook.body}}", description: "Request body" },
            { token: "{{webhook.query}}", description: "Raw query string" },
          ],
        };

  return [
    triggerGroup,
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

export function buildProbeFields(outboundWebhooks: OutboundWebhookView[]): RuleFieldDef[] {
  const probeStatusSpec = getDynamicFamilySpec("probe_status");
  const probeBodySpec = getDynamicFamilySpec("probe_body");
  const result: RuleFieldDef[] = [];
  for (const w of outboundWebhooks) {
    result.push({
      name: `on_router_request_status.${w.rule_id}`,
      label: `Router Probe Status · ${w.name}`,
      category: "Router HTTP Probe",
      type: probeStatusSpec.type as FieldValueType,
      placeholder: "HTTP status code",
      allowedOperators: [...probeStatusSpec.allowed_operators],
      noTransform: !probeStatusSpec.allow_transforms,
      defaultOperator: "eq",
      presets: [
        { label: "200 OK", value: 200 },
        { label: "204 No Content", value: 204 },
        { label: "0 (Timeout/Err)", value: 0 },
      ],
      tooltip: `Sends "${w.name}" from the Mudi 7 router and returns its HTTP status (0 on timeout/error).`,
    });
    result.push({
      name: `on_router_request_body.${w.rule_id}`,
      label: `Router Probe Body · ${w.name}`,
      category: "Router HTTP Probe",
      type: probeBodySpec.type as FieldValueType,
      placeholder: "RE2 pattern…",
      allowedOperators: [...probeBodySpec.allowed_operators],
      defaultOperator: "matches",
      noTransform: !probeBodySpec.allow_transforms,
      probeBodyOnly: true,
      tooltip: `Matches an RE2 regex against the first 64 KiB of the router probe response for "${w.name}".`,
    });
    result.push({
      name: `on_device_request_status.${w.rule_id}`,
      label: `Device Probe Status · ${w.name}`,
      category: "Device HTTP Probe",
      type: probeStatusSpec.type as FieldValueType,
      placeholder: "HTTP status code",
      allowedOperators: [...probeStatusSpec.allowed_operators],
      noTransform: !probeStatusSpec.allow_transforms,
      defaultOperator: "eq",
      presets: [
        { label: "200 OK", value: 200 },
        { label: "204 No Content", value: 204 },
        { label: "0 (Timeout/Err)", value: 0 },
      ],
      tooltip: `Sends "${w.name}" from this dashboard host and returns its HTTP status (0 on timeout/error).`,
    });
    result.push({
      name: `on_device_request_body.${w.rule_id}`,
      label: `Device Probe Body · ${w.name}`,
      category: "Device HTTP Probe",
      type: probeBodySpec.type as FieldValueType,
      placeholder: "RE2 pattern…",
      allowedOperators: [...probeBodySpec.allowed_operators],
      defaultOperator: "matches",
      noTransform: !probeBodySpec.allow_transforms,
      probeBodyOnly: true,
      tooltip: `Matches an RE2 regex against the first 64 KiB of the host probe response for "${w.name}".`,
    });
  }
  return result;
}

function enrichStaticField(field: RuleFieldDef, sources?: FieldDynamicSources): RuleFieldDef {
  if (!sources) return field;
  if (field.name === "sms.sim_name" && sources.simNames && sources.simNames.length > 0) {
    return {
      ...field,
      presets: sources.simNames.map((n) => ({ label: n, value: n })),
    };
  }
  if (field.name === "webhook.rule_id" && sources.inboundWebhooks && sources.inboundWebhooks.length > 0) {
    return {
      ...field,
      presets: sources.inboundWebhooks.map((iw) => ({ label: iw.rule_id, value: iw.rule_id })),
    };
  }
  if (field.name === "webhook.name" && sources.inboundWebhooks && sources.inboundWebhooks.length > 0) {
    return {
      ...field,
      presets: sources.inboundWebhooks.map((iw) => ({ label: iw.name, value: iw.name })),
    };
  }
  if (field.name === "monitor.rule_id" && sources.monitors && sources.monitors.length > 0) {
    return {
      ...field,
      presets: sources.monitors.map((m) => ({ label: m.rule_id, value: m.rule_id })),
    };
  }
  if (field.name === "monitor.name" && sources.monitors && sources.monitors.length > 0) {
    return {
      ...field,
      presets: sources.monitors.map((m) => ({ label: m.name, value: m.name })),
    };
  }
  return field;
}

export function getAvailableFieldsForContext(
  ctx: RuleContext,
  sources: OutboundWebhookView[] | FieldDynamicSources = [],
): RuleFieldDef[] {
  const normSources: FieldDynamicSources = Array.isArray(sources) ? { outboundWebhooks: sources } : sources;
  const outboundWebhooks = normSources.outboundWebhooks || [];

  const staticFields = RULE_FIELDS.filter((f) => {
    if (f.category === "SMS") {
      return ctx.kind === "trigger" && ctx.triggerSource === "inbound_sms";
    }
    if (f.category === "Inbound Webhook") {
      return ctx.kind === "trigger" && ctx.triggerSource === "inbound_webhook";
    }
    if (f.category === "Network Monitor") {
      return ctx.kind === "trigger" && ctx.triggerSource === "network_monitor";
    }
    return true;
  }).map((f) => enrichStaticField(f, normSources));

  const headerSpec = getDynamicFamilySpec("webhook.header.*");
  const querySpec = getDynamicFamilySpec("webhook.query.*");
  const dynamicWebhookFields: RuleFieldDef[] =
    ctx.kind === "trigger" && ctx.triggerSource === "inbound_webhook"
      ? [
          {
            name: WEBHOOK_HEADER_CUSTOM_SENTINEL,
            label: "HTTP Header (webhook.header.<name>)",
            category: "Inbound Webhook",
            type: headerSpec.type as FieldValueType,
            placeholder: "Header value",
            allowedOperators: [...headerSpec.allowed_operators],
            noTransform: !headerSpec.allow_transforms,
            defaultOperator: "eq",
            tooltip: "Matches a header name with hyphens replaced by underscores. Auth and Cookie headers are stripped.",
          },
          {
            name: WEBHOOK_QUERY_CUSTOM_SENTINEL,
            label: "Query Parameter (webhook.query.<param>)",
            category: "Inbound Webhook",
            type: querySpec.type as FieldValueType,
            placeholder: "Query parameter value",
            allowedOperators: [...querySpec.allowed_operators],
            noTransform: !querySpec.allow_transforms,
            defaultOperator: "eq",
            tooltip: "Matches a URL query parameter by key name.",
          },
        ]
      : [];

  return [...staticFields, ...dynamicWebhookFields, ...buildProbeFields(outboundWebhooks)];
}

export function getFieldDef(
  fieldName: string,
  sources: OutboundWebhookView[] | FieldDynamicSources = [],
): RuleFieldDef {
  const normSources: FieldDynamicSources = Array.isArray(sources) ? { outboundWebhooks: sources } : sources;
  const outboundWebhooks = normSources.outboundWebhooks || [];

  const found = STATIC_FIELD_MAP.get(fieldName);
  if (found) return enrichStaticField(found, normSources);

  if (isDynamicWebhookHeaderField(fieldName)) {
    const key = fieldName.slice("webhook.header.".length);
    const spec = getDynamicFamilySpec("webhook.header.*");
    return {
      name: fieldName,
      label: key && key !== "__custom__" ? `Header: ${key}` : "HTTP Header",
      category: "Inbound Webhook",
      type: spec.type as FieldValueType,
      placeholder: "Header value",
      allowedOperators: [...spec.allowed_operators],
      noTransform: !spec.allow_transforms,
      defaultOperator: "eq",
      tooltip: "Matches a header name with hyphens replaced by underscores. Auth and Cookie headers are stripped.",
    };
  }

  if (isDynamicWebhookQueryField(fieldName)) {
    const key = fieldName.slice("webhook.query.".length);
    const spec = getDynamicFamilySpec("webhook.query.*");
    return {
      name: fieldName,
      label: key && key !== "__custom__" ? `Query Param: ${key}` : "Query Parameter",
      category: "Inbound Webhook",
      type: spec.type as FieldValueType,
      placeholder: "Query parameter value",
      allowedOperators: [...spec.allowed_operators],
      noTransform: !spec.allow_transforms,
      defaultOperator: "eq",
      tooltip: "Matches a URL query parameter by key name.",
    };
  }

  const probeFields = buildProbeFields(outboundWebhooks);
  const matchedProbe = probeFields.find((f) => f.name === fieldName);
  if (matchedProbe) return matchedProbe;

  if (isProbeStatusField(fieldName)) {
    const isRouter = fieldName.startsWith("on_router_");
    const ruleId = fieldName.split(".")[1] || "";
    const spec = getDynamicFamilySpec("probe_status");
    return {
      name: fieldName,
      label: `${isRouter ? "Router" : "Device"} Probe Status · ${ruleId}`,
      category: isRouter ? "Router HTTP Probe" : "Device HTTP Probe",
      type: spec.type as FieldValueType,
      placeholder: "HTTP status code",
      allowedOperators: [...spec.allowed_operators],
      noTransform: !spec.allow_transforms,
      defaultOperator: "eq",
      presets: [
        { label: "200 OK", value: 200 },
        { label: "204 No Content", value: 204 },
        { label: "0 (Timeout/Err)", value: 0 },
      ],
    };
  }

  if (isProbeBodyField(fieldName)) {
    const isRouter = fieldName.startsWith("on_router_");
    const ruleId = fieldName.split(".")[1] || "";
    const spec = getDynamicFamilySpec("probe_body");
    return {
      name: fieldName,
      label: `${isRouter ? "Router" : "Device"} Probe Body · ${ruleId}`,
      category: isRouter ? "Router HTTP Probe" : "Device HTTP Probe",
      type: spec.type as FieldValueType,
      placeholder: "RE2 pattern…",
      allowedOperators: [...spec.allowed_operators],
      defaultOperator: "matches",
      noTransform: !spec.allow_transforms,
      probeBodyOnly: true,
    };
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
): FieldValueType {
  const fieldDef = getFieldDef(leaf.field, sources);
  if (fieldDef.type === "String" && !fieldDef.noTransform && leaf.transform === "len") {
    return "Int";
  }
  return fieldDef.type;
}

export function getLeafOperatorKey(
  leaf: DNFLeaf,
  sources: OutboundWebhookView[] | FieldDynamicSources = [],
): string {
  const effType = getEffectiveLeafType(leaf, sources);
  if (effType === "Bool") return "bool";
  return `${leaf.negated ? "!" : ""}${leaf.operator}`;
}

function getBaseOperatorsForField(fieldDef: RuleFieldDef, transform?: string): OperatorChoice[] {
  if (fieldDef.type === "Bool") {
    if (transform) return [];
    return fieldDef.allowedOperators?.includes("bool") ? BOOL_OPERATORS : [];
  }
  if (transform) {
    if (fieldDef.type !== "String" || fieldDef.noTransform) {
      return [];
    }
    if (transform === "len") {
      return LEN_INT_OPERATORS;
    }
    if (transform !== "lower" && transform !== "upper") {
      return [];
    }
  }
  if (!fieldDef.allowedOperators || fieldDef.allowedOperators.length === 0) {
    return [];
  }
  const pool = fieldDef.type === "Int" ? INT_OPERATORS : STRING_OPERATORS;
  const allowed = new Set(fieldDef.allowedOperators);
  return pool.filter((o) => allowed.has(o.key));
}

export const MAX_SAFE_VISUAL_INT = 9007199254740991;
export const MIN_SAFE_VISUAL_INT = -9007199254740991;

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
    if (big < MIN_SAFE_VISUAL_BIGINT || big > MAX_SAFE_VISUAL_BIGINT) {
      return null;
    }
    return Number(big);
  } catch {
    return null;
  }
}

export function getOperatorsForLeaf(
  leaf: DNFLeaf,
  sources: OutboundWebhookView[] | FieldDynamicSources = [],
): OperatorChoice[] {
  const fieldDef = getFieldDef(leaf.field, sources);
  return getBaseOperatorsForField(fieldDef, leaf.transform);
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
    return {
      negated: false,
      field: nextField.name,
      operator: "bool",
    };
  }

  if (isProbeStatusField(nextField.name)) {
    return {
      negated: false,
      field: nextField.name,
      operator: "eq",
      value: 200,
    };
  }

  const nextTransform =
    nextField.type === "String" && !nextField.noTransform ? leaf.transform : undefined;
  const nextEffType: FieldValueType =
    nextField.type === "String" && nextTransform === "len" ? "Int" : nextField.type;
  const allowedOps = getBaseOperatorsForField(nextField, nextTransform);
  const prevOpKey = `${leaf.negated ? "!" : ""}${leaf.operator}`;
  const matchingOp = allowedOps.find((o) => o.key === prevOpKey);

  // Pick-only fields must always have an allowed operator and a valid preset value.
  if (nextField.pickOnly && nextField.presets && nextField.presets.length > 0) {
    const chosenOp =
      matchingOp ||
      allowedOps.find((o) => o.key === nextField.defaultOperator) ||
      allowedOps[0];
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
    return {
      negated: chosenOp.negated,
      field: nextField.name,
      operator: chosenOp.operator,
      value: kept,
    };
  }

  // Keep operator and value only when effective type matches and operator is valid for nextField.
  if (prevType === nextEffType && matchingOp && !isProbeBodyField(leaf.field)) {
    return {
      ...leaf,
      field: nextField.name,
      transform: nextTransform,
    };
  }

  const defaultChoice =
    allowedOps.find((o) => o.key === nextField.defaultOperator) || allowedOps[0];

  if (!defaultChoice) {
    return {
      negated: false,
      field: nextField.name,
      transform: nextTransform,
      operator: "eq",
      value: nextEffType === "Int" ? 0 : "",
    };
  }

  if (nextEffType === "Int") {
    return {
      negated: defaultChoice.negated,
      field: nextField.name,
      transform: nextTransform,
      operator: defaultChoice.operator,
      value: defaultChoice.operator === "in" ? [0] : 0,
    };
  }

  return {
    negated: defaultChoice.negated,
    field: nextField.name,
    transform: nextTransform,
    operator: defaultChoice.operator,
    value: defaultChoice.operator === "in" ? [] : "",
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
  const prevType = getEffectiveLeafType(leaf, sources);
  const nextLeaf: DNFLeaf = {
    ...leaf,
    transform: nextTransform || undefined,
  };
  const nextType = getEffectiveLeafType(nextLeaf, sources);

  if (prevType === nextType) {
    const allowedSame = getBaseOperatorsForField(fieldDef, nextLeaf.transform);
    const curSameKey = `${leaf.negated ? "!" : ""}${leaf.operator}`;
    if (allowedSame.some((o) => o.key === curSameKey)) {
      return nextLeaf;
    }
  }

  const allowedOps = getBaseOperatorsForField(fieldDef, nextLeaf.transform);
  const curKey = `${leaf.negated ? "!" : ""}${leaf.operator}`;
  const matchingOp = allowedOps.find((o) => o.key === curKey);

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
    return {
      ...nextLeaf,
      negated: chosenOp.negated,
      operator: "in",
      value: strs.length > 0 ? strs : [""],
    };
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
  const effType = getEffectiveLeafType(leaf, sources);
  if (effType === "Bool") {
    return {
      negated: !getBoolLeafValue(leaf),
      field: leaf.field,
      operator: "bool",
    };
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

  return {
    ...leaf,
    operator: choice.operator,
    negated: choice.negated,
    value: nextValue,
  };
}

export function makeDefaultLeafForInsert(ctx: RuleContext, referenceLeaf?: DNFLeaf): DNFLeaf {
  if (ctx.kind === "schedule") {
    if (referenceLeaf && referenceLeaf.field === "cellular.slot1.data_available") {
      return { negated: false, field: "cellular.slot2.registered", operator: "bool" };
    }
    return { negated: false, field: "cellular.slot1.data_available", operator: "bool" };
  }
  if (ctx.triggerSource === "inbound_webhook") {
    if (referenceLeaf && referenceLeaf.field === "webhook.method") {
      return { negated: false, field: "webhook.body", operator: "contains", value: "" };
    }
    return { negated: false, field: "webhook.body", operator: "contains", value: "" };
  }
  if (ctx.triggerSource === "network_monitor") {
    if (referenceLeaf && referenceLeaf.field === "monitor.status") {
      return { negated: false, field: "monitor.slot", operator: "eq", value: 1 };
    }
    return { negated: false, field: "monitor.status", operator: "eq", value: "offline" };
  }
  if (referenceLeaf && referenceLeaf.field === "sms.slot") {
    return { negated: false, field: "sms.body", operator: "contains", value: "" };
  }
  if (referenceLeaf && referenceLeaf.field === "sms.body") {
    return { negated: false, field: "sms.sender", operator: "eq", value: "" };
  }
  return { negated: false, field: "sms.body", operator: "contains", value: "" };
}

export interface ReferencedProbe {
  executor: "router" | "device";
  ruleId: string;
  key: string; // "router:<rule_id>" | "device:<rule_id>"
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
  "eq",
  "ne",
  "lt",
  "le",
  "gt",
  "ge",
  "contains",
  "starts_with",
  "ends_with",
  "matches",
  "in",
]);
const FUNCS = new Set(["lower", "upper", "len"]);

const FIELD_PREFIX_RE =
  /^(?:sms|cellular|webhook|monitor|on_router_request_status|on_router_request_body|on_device_request_status|on_device_request_body)\./;

/**
 * Lightweight tokenizer for visual syntax highlighting of wirefilter expressions.
 * Does not mutate any characters; concatenating all token texts reproduces input verbatim.
 */
export function tokenizeExpression(expr: string): HighlightToken[] {
  const tokens: HighlightToken[] = [];
  const pattern =
    /r#"[\s\S]*?"#|"(?:\\.|[^"\\])*"|\b(?:sms|cellular|webhook|monitor|on_router_request_status|on_router_request_body|on_device_request_status|on_device_request_body)\.[A-Za-z0-9_.]+\b|\b[a-z_]+\b(?=\s*\()|\b\d+\b|&&|\|\||==|!=|<=|>=|[<>!(){},]|\b[A-Za-z_][A-Za-z0-9_]*\b|\s+|./g;

  let match: RegExpExecArray | null;
  while ((match = pattern.exec(expr)) !== null) {
    const text = match[0];
    if (text.startsWith('"') || text.startsWith('r#"')) {
      tokens.push({ type: "string", text });
    } else if (FIELD_PREFIX_RE.test(text)) {
      tokens.push({ type: "field", text });
    } else if (/^\d+$/.test(text)) {
      tokens.push({ type: "number", text });
    } else if (KEYWORDS.has(text)) {
      tokens.push({ type: "keyword", text });
    } else if (OPERATORS.has(text) || /^(?:&&|\|\||==|!=|<=|>=|[<>!])$/.test(text)) {
      tokens.push({ type: "operator", text });
    } else if (FUNCS.has(text)) {
      tokens.push({ type: "func", text });
    } else if (/^[(){},]$/.test(text)) {
      tokens.push({ type: "punct", text });
    } else {
      tokens.push({ type: "plain", text });
    }
  }
  return tokens;
}

/**
 * Converts a backend UTF-8 byte offset into a JS string UTF-16 code unit index.
 */
export function utf8ByteOffsetToUtf16Index(text: string, byteOffset: number): number {
  if (byteOffset <= 0) return 0;
  let bytes = 0;
  for (let i = 0; i < text.length; ) {
    if (bytes >= byteOffset) {
      return i;
    }
    const cp = text.codePointAt(i)!;
    const utf16Len = cp > 0xffff ? 2 : 1;
    const utf8Len = cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4;
    if (bytes + utf8Len > byteOffset) {
      return i;
    }
    bytes += utf8Len;
    i += utf16Len;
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
const RAW_NON_FN_KEYWORDS = new Set([
  "and",
  "or",
  "not",
  "true",
  "false",
  "eq",
  "ne",
  "lt",
  "le",
  "gt",
  "ge",
  "contains",
  "starts_with",
  "ends_with",
  "matches",
  "in",
]);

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
        j++;
        const closing = '"' + "#".repeat(hashes);
        const endIdx = input.indexOf(closing, j);
        if (endIdx < 0) {
          return null;
        }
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
      if (!closed) {
        return null;
      }
      out += " __STR__ ";
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

interface ParsedTrailingOperand {
  fnChain: string[]; // outer -> inner
  fieldName: string;
  label: string;
}

function parseExactOperand(raw: string): ParsedTrailingOperand | null {
  const s = raw.trim();
  if (!s) return null;

  if (s.endsWith(")")) {
    let depth = 0;
    let openIdx = -1;
    for (let i = s.length - 1; i >= 0; i--) {
      if (s[i] === ")") depth++;
      else if (s[i] === "(") {
        depth--;
        if (depth === 0) {
          openIdx = i;
          break;
        }
      }
    }
    if (openIdx < 0) return null;

    if (openIdx === 0) {
      return parseExactOperand(s.slice(1, s.length - 1));
    }

    const prefix = s.slice(0, openIdx).trimEnd();
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(prefix) && !RAW_NON_FN_KEYWORDS.has(prefix)) {
      const inner = parseExactOperand(s.slice(openIdx + 1, s.length - 1));
      if (!inner) return null;
      return {
        fnChain: [prefix, ...inner.fnChain],
        fieldName: inner.fieldName,
        label: `${prefix}(${inner.label})`,
      };
    }
    return null;
  }

  if (/^[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z0-9_.]+$/.test(s)) {
    return { fnChain: [], fieldName: s, label: s };
  }
  return null;
}

function extractTrailingOperandText(masked: string): string | null {
  const s = masked.trimEnd();
  if (!s) return null;

  if (s.endsWith(")")) {
    let depth = 0;
    let openIdx = -1;
    for (let i = s.length - 1; i >= 0; i--) {
      if (s[i] === ")") depth++;
      else if (s[i] === "(") {
        depth--;
        if (depth === 0) {
          openIdx = i;
          break;
        }
      }
    }
    if (openIdx < 0) return null;

    let startIdx = openIdx;
    let fnScan = openIdx;
    while (fnScan > 0 && /\s/.test(s[fnScan - 1])) {
      fnScan--;
    }
    let identStart = fnScan;
    while (identStart > 0 && /[A-Za-z0-9_]/.test(s[identStart - 1])) {
      identStart--;
    }
    const candIdent = s.slice(identStart, fnScan);
    if (candIdent && /^[A-Za-z_][A-Za-z0-9_]*$/.test(candIdent) && !RAW_NON_FN_KEYWORDS.has(candIdent)) {
      if (identStart > 0 && !/[\s(!&|=<>},]/.test(s[identStart - 1])) {
        return null;
      }
      startIdx = identStart;
    } else if (!candIdent && fnScan > 0 && !/[\s(!&|=<>},]/.test(s[fnScan - 1])) {
      return null;
    }
    return s.slice(startIdx);
  }

  const m = s.match(/(?:^|[\s(!&|=<>},])([A-Za-z_][A-Za-z0-9_]*\.[A-Za-z0-9_.]+)$/);
  return m ? m[1] : null;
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
    if (staticDef.category === "SMS" && !(ctx.kind === "trigger" && ctx.triggerSource === "inbound_sms")) {
      return {
        reason:
          ctx.kind === "schedule"
            ? `${fieldName} is unavailable in scheduled rules`
            : `${fieldName} is only available in Inbound SMS rules`,
      };
    }
    if (
      staticDef.category === "Inbound Webhook" &&
      !(ctx.kind === "trigger" && ctx.triggerSource === "inbound_webhook")
    ) {
      return {
        reason:
          ctx.kind === "schedule"
            ? `${fieldName} is unavailable in scheduled rules`
            : `${fieldName} is only available in Inbound Webhook rules`,
      };
    }
    if (
      staticDef.category === "Network Monitor" &&
      !(ctx.kind === "trigger" && ctx.triggerSource === "network_monitor")
    ) {
      return {
        reason:
          ctx.kind === "schedule"
            ? `${fieldName} is unavailable in scheduled rules`
            : `${fieldName} is only available in Network Monitor rules`,
      };
    }
    return { def: enrichStaticField(staticDef, normSources) };
  }

  if (isDynamicWebhookHeaderField(fieldName)) {
    if (!(ctx.kind === "trigger" && ctx.triggerSource === "inbound_webhook")) {
      return {
        reason:
          ctx.kind === "schedule"
            ? `${fieldName} is unavailable in scheduled rules`
            : `${fieldName} is only available in Inbound Webhook rules`,
      };
    }
    const hdr = fieldName.slice("webhook.header.".length);
    if (!VALID_DYNAMIC_KEY_RE.test(hdr)) {
      return { reason: `Invalid webhook header name "${hdr}"` };
    }
    const lowered = hdr.toLowerCase();
    if (RESERVED_HEADER_KEYS.has(lowered)) {
      return { reason: `Header "${lowered}" is forbidden in rule expressions for security` };
    }
    return { def: getFieldDef(fieldName, normSources) };
  }

  if (isDynamicWebhookQueryField(fieldName)) {
    if (!(ctx.kind === "trigger" && ctx.triggerSource === "inbound_webhook")) {
      return {
        reason:
          ctx.kind === "schedule"
            ? `${fieldName} is unavailable in scheduled rules`
            : `${fieldName} is only available in Inbound Webhook rules`,
      };
    }
    const param = fieldName.slice("webhook.query.".length);
    if (!VALID_DYNAMIC_KEY_RE.test(param)) {
      return { reason: `Invalid webhook query parameter name "${param}"` };
    }
    return { def: getFieldDef(fieldName, normSources) };
  }

  if (isProbeStatusField(fieldName) || isProbeBodyField(fieldName)) {
    const dotIdx = fieldName.indexOf(".");
    const ruleId = dotIdx >= 0 ? fieldName.slice(dotIdx + 1) : "";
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
  if (masked === null) {
    return { status: "none" };
  }
  const tail = extractTrailingOperandText(masked);
  if (!tail) {
    return { status: "none" };
  }
  const parsed = parseExactOperand(tail);
  if (!parsed) {
    return { status: "none" };
  }

  const resolved = resolveFieldInContext(parsed.fieldName, ctx, sources);
  if ("reason" in resolved) {
    return { status: "invalid", label: parsed.label, reason: resolved.reason };
  }
  const fieldDef = resolved.def;

  if (parsed.fnChain.length > 0) {
    for (let i = parsed.fnChain.length - 1; i >= 0; i--) {
      const fn = parsed.fnChain[i];
      if (!VALID_TRANSFORMS.has(fn)) {
        return {
          status: "invalid",
          label: parsed.label,
          reason: `Unknown function ${fn}()`,
        };
      }
      if (fieldDef.type !== "String" || fieldDef.noTransform) {
        return {
          status: "invalid",
          label: parsed.label,
          reason: `Function ${fn}() is not allowed on ${parsed.fieldName}`,
        };
      }
      if (i < parsed.fnChain.length - 1 && parsed.fnChain[i + 1] === "len") {
        return {
          status: "invalid",
          label: parsed.label,
          reason: `Function ${fn}() requires a String argument, got Int from len()`,
        };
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
    return {
      status: "valid",
      label: parsed.label,
      valueType: "Bool",
      allowedOperators: [],
    };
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
    if (f.type === "String" && !f.noTransform) {
      hasTransformableString = true;
    }
    for (const op of f.allowedOperators || []) {
      if (op !== "bool") {
        allowed.add(op);
      }
    }
  }
  if (hasTransformableString) {
    for (const op of ruleFieldConstraints.len_operators) {
      allowed.add(op);
    }
  }
  return allowed;
}
