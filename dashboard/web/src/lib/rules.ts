import type { InboundWebhookView, OutboundWebhookView } from "@/lib/webhooks";

export type FieldValueType = "String" | "Int" | "Bool";

export type TransformName = "" | "lower" | "upper" | "len";

export type RuleKind = "trigger" | "schedule";
export type TriggerSource = "inbound_sms" | "inbound_webhook" | "";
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
  schedule_preset: SchedulePreset | "";
  cron_expression: string;
  expression: string;
  stop_on_match: boolean;
  rate_limit_count: number;
  rate_limit_window_seconds: number;
  actions: ActionConfig[];
  is_dnf: boolean;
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

export const RULE_FIELDS: RuleFieldDef[] = [
  // SMS fields (inbound_sms only)
  {
    name: "sms.body",
    label: "SMS Body",
    category: "SMS",
    type: "String",
    placeholder: "Enter message text",
    defaultOperator: "contains",
  },
  {
    name: "sms.sender",
    label: "SMS Sender",
    category: "SMS",
    type: "String",
    placeholder: "Enter sender number or ID",
    defaultOperator: "eq",
  },
  {
    name: "sms.sender.toa",
    label: "Sender Type (TOA)",
    category: "SMS",
    type: "String",
    placeholder: "Select or enter TOA value",
    presets: MUDI7_TOA_PRESETS,
    allowedOperators: ["eq", "ne", "in", "!in"],
    defaultOperator: "eq",
    noTransform: true,
    tooltip: "Sender Type of Address from Mudi 7 smstools3 (From_TOA header).",
  },
  {
    name: "sms.slot",
    label: "Incoming SIM Slot",
    category: "SMS",
    type: "Int",
    placeholder: "",
    presets: [
      { label: "SIM 1", value: 1 },
      { label: "SIM 2", value: 2 },
    ],
    pickOnly: true,
    allowedOperators: ["eq"],
    defaultOperator: "eq",
  },
  {
    name: "sms.sim_name",
    label: "Incoming SIM Name",
    category: "SMS",
    type: "String",
    placeholder: "Enter SIM label",
    allowedOperators: ["eq", "ne", "contains", "!contains", "in", "!in"],
    defaultOperator: "eq",
    noTransform: true,
  },
  {
    name: "sms.length",
    label: "SMS Length",
    category: "SMS",
    type: "Int",
    placeholder: "Character count",
    allowedOperators: ["gt", "ge", "lt", "le", "eq", "ne"],
    defaultOperator: "gt",
  },

  // Inbound Webhook fields (inbound_webhook only)
  {
    name: "webhook.rule_id",
    label: "Webhook Rule ID",
    category: "Inbound Webhook",
    type: "String",
    placeholder: "Enter webhook rule ID",
    allowedOperators: ["eq", "ne", "in", "!in"],
    defaultOperator: "eq",
    noTransform: true,
  },
  {
    name: "webhook.name",
    label: "Webhook Name",
    category: "Inbound Webhook",
    type: "String",
    placeholder: "Enter webhook name",
    allowedOperators: ["eq", "ne", "contains", "!contains", "in", "!in"],
    defaultOperator: "eq",
    noTransform: true,
  },
  {
    name: "webhook.method",
    label: "HTTP Method",
    category: "Inbound Webhook",
    type: "String",
    placeholder: "",
    presets: [
      { label: "POST", value: "POST" },
      { label: "GET", value: "GET" },
      { label: "PUT", value: "PUT" },
      { label: "PATCH", value: "PATCH" },
      { label: "DELETE", value: "DELETE" },
    ],
    pickOnly: true,
    allowedOperators: ["eq", "ne", "in", "!in"],
    defaultOperator: "eq",
    noTransform: true,
  },
  {
    name: "webhook.body",
    label: "Request Body",
    category: "Inbound Webhook",
    type: "String",
    placeholder: "Enter payload text",
    defaultOperator: "contains",
  },
  {
    name: "webhook.query",
    label: "Raw Query String",
    category: "Inbound Webhook",
    type: "String",
    placeholder: "Enter raw query string",
    allowedOperators: [
      "contains",
      "!contains",
      "eq",
      "ne",
      "starts_with",
      "!starts_with",
      "ends_with",
      "!ends_with",
      "matches",
      "!matches",
    ],
    defaultOperator: "contains",
  },
  {
    name: "webhook.content_type",
    label: "Content-Type",
    category: "Inbound Webhook",
    type: "String",
    placeholder: "Enter MIME media type",
    presets: [
      { label: "application/json", value: "application/json" },
      { label: "text/plain", value: "text/plain" },
      { label: "application/x-www-form-urlencoded", value: "application/x-www-form-urlencoded" },
      { label: "multipart/form-data", value: "multipart/form-data" },
    ],
    allowedOperators: ["eq", "ne", "starts_with", "!starts_with", "in", "!in"],
    defaultOperator: "eq",
    noTransform: true,
    tooltip: "Lowercased MIME type with charset parameters stripped.",
  },

  // Cellular fields (available in ALL modes)
  {
    name: "cellular.active_slot",
    label: "Active Data SIM Slot",
    category: "Cellular",
    type: "Int",
    placeholder: "",
    presets: [
      { label: "SIM 1", value: 1 },
      { label: "SIM 2", value: 2 },
    ],
    pickOnly: true,
    allowedOperators: ["eq"],
    defaultOperator: "eq",
  },
  {
    name: "cellular.failover_enabled",
    label: "SIM Failover Enabled",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
  },
  {
    name: "cellular.rat",
    label: "Cellular Network (RAT)",
    category: "Cellular",
    type: "String",
    placeholder: "",
    presets: [
      { label: "NR5G-SA", value: "NR5G-SA" },
      { label: "NR5G-NSA", value: "NR5G-NSA" },
      { label: "NR5G", value: "NR5G" },
      { label: "LTE", value: "LTE" },
      { label: "WCDMA", value: "WCDMA" },
    ],
    pickOnly: true,
    allowedOperators: ["eq", "ne", "in", "!in"],
    defaultOperator: "eq",
    noTransform: true,
    tooltip: "Active radio technology reported by the Mudi 7 modem.",
  },
  {
    name: "cellular.slot1.sim_available",
    label: "Slot 1 SIM Detected",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    tooltip: "True when a SIM card is inserted in Slot 1.",
  },
  {
    name: "cellular.slot2.sim_available",
    label: "Slot 2 SIM Detected",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    tooltip: "True when Slot 2 has a physical SIM or an installed eSIM profile.",
  },
  {
    name: "cellular.esim.available",
    label: "Built-In eSIM Available",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    tooltip: "True when Slot 2 is in eSIM mode with at least one installed profile.",
  },
  {
    name: "cellular.slot1.registered",
    label: "Slot 1 Network Registered",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    tooltip: "Slot 1 is registered on a cellular network (does not test internet access).",
  },
  {
    name: "cellular.slot2.registered",
    label: "Slot 2 Network Registered",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    tooltip: "Slot 2 is registered on a cellular network (does not test internet access).",
  },
  {
    name: "cellular.slot1.data_available",
    label: "Slot 1 Data Bearer Ready",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    tooltip: "Slot 1 is the active data slot with an IP address. Pair with an HTTP probe to test internet access.",
  },
  {
    name: "cellular.slot2.data_available",
    label: "Slot 2 Data Bearer Ready",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    tooltip: "Slot 2 is the active data slot with an IP address. Pair with an HTTP probe to test internet access.",
  },
];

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
  return structuredClone(DEFAULT_DNF);
}

export function makeDefaultExpressionForContext(ctx: RuleContext): string {
  if (ctx.kind === "schedule") {
    return "cellular.slot1.data_available";
  }
  if (ctx.triggerSource === "inbound_webhook") {
    return 'webhook.method eq "POST"';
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

const PROBE_BODY_OPERATORS: OperatorChoice[] = [
  { key: "matches", operator: "matches", negated: false, label: "matches regex", symbol: "matches" },
  { key: "!matches", operator: "matches", negated: true, label: "does not match regex", symbol: "not matches" },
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

const LEN_INT_OPERATORS: OperatorChoice[] = INT_OPERATORS.filter((o) => o.key !== "in" && o.key !== "!in");

const BOOL_OPERATORS: OperatorChoice[] = [
  { key: "bool", operator: "bool", negated: false, label: "equals", symbol: "bool" },
];

const FALLBACK_LABELS: Record<string, string> = {
  eq: "equals",
  ne: "does not equal",
  gt: "greater than",
  ge: "greater than or equal to",
  lt: "less than",
  le: "less than or equal to",
  contains: "contains",
  starts_with: "starts with",
  ends_with: "ends with",
  matches: "matches regex",
  in: "is in",
};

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
  const result: RuleFieldDef[] = [];
  for (const w of outboundWebhooks) {
    result.push({
      name: `on_router_request_status.${w.rule_id}`,
      label: `Router Probe Status · ${w.name}`,
      category: "Router HTTP Probe",
      type: "Int",
      placeholder: "HTTP status code",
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
      type: "String",
      placeholder: "RE2 pattern…",
      defaultOperator: "matches",
      noTransform: true,
      probeBodyOnly: true,
      tooltip: `Matches an RE2 regex against the first 64 KiB of the router probe response for "${w.name}".`,
    });
    result.push({
      name: `on_device_request_status.${w.rule_id}`,
      label: `Device Probe Status · ${w.name}`,
      category: "Device HTTP Probe",
      type: "Int",
      placeholder: "HTTP status code",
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
      type: "String",
      placeholder: "RE2 pattern…",
      defaultOperator: "matches",
      noTransform: true,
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
    return true;
  }).map((f) => enrichStaticField(f, normSources));

  const dynamicWebhookFields: RuleFieldDef[] =
    ctx.kind === "trigger" && ctx.triggerSource === "inbound_webhook"
      ? [
          {
            name: WEBHOOK_HEADER_CUSTOM_SENTINEL,
            label: "HTTP Header (webhook.header.<name>)",
            category: "Inbound Webhook",
            type: "String",
            placeholder: "Header value",
            defaultOperator: "eq",
            tooltip: "Matches a header name with hyphens replaced by underscores. Auth and Cookie headers are stripped.",
          },
          {
            name: WEBHOOK_QUERY_CUSTOM_SENTINEL,
            label: "Query Parameter (webhook.query.<param>)",
            category: "Inbound Webhook",
            type: "String",
            placeholder: "Query parameter value",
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

  const found = RULE_FIELDS.find((f) => f.name === fieldName);
  if (found) return enrichStaticField(found, normSources);

  if (isDynamicWebhookHeaderField(fieldName)) {
    const key = fieldName.slice("webhook.header.".length);
    return {
      name: fieldName,
      label: key && key !== "__custom__" ? `Header: ${key}` : "HTTP Header",
      category: "Inbound Webhook",
      type: "String",
      placeholder: "Header value",
      defaultOperator: "eq",
      tooltip: "Matches a header name with hyphens replaced by underscores. Auth and Cookie headers are stripped.",
    };
  }

  if (isDynamicWebhookQueryField(fieldName)) {
    const key = fieldName.slice("webhook.query.".length);
    return {
      name: fieldName,
      label: key && key !== "__custom__" ? `Query Param: ${key}` : "Query Parameter",
      category: "Inbound Webhook",
      type: "String",
      placeholder: "Query parameter value",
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
    return {
      name: fieldName,
      label: `${isRouter ? "Router" : "Device"} Probe Status · ${ruleId}`,
      category: isRouter ? "Router HTTP Probe" : "Device HTTP Probe",
      type: "Int",
      placeholder: "HTTP status code",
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
    return {
      name: fieldName,
      label: `${isRouter ? "Router" : "Device"} Probe Body · ${ruleId}`,
      category: isRouter ? "Router HTTP Probe" : "Device HTTP Probe",
      type: "String",
      placeholder: "RE2 pattern…",
      defaultOperator: "matches",
      noTransform: true,
      probeBodyOnly: true,
    };
  }

  return RULE_FIELDS[0];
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
  if (fieldDef.probeBodyOnly || isProbeBodyField(fieldDef.name)) {
    return PROBE_BODY_OPERATORS;
  }
  if (fieldDef.type === "Bool") {
    return BOOL_OPERATORS;
  }
  if (fieldDef.type === "String" && !fieldDef.noTransform && transform === "len") {
    return LEN_INT_OPERATORS;
  }
  const pool = fieldDef.type === "Int" ? INT_OPERATORS : STRING_OPERATORS;
  if (fieldDef.allowedOperators && fieldDef.allowedOperators.length > 0) {
    const allowed = new Set(fieldDef.allowedOperators);
    const filtered = pool.filter((o) => allowed.has(o.key));
    if (filtered.length > 0) {
      return filtered;
    }
  }
  return pool;
}

export function getOperatorsForLeaf(
  leaf: DNFLeaf,
  sources: OutboundWebhookView[] | FieldDynamicSources = [],
): OperatorChoice[] {
  const fieldDef = getFieldDef(leaf.field, sources);
  const base = getBaseOperatorsForField(fieldDef, leaf.transform);
  const curKey = getLeafOperatorKey(leaf, sources);
  if (base.some((o) => o.key === curKey)) {
    return base;
  }
  const rawLabel = FALLBACK_LABELS[leaf.operator] || leaf.operator;
  const label = leaf.negated ? `not (${rawLabel})` : rawLabel;
  return [
    ...base,
    {
      key: curKey,
      operator: leaf.operator,
      negated: leaf.negated,
      label,
      symbol: leaf.negated ? `not ${leaf.operator}` : leaf.operator,
    },
  ];
}

export function getBoolLeafValue(leaf: DNFLeaf): boolean {
  if (leaf.operator === "eq") {
    return Boolean(leaf.value) !== Boolean(leaf.negated);
  }
  if (leaf.operator === "ne") {
    return Boolean(leaf.value) === Boolean(leaf.negated);
  }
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
    return nextLeaf;
  }

  const allowedOps = getBaseOperatorsForField(fieldDef, nextLeaf.transform);
  const curKey = `${leaf.negated ? "!" : ""}${leaf.operator}`;
  const matchingOp = allowedOps.find((o) => o.key === curKey);

  if (nextType === "Int") {
    const chosenOp = matchingOp || allowedOps.find((o) => o.key === "gt") || allowedOps[0];
    const parsed = Number(leaf.value);
    return {
      ...nextLeaf,
      negated: chosenOp.negated,
      operator: chosenOp.operator,
      value: Number.isFinite(parsed) && String(leaf.value ?? "").trim() !== "" ? Math.trunc(parsed) : 0,
    };
  }

  const chosenOp =
    matchingOp ||
    allowedOps.find((o) => o.key === fieldDef.defaultOperator) ||
    allowedOps.find((o) => o.key === "contains") ||
    allowedOps[0];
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
      const num = Number(leaf.value);
      nextValue =
        Number.isFinite(num) && String(leaf.value ?? "").trim() !== ""
          ? [Math.trunc(num)]
          : [typeof fallbackVal === "number" ? fallbackVal : 0];
    } else {
      const str = String(leaf.value ?? "").trim();
      nextValue = str ? [str] : fieldDef.pickOnly && fallbackVal !== "" ? [fallbackVal] : [];
    }
  } else if (wasIn && !willBeIn) {
    const arr = Array.isArray(leaf.value) ? leaf.value : [];
    if (effType === "Int") {
      const first = Number(arr[0]);
      nextValue = Number.isFinite(first) ? Math.trunc(first) : typeof fallbackVal === "number" ? fallbackVal : 0;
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
  /^(?:sms|cellular|webhook|on_router_request_status|on_router_request_body|on_device_request_status|on_device_request_body)\./;

/**
 * Lightweight tokenizer for visual syntax highlighting of wirefilter expressions.
 * Does not mutate any characters; concatenating all token texts reproduces input verbatim.
 */
export function tokenizeExpression(expr: string): HighlightToken[] {
  const tokens: HighlightToken[] = [];
  const pattern =
    /r#"[\s\S]*?"#|"(?:\\.|[^"\\])*"|\b(?:sms|cellular|webhook|on_router_request_status|on_router_request_body|on_device_request_status|on_device_request_body)\.[A-Za-z0-9_.]+\b|\b[a-z_]+\b(?=\s*\()|\b\d+\b|&&|\|\||==|!=|<=|>=|[<>!(){},]|\b[A-Za-z_][A-Za-z0-9_]*\b|\s+|./g;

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
