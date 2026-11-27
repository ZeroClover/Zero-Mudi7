import type { OutboundWebhookView } from "@/lib/webhooks";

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
  example: string;
  setExample: string;
  presets?: FieldPreset[];
  tooltip?: string;
  noTransform?: boolean;
  probeBodyOnly?: boolean;
}

export const SCHEDULE_PRESET_CRON: Record<Exclude<SchedulePreset, "custom">, string> = {
  daily: "0 0 * * *",
  hourly: "0 * * * *",
  every_10m: "*/10 * * * *",
  every_minute: "* * * * *",
};

export const WEBHOOK_HEADER_CUSTOM_SENTINEL = "webhook.header.__custom__";
export const WEBHOOK_QUERY_CUSTOM_SENTINEL = "webhook.query.__custom__";

export const RULE_FIELDS: RuleFieldDef[] = [
  // SMS fields (inbound_sms only)
  {
    name: "sms.body",
    label: "SMS Body",
    category: "SMS",
    type: "String",
    placeholder: "Enter message text",
    example: "Your data allowance is 90% used",
    setExample: "OTP, verification code",
  },
  {
    name: "sms.sender",
    label: "SMS Sender",
    category: "SMS",
    type: "String",
    placeholder: "Enter sender number or ID",
    example: "10086",
    setExample: "10086, CMHK",
  },
  {
    name: "sms.sender.toa",
    label: "Sender Type (TOA)",
    category: "SMS",
    type: "String",
    placeholder: "e.g. international",
    example: "international",
    setExample: "international, alphanumeric",
    presets: [
      { label: "international", value: "international" },
      { label: "national", value: "national" },
      { label: "alphanumeric", value: "alphanumeric" },
    ],
  },
  {
    name: "sms.slot",
    label: "Incoming SIM Slot",
    category: "SMS",
    type: "Int",
    placeholder: "1 or 2",
    example: "1",
    setExample: "1, 2",
    presets: [
      { label: "SIM 1", value: 1 },
      { label: "SIM 2", value: 2 },
    ],
  },
  {
    name: "sms.sim_name",
    label: "Incoming SIM Name",
    category: "SMS",
    type: "String",
    placeholder: "Enter SIM label",
    example: "CMHK",
    setExample: "CMHK, Primary",
  },
  {
    name: "sms.length",
    label: "SMS Length",
    category: "SMS",
    type: "Int",
    placeholder: "Character count",
    example: "160",
    setExample: "70, 160",
  },

  // Inbound Webhook fields (inbound_webhook only)
  {
    name: "webhook.rule_id",
    label: "Webhook Rule ID",
    category: "Inbound Webhook",
    type: "String",
    placeholder: "e.g. home_assistant",
    example: "home_assistant",
    setExample: "home_assistant, uptime_kuma",
  },
  {
    name: "webhook.name",
    label: "Webhook Name",
    category: "Inbound Webhook",
    type: "String",
    placeholder: "e.g. Home Assistant",
    example: "Home Assistant",
    setExample: "Home Assistant, Monitor",
  },
  {
    name: "webhook.method",
    label: "HTTP Method",
    category: "Inbound Webhook",
    type: "String",
    placeholder: "POST",
    example: "POST",
    setExample: "POST, PUT",
    presets: [
      { label: "POST", value: "POST" },
      { label: "GET", value: "GET" },
      { label: "PUT", value: "PUT" },
      { label: "PATCH", value: "PATCH" },
      { label: "DELETE", value: "DELETE" },
    ],
  },
  {
    name: "webhook.body",
    label: "Request Body",
    category: "Inbound Webhook",
    type: "String",
    placeholder: "Enter payload text",
    example: '{"event":"wan_down"}',
    setExample: "wan_down, failover",
  },
  {
    name: "webhook.query",
    label: "Raw Query String",
    category: "Inbound Webhook",
    type: "String",
    placeholder: "e.g. action=switch&slot=2",
    example: "action=switch",
    setExample: "action=switch, mode=test",
  },
  {
    name: "webhook.content_type",
    label: "Content-Type",
    category: "Inbound Webhook",
    type: "String",
    placeholder: "application/json",
    example: "application/json",
    setExample: "application/json, text/plain",
    presets: [
      { label: "application/json", value: "application/json" },
      { label: "text/plain", value: "text/plain" },
      { label: "application/x-www-form-urlencoded", value: "application/x-www-form-urlencoded" },
    ],
  },

  // Cellular fields (available in ALL modes)
  {
    name: "cellular.active_slot",
    label: "Active Data SIM Slot",
    category: "Cellular",
    type: "Int",
    placeholder: "1 or 2",
    example: "1",
    setExample: "1, 2",
    presets: [
      { label: "SIM 1", value: 1 },
      { label: "SIM 2", value: 2 },
    ],
  },
  {
    name: "cellular.failover_enabled",
    label: "SIM Failover Enabled",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    example: "true",
    setExample: "",
  },
  {
    name: "cellular.rat",
    label: "Cellular Network (RAT)",
    category: "Cellular",
    type: "String",
    placeholder: "e.g. NR5G-SA, LTE",
    example: "NR5G-SA",
    setExample: "NR5G-SA, NR5G-NSA, LTE",
    presets: [
      { label: "NR5G-SA", value: "NR5G-SA" },
      { label: "NR5G-NSA", value: "NR5G-NSA" },
      { label: "LTE", value: "LTE" },
    ],
  },
  {
    name: "cellular.slot1.sim_available",
    label: "Slot 1 SIM Detected",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    example: "true",
    setExample: "",
    tooltip: "True when a SIM card is inserted and detected in Slot 1.",
  },
  {
    name: "cellular.slot2.sim_available",
    label: "Slot 2 SIM Detected",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    example: "true",
    setExample: "",
    tooltip:
      "True when Slot 2 has a detected physical SIM (Physical mode) or at least one installed eSIM profile (Built-In eSIM mode; fails closed if eSIM inventory cannot be read).",
  },
  {
    name: "cellular.esim.available",
    label: "Built-In eSIM Available",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    example: "true",
    setExample: "",
    tooltip:
      "Requires Built-In eSIM mode enabled on Slot 2 (confirmed on GL-E5800 4.10.4). Fails closed with esim_status_unavailable in Physical SIM mode or whenever eSIM profile status cannot be read.",
  },
  {
    name: "cellular.slot1.registered",
    label: "Slot 1 Network Registered",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    example: "true",
    setExample: "",
    tooltip:
      "Carrier network registration (bearer readiness) for Slot 1 — does not probe end-to-end internet connectivity.",
  },
  {
    name: "cellular.slot2.registered",
    label: "Slot 2 Network Registered",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    example: "true",
    setExample: "",
    tooltip:
      "Carrier network registration (bearer readiness) for Slot 2 — does not probe end-to-end internet connectivity.",
  },
  {
    name: "cellular.slot1.data_available",
    label: "Slot 1 Data Bearer Ready",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    example: "true",
    setExample: "",
    tooltip:
      "Bearer readiness check: Slot 1 is the active data slot, registered, and holds an IPv4/IPv6 address. Combine with an Active HTTP Probe to verify live internet reachability.",
  },
  {
    name: "cellular.slot2.data_available",
    label: "Slot 2 Data Bearer Ready",
    category: "Cellular",
    type: "Bool",
    placeholder: "",
    example: "true",
    setExample: "",
    tooltip:
      "Bearer readiness check: Slot 2 is the active data slot, registered, and holds an IPv4/IPv6 address. Combine with an Active HTTP Probe to verify live internet reachability.",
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
  { value: "len", label: "len()", shortLabel: "len()", description: "Byte/character length (Int)" },
];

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
      placeholder: "HTTP status (200, 0 on error)",
      example: "200",
      setExample: "200, 204",
      presets: [
        { label: "200 OK", value: 200 },
        { label: "204 No Content", value: 204 },
        { label: "0 (Timeout/Err)", value: 0 },
      ],
      tooltip: `Executes Outbound Webhook "${w.name}" (${w.rule_id}) from the Mudi 7 router over SSH.`,
    });
    result.push({
      name: `on_router_request_body.${w.rule_id}`,
      label: `Router Probe Body · ${w.name}`,
      category: "Router HTTP Probe",
      type: "String",
      placeholder: "RE2 regex on response body…",
      example: '"status":"ok"',
      setExample: "",
      noTransform: true,
      probeBodyOnly: true,
      tooltip: `Matches RE2 regex against the first 64 KiB of the response body from Mudi 7 router probe "${w.name}".`,
    });
    result.push({
      name: `on_device_request_status.${w.rule_id}`,
      label: `Device Probe Status · ${w.name}`,
      category: "Device HTTP Probe",
      type: "Int",
      placeholder: "HTTP status (200, 0 on error)",
      example: "200",
      setExample: "200, 204",
      presets: [
        { label: "200 OK", value: 200 },
        { label: "204 No Content", value: 204 },
        { label: "0 (Timeout/Err)", value: 0 },
      ],
      tooltip: `Executes Outbound Webhook "${w.name}" (${w.rule_id}) directly from this dashboard container/host.`,
    });
    result.push({
      name: `on_device_request_body.${w.rule_id}`,
      label: `Device Probe Body · ${w.name}`,
      category: "Device HTTP Probe",
      type: "String",
      placeholder: "RE2 regex on response body…",
      example: '"status":"ok"',
      setExample: "",
      noTransform: true,
      probeBodyOnly: true,
      tooltip: `Matches RE2 regex against the first 64 KiB of the response body from dashboard-host probe "${w.name}".`,
    });
  }
  return result;
}

export function getAvailableFieldsForContext(
  ctx: RuleContext,
  outboundWebhooks: OutboundWebhookView[],
): RuleFieldDef[] {
  const staticFields = RULE_FIELDS.filter((f) => {
    if (f.category === "SMS") {
      return ctx.kind === "trigger" && ctx.triggerSource === "inbound_sms";
    }
    if (f.category === "Inbound Webhook") {
      return ctx.kind === "trigger" && ctx.triggerSource === "inbound_webhook";
    }
    return true;
  });

  const dynamicWebhookFields: RuleFieldDef[] =
    ctx.kind === "trigger" && ctx.triggerSource === "inbound_webhook"
      ? [
          {
            name: WEBHOOK_HEADER_CUSTOM_SENTINEL,
            label: "HTTP Header (webhook.header.<name>)",
            category: "Inbound Webhook",
            type: "String",
            placeholder: "Header value",
            example: "alert",
            setExample: "alert, resolved",
            tooltip:
              "Match a request header by normalized underscore name (e.g. X-Event-Type → x_event_type). Authorization, Proxy-Authorization, and Cookie are stripped.",
          },
          {
            name: WEBHOOK_QUERY_CUSTOM_SENTINEL,
            label: "Query Parameter (webhook.query.<param>)",
            category: "Inbound Webhook",
            type: "String",
            placeholder: "Query param value",
            example: "switch",
            setExample: "switch, reboot",
            tooltip: "Match a URL query parameter value by key name (e.g. ?action=switch → action).",
          },
        ]
      : [];

  return [...staticFields, ...dynamicWebhookFields, ...buildProbeFields(outboundWebhooks)];
}

export function getFieldDef(fieldName: string, outboundWebhooks: OutboundWebhookView[] = []): RuleFieldDef {
  const found = RULE_FIELDS.find((f) => f.name === fieldName);
  if (found) return found;

  if (isDynamicWebhookHeaderField(fieldName)) {
    const key = fieldName.slice("webhook.header.".length);
    return {
      name: fieldName,
      label: key && key !== "__custom__" ? `Header: ${key}` : "HTTP Header",
      category: "Inbound Webhook",
      type: "String",
      placeholder: "Header value",
      example: "alert",
      setExample: "alert, resolved",
      tooltip:
        "Match a request header by normalized underscore name (hyphens become underscores; Authorization/Cookie stripped).",
    };
  }

  if (isDynamicWebhookQueryField(fieldName)) {
    const key = fieldName.slice("webhook.query.".length);
    return {
      name: fieldName,
      label: key && key !== "__custom__" ? `Query Param: ${key}` : "Query Parameter",
      category: "Inbound Webhook",
      type: "String",
      placeholder: "Query param value",
      example: "switch",
      setExample: "switch, reboot",
      tooltip: "Match a URL query parameter value by parameter name.",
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
      placeholder: "HTTP status (200, 0 on error)",
      example: "200",
      setExample: "200, 204",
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
      placeholder: "RE2 regex on response body…",
      example: '"status":"ok"',
      setExample: "",
      noTransform: true,
      probeBodyOnly: true,
    };
  }

  return RULE_FIELDS[0];
}

export function getEffectiveLeafType(leaf: DNFLeaf, outboundWebhooks: OutboundWebhookView[] = []): FieldValueType {
  const fieldDef = getFieldDef(leaf.field, outboundWebhooks);
  if (fieldDef.type === "String" && !fieldDef.noTransform && leaf.transform === "len") {
    return "Int";
  }
  return fieldDef.type;
}

export function getLeafOperatorKey(leaf: DNFLeaf, outboundWebhooks: OutboundWebhookView[] = []): string {
  const effType = getEffectiveLeafType(leaf, outboundWebhooks);
  if (effType === "Bool") return "bool";
  return `${leaf.negated ? "!" : ""}${leaf.operator}`;
}

export function getOperatorsForLeaf(leaf: DNFLeaf, outboundWebhooks: OutboundWebhookView[] = []): OperatorChoice[] {
  if (isProbeBodyField(leaf.field)) {
    return PROBE_BODY_OPERATORS;
  }
  const effType = getEffectiveLeafType(leaf, outboundWebhooks);
  if (effType === "Bool") return BOOL_OPERATORS;
  const base = effType === "Int" ? INT_OPERATORS : STRING_OPERATORS;
  const curKey = getLeafOperatorKey(leaf, outboundWebhooks);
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
  outboundWebhooks: OutboundWebhookView[] = [],
): DNFLeaf {
  let resolvedName = nextFieldName;
  if (nextFieldName === WEBHOOK_HEADER_CUSTOM_SENTINEL) {
    resolvedName = isDynamicWebhookHeaderField(leaf.field) ? leaf.field : "webhook.header.x_event";
  } else if (nextFieldName === WEBHOOK_QUERY_CUSTOM_SENTINEL) {
    resolvedName = isDynamicWebhookQueryField(leaf.field) ? leaf.field : "webhook.query.action";
  }

  const nextField = getFieldDef(resolvedName, outboundWebhooks);
  const prevType = getEffectiveLeafType(leaf, outboundWebhooks);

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

  if (prevType === nextField.type && !isProbeBodyField(leaf.field)) {
    return {
      ...leaf,
      field: nextField.name,
      transform: nextField.type === "String" && !nextField.noTransform ? leaf.transform : undefined,
    };
  }

  if (nextField.type === "Int") {
    return {
      negated: false,
      field: nextField.name,
      operator: "eq",
      value: nextField.name === "sms.slot" || nextField.name === "cellular.active_slot" ? 1 : 0,
    };
  }

  return {
    negated: false,
    field: nextField.name,
    operator: nextField.name === "sms.body" || nextField.name === "webhook.body" ? "contains" : "eq",
    value: "",
  };
}

export function changeLeafTransform(
  leaf: DNFLeaf,
  nextTransform: TransformName,
  outboundWebhooks: OutboundWebhookView[] = [],
): DNFLeaf {
  if (isProbeBodyField(leaf.field)) {
    return { ...leaf, transform: undefined };
  }
  const prevType = getEffectiveLeafType(leaf, outboundWebhooks);
  const nextLeaf: DNFLeaf = {
    ...leaf,
    transform: nextTransform || undefined,
  };
  const nextType = getEffectiveLeafType(nextLeaf, outboundWebhooks);

  if (prevType === nextType) {
    return nextLeaf;
  }

  if (nextType === "Int") {
    const allowedIntOps = new Set(["eq", "ne", "gt", "ge", "lt", "le", "in"]);
    const nextOp = allowedIntOps.has(leaf.operator) ? leaf.operator : "gt";
    if (nextOp === "in") {
      const nums = Array.isArray(leaf.value)
        ? leaf.value.map((v) => Number(v)).filter((n) => Number.isFinite(n))
        : [];
      return {
        ...nextLeaf,
        operator: "in",
        value: nums.length > 0 ? nums.map((n) => Math.trunc(n)) : [160],
      };
    }
    const parsed = Number(leaf.value);
    return {
      ...nextLeaf,
      negated: allowedIntOps.has(leaf.operator) ? leaf.negated : false,
      operator: nextOp,
      value: Number.isFinite(parsed) && String(leaf.value ?? "").trim() !== "" ? Math.trunc(parsed) : 0,
    };
  }

  const allowedStrOps = new Set(["eq", "ne", "contains", "starts_with", "ends_with", "matches", "in"]);
  const nextOp = allowedStrOps.has(leaf.operator) ? leaf.operator : "contains";
  if (nextOp === "in") {
    const strs = Array.isArray(leaf.value) ? leaf.value.map((v) => String(v)) : [];
    return {
      ...nextLeaf,
      operator: "in",
      value: strs.length > 0 ? strs : [""],
    };
  }
  return {
    ...nextLeaf,
    negated: allowedStrOps.has(leaf.operator) ? leaf.negated : false,
    operator: nextOp,
    value: leaf.value === undefined || leaf.value === null ? "" : String(leaf.value),
  };
}

export function changeLeafOperator(
  leaf: DNFLeaf,
  choice: OperatorChoice,
  outboundWebhooks: OutboundWebhookView[] = [],
): DNFLeaf {
  const effType = getEffectiveLeafType(leaf, outboundWebhooks);
  if (effType === "Bool") {
    return {
      negated: !getBoolLeafValue(leaf),
      field: leaf.field,
      operator: "bool",
    };
  }

  const wasIn = leaf.operator === "in";
  const willBeIn = choice.operator === "in";
  let nextValue = leaf.value;

  if (!wasIn && willBeIn) {
    if (effType === "Int") {
      const num = Number(leaf.value);
      nextValue = Number.isFinite(num) && String(leaf.value ?? "").trim() !== "" ? [Math.trunc(num)] : [200];
    } else {
      const str = String(leaf.value ?? "").trim();
      nextValue = str ? [str] : [];
    }
  } else if (wasIn && !willBeIn) {
    const arr = Array.isArray(leaf.value) ? leaf.value : [];
    if (effType === "Int") {
      const first = Number(arr[0]);
      nextValue = Number.isFinite(first) ? Math.trunc(first) : 200;
    } else {
      nextValue = arr.length > 0 ? String(arr[0]) : "";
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
