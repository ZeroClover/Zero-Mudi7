export interface WebhookReference {
  kind: string;
  usage: "action" | "expression" | "trigger" | string;
  id: string;
  name: string;
}

export interface OutboundWebhookView {
  id: string;
  name: string;
  rule_id: string;
  config: {
    method?: string;
    headers?: Record<string, string>;
    body_template?: string;
  };
  secret_meta: {
    has_url?: boolean;
    url_preview?: string;
    auth_type?: string;
    has_token?: boolean;
    basic_user?: string;
    has_basic_pass?: boolean;
    secret_header_keys?: string[];
  };
  used_by: WebhookReference[];
  created_at: string;
  updated_at: string;
}

export interface InboundWebhookView {
  id: string;
  name: string;
  rule_id: string;
  enabled: boolean;
  has_token: boolean;
  endpoint_path: string;
  used_by: WebhookReference[];
  last_triggered_at: string;
  created_at: string;
  updated_at: string;
}

export interface InboundCreateResponse extends InboundWebhookView {
  token: string;
}

export const RULE_ID_REGEX = /^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$/;

export function isValidRuleID(value: string): boolean {
  return value.length >= 1 && value.length <= 64 && RULE_ID_REGEX.test(value);
}

export function slugifyRuleID(name: string): string {
  const slug = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 64)
    .replace(/_+$/g, "");
  return slug;
}

export function makeCopyRuleID(baseRuleID: string): string {
  const suffix = "_copy";
  const maxBase = 64 - suffix.length;
  const trimmed = baseRuleID.slice(0, maxBase).replace(/_+$/g, "") || "wh";
  return `${trimmed}${suffix}`;
}
