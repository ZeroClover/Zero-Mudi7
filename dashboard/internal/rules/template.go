package rules

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var rePlaceholder = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.]+)\s*\}\}`)

// EventValues carries raw SMS, Inbound Webhook, Schedule, cellular, and regex match values for rendering.
type EventValues struct {
	TriggerType string `json:"trigger_type"` // inbound_sms | inbound_webhook | schedule

	// Inbound SMS
	SMSID        string `json:"sms_id,omitempty"`
	SMSSlot      int    `json:"sms_slot,omitempty"`
	SMSSimName   string `json:"sms_sim_name,omitempty"`
	SMSSender    string `json:"sms_sender,omitempty"`
	SMSSenderTOA string `json:"sms_sender_toa,omitempty"`
	SMSBody      string `json:"sms_body,omitempty"`
	SMSTimestamp string `json:"sms_timestamp,omitempty"`

	// Inbound Webhook
	WebhookRuleID      string `json:"webhook_rule_id,omitempty"`
	WebhookName        string `json:"webhook_name,omitempty"`
	WebhookMethod      string `json:"webhook_method,omitempty"`
	WebhookBody        string `json:"webhook_body,omitempty"`
	WebhookQuery       string `json:"webhook_query,omitempty"`
	WebhookContentType string `json:"webhook_content_type,omitempty"`

	// Schedule
	ScheduleCron    string `json:"schedule_cron,omitempty"`
	ScheduleFiredAt string `json:"schedule_fired_at,omitempty"`

	// Network Monitor
	MonitorRuleID              string `json:"monitor_rule_id,omitempty"`
	MonitorName                string `json:"monitor_name,omitempty"`
	MonitorStatus              string `json:"monitor_status,omitempty"`
	MonitorPrevStatus          string `json:"monitor_prev_status,omitempty"`
	MonitorReason              string `json:"monitor_reason,omitempty"`
	MonitorSlot                int    `json:"monitor_slot,omitempty"`
	MonitorInterface           string `json:"monitor_interface,omitempty"`
	MonitorConsecutiveFailures int    `json:"monitor_consecutive_failures,omitempty"`
	MonitorFailedCount         int    `json:"monitor_failed_count,omitempty"`
	MonitorPassedCount         int    `json:"monitor_passed_count,omitempty"`
	MonitorLatencyMS           int    `json:"monitor_latency_ms,omitempty"`
	MonitorPacketLossPct       int    `json:"monitor_packet_loss_pct,omitempty"`

	// Cellular
	CellularActiveSlot int    `json:"cellular_active_slot"`
	CellularRAT        string `json:"cellular_rat"`

	// Regex capture groups
	Captures []string `json:"captures"`
}

func (ev EventValues) effectiveTriggerType() string {
	if ev.TriggerType == "" {
		return TriggerTypeInboundSMS
	}
	return ev.TriggerType
}

func (ev EventValues) lookup(key string) (string, bool) {
	tt := ev.effectiveTriggerType()

	switch key {
	case "cellular.active_slot":
		return strconv.Itoa(ev.CellularActiveSlot), true
	case "cellular.rat":
		return ev.CellularRAT, true
	}

	if tt == TriggerTypeInboundSMS {
		switch key {
		case "sms.id":
			return ev.SMSID, true
		case "sms.slot":
			return strconv.Itoa(ev.SMSSlot), true
		case "sms.sim_name":
			return ev.SMSSimName, true
		case "sms.sender":
			return ev.SMSSender, true
		case "sms.sender.toa":
			return ev.SMSSenderTOA, true
		case "sms.body":
			return ev.SMSBody, true
		case "sms.timestamp":
			return ev.SMSTimestamp, true
		}
	}

	if tt == TriggerTypeInboundWebhook {
		switch key {
		case "webhook.rule_id":
			return ev.WebhookRuleID, true
		case "webhook.name":
			return ev.WebhookName, true
		case "webhook.method":
			return ev.WebhookMethod, true
		case "webhook.body":
			return ev.WebhookBody, true
		case "webhook.query":
			return ev.WebhookQuery, true
		case "webhook.content_type":
			return ev.WebhookContentType, true
		}
	}

	if tt == TriggerTypeSchedule {
		switch key {
		case "schedule.cron":
			return ev.ScheduleCron, true
		case "schedule.fired_at":
			return ev.ScheduleFiredAt, true
		}
	}

	if tt == TriggerTypeNetworkMonitor {
		switch key {
		case "monitor.rule_id":
			return ev.MonitorRuleID, true
		case "monitor.name":
			return ev.MonitorName, true
		case "monitor.status":
			return ev.MonitorStatus, true
		case "monitor.prev_status":
			return ev.MonitorPrevStatus, true
		case "monitor.reason":
			return ev.MonitorReason, true
		case "monitor.slot":
			return strconv.Itoa(ev.MonitorSlot), true
		case "monitor.interface":
			return ev.MonitorInterface, true
		case "monitor.consecutive_failures":
			return strconv.Itoa(ev.MonitorConsecutiveFailures), true
		case "monitor.failed_count":
			return strconv.Itoa(ev.MonitorFailedCount), true
		case "monitor.passed_count":
			return strconv.Itoa(ev.MonitorPassedCount), true
		case "monitor.latency_ms":
			return strconv.Itoa(ev.MonitorLatencyMS), true
		case "monitor.packet_loss_pct":
			return strconv.Itoa(ev.MonitorPacketLossPct), true
		}
	}

	if strings.HasPrefix(key, "regex.") {
		idxStr := strings.TrimPrefix(key, "regex.")
		if idx, err := strconv.Atoi(idxStr); err == nil && idx >= 0 && idx <= 9 {
			if idx < len(ev.Captures) {
				return ev.Captures[idx], true
			}
			return "", true
		}
	}
	return "", false
}

// TemplateReferencesCellular reports whether a template string references any {{cellular.*}} placeholder.
func TemplateReferencesCellular(tmpl string) bool {
	if !strings.Contains(tmpl, "cellular.") {
		return false
	}
	for _, tok := range rePlaceholder.FindAllString(tmpl, -1) {
		if strings.HasPrefix(placeholderKey(tok), "cellular.") {
			return true
		}
	}
	return false
}

func placeholderKey(tok string) string {
	return strings.TrimSpace(tok[2 : len(tok)-2])
}

// RenderPlainTemplate interpolates context-scoped placeholders as plain UTF-8 text (e.g. for send_sms).
func RenderPlainTemplate(tmpl string, ev EventValues) string {
	if !strings.Contains(tmpl, "{{") {
		return tmpl
	}
	return rePlaceholder.ReplaceAllStringFunc(tmpl, func(tok string) string {
		if val, ok := ev.lookup(placeholderKey(tok)); ok {
			return val
		}
		return ""
	})
}

// RenderWebhookURL injects {{secret.token}} raw while applying url.PathEscape before '?'
// (encoding spaces as %20 and '#' as %23) and url.QueryEscape after '?' for untrusted placeholders.
func RenderWebhookURL(rawURL, secretToken string, ev EventValues) string {
	if !strings.Contains(rawURL, "{{") {
		return rawURL
	}
	qIdx := strings.IndexByte(rawURL, '?')
	pathPart := rawURL
	queryPart := ""
	if qIdx >= 0 {
		pathPart = rawURL[:qIdx]
		queryPart = rawURL[qIdx+1:]
	}

	renderSegment := func(seg string, escapeFn func(string) string) string {
		if !strings.Contains(seg, "{{") {
			return seg
		}
		return rePlaceholder.ReplaceAllStringFunc(seg, func(tok string) string {
			key := placeholderKey(tok)
			if key == "secret.token" {
				return secretToken
			}
			if val, ok := ev.lookup(key); ok {
				return escapeFn(val)
			}
			return ""
		})
	}

	out := renderSegment(pathPart, url.PathEscape)
	if qIdx >= 0 {
		out += "?" + renderSegment(queryPart, url.QueryEscape)
	}
	return out
}

func buildTriggerPayload(tt string, ev EventValues, clean func(string) string, overrideBody *string, bodyTrunc *bool, overrideQuery *string) (string, string, map[string]any) {
	switch tt {
	case TriggerTypeInboundWebhook:
		body, query := clean(ev.WebhookBody), clean(ev.WebhookQuery)
		if overrideBody != nil {
			body = *overrideBody
		}
		if overrideQuery != nil {
			query = *overrideQuery
		}
		obj := map[string]any{
			"rule_id":      clean(ev.WebhookRuleID),
			"name":         clean(ev.WebhookName),
			"method":       clean(ev.WebhookMethod),
			"body":         body,
			"query":        query,
			"content_type": clean(ev.WebhookContentType),
		}
		if bodyTrunc != nil {
			obj["body_truncated"] = *bodyTrunc
		}
		return "webhook_received", "webhook", obj
	case TriggerTypeSchedule:
		return "schedule_triggered", "schedule", map[string]any{
			"cron":     clean(ev.ScheduleCron),
			"fired_at": clean(ev.ScheduleFiredAt),
		}
	case TriggerTypeNetworkMonitor:
		return "network_monitor_event", "monitor", map[string]any{
			"rule_id":              clean(ev.MonitorRuleID),
			"name":                 clean(ev.MonitorName),
			"status":               clean(ev.MonitorStatus),
			"prev_status":          clean(ev.MonitorPrevStatus),
			"reason":               clean(ev.MonitorReason),
			"slot":                 ev.MonitorSlot,
			"interface":            clean(ev.MonitorInterface),
			"consecutive_failures": ev.MonitorConsecutiveFailures,
			"failed_count":         ev.MonitorFailedCount,
			"passed_count":         ev.MonitorPassedCount,
			"latency_ms":           ev.MonitorLatencyMS,
			"packet_loss_pct":      ev.MonitorPacketLossPct,
		}
	default:
		body := clean(ev.SMSBody)
		if overrideBody != nil {
			body = *overrideBody
		}
		obj := map[string]any{
			"id":         clean(ev.SMSID),
			"slot":       ev.SMSSlot,
			"sim_name":   clean(ev.SMSSimName),
			"sender":     clean(ev.SMSSender),
			"sender_toa": clean(ev.SMSSenderTOA),
			"body":       body,
			"timestamp":  clean(ev.SMSTimestamp),
		}
		if bodyTrunc != nil && *bodyTrunc {
			obj["body_truncated"] = true
		}
		return "sms_received", "sms", obj
	}
}

// RenderWebhookBody renders a JSON-safe payload body for outbound webhook ACTIONS,
// emitting a trigger-appropriate structured default JSON body when bodyTemplate is omitted.
func RenderWebhookBody(bodyTemplate string, ev EventValues) string {
	if strings.TrimSpace(bodyTemplate) == "" {
		matches := ev.Captures
		if matches == nil {
			matches = []string{}
		}
		eventName, sectionKey, sectionObj := buildTriggerPayload(ev.effectiveTriggerType(), ev, func(s string) string { return s }, nil, nil, nil)
		payload := map[string]any{
			"event":    eventName,
			sectionKey: sectionObj,
			"cellular": map[string]any{"active_slot": ev.CellularActiveSlot, "rat": ev.CellularRAT},
			"matches":  matches,
		}
		b, _ := json.Marshal(payload)
		return string(b)
	}

	return renderJSONTemplate(bodyTemplate, ev)
}

// RenderProbeBody renders the request body for active HTTP condition probes.
// When bodyTemplate is empty/omitted, it returns "" (never sending default SMS/event JSON during condition probes).
func RenderProbeBody(bodyTemplate string, ev EventValues) string {
	if strings.TrimSpace(bodyTemplate) == "" {
		return ""
	}
	return renderJSONTemplate(bodyTemplate, ev)
}

func renderJSONTemplate(bodyTemplate string, ev EventValues) string {
	if !strings.Contains(bodyTemplate, "{{") {
		return bodyTemplate
	}
	return rePlaceholder.ReplaceAllStringFunc(bodyTemplate, func(tok string) string {
		val, ok := ev.lookup(placeholderKey(tok))
		if !ok {
			return ""
		}
		encoded, _ := json.Marshal(val)
		if len(encoded) >= 2 {
			return string(encoded[1 : len(encoded)-1])
		}
		return val
	})
}
