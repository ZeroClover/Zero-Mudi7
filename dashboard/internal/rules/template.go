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
	for _, m := range rePlaceholder.FindAllStringSubmatch(tmpl, -1) {
		if len(m) == 2 && strings.HasPrefix(m[1], "cellular.") {
			return true
		}
	}
	return false
}

// RenderPlainTemplate interpolates context-scoped placeholders as plain UTF-8 text (e.g. for send_sms).
func RenderPlainTemplate(tmpl string, ev EventValues) string {
	return rePlaceholder.ReplaceAllStringFunc(tmpl, func(tok string) string {
		m := rePlaceholder.FindStringSubmatch(tok)
		if len(m) != 2 {
			return tok
		}
		if val, ok := ev.lookup(m[1]); ok {
			return val
		}
		return ""
	})
}

// RenderWebhookURL injects {{secret.token}} raw while applying url.PathEscape before '?'
// (encoding spaces as %20 and '#' as %23) and url.QueryEscape after '?' for untrusted placeholders.
func RenderWebhookURL(rawURL, secretToken string, ev EventValues) string {
	qIdx := strings.IndexByte(rawURL, '?')
	pathPart := rawURL
	queryPart := ""
	if qIdx >= 0 {
		pathPart = rawURL[:qIdx]
		queryPart = rawURL[qIdx+1:]
	}

	renderSegment := func(seg string, escapeFn func(string) string) string {
		return rePlaceholder.ReplaceAllStringFunc(seg, func(tok string) string {
			m := rePlaceholder.FindStringSubmatch(tok)
			if len(m) != 2 {
				return tok
			}
			if m[1] == "secret.token" {
				return secretToken
			}
			if val, ok := ev.lookup(m[1]); ok {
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

// RenderWebhookBody renders a JSON-safe payload body for outbound webhook ACTIONS,
// emitting a trigger-appropriate structured default JSON body when bodyTemplate is omitted.
func RenderWebhookBody(bodyTemplate string, ev EventValues) string {
	if strings.TrimSpace(bodyTemplate) == "" {
		matches := ev.Captures
		if matches == nil {
			matches = []string{}
		}
		cellularObj := map[string]any{
			"active_slot": ev.CellularActiveSlot,
			"rat":         ev.CellularRAT,
		}
		var payload map[string]any
		switch ev.effectiveTriggerType() {
		case TriggerTypeInboundWebhook:
			payload = map[string]any{
				"event": "webhook_received",
				"webhook": map[string]any{
					"rule_id":      ev.WebhookRuleID,
					"name":         ev.WebhookName,
					"method":       ev.WebhookMethod,
					"body":         ev.WebhookBody,
					"query":        ev.WebhookQuery,
					"content_type": ev.WebhookContentType,
				},
				"cellular": cellularObj,
				"matches":  matches,
			}
		case TriggerTypeSchedule:
			payload = map[string]any{
				"event": "schedule_triggered",
				"schedule": map[string]any{
					"cron":     ev.ScheduleCron,
					"fired_at": ev.ScheduleFiredAt,
				},
				"cellular": cellularObj,
				"matches":  matches,
			}
		case TriggerTypeNetworkMonitor:
			payload = map[string]any{
				"event": "network_monitor_event",
				"monitor": map[string]any{
					"rule_id":              ev.MonitorRuleID,
					"name":                 ev.MonitorName,
					"status":               ev.MonitorStatus,
					"prev_status":          ev.MonitorPrevStatus,
					"reason":               ev.MonitorReason,
					"slot":                 ev.MonitorSlot,
					"interface":            ev.MonitorInterface,
					"consecutive_failures": ev.MonitorConsecutiveFailures,
					"failed_count":         ev.MonitorFailedCount,
					"passed_count":         ev.MonitorPassedCount,
					"latency_ms":           ev.MonitorLatencyMS,
					"packet_loss_pct":      ev.MonitorPacketLossPct,
				},
				"cellular": cellularObj,
				"matches":  matches,
			}
		default:
			payload = map[string]any{
				"event": "sms_received",
				"sms": map[string]any{
					"id":         ev.SMSID,
					"slot":       ev.SMSSlot,
					"sim_name":   ev.SMSSimName,
					"sender":     ev.SMSSender,
					"sender_toa": ev.SMSSenderTOA,
					"body":       ev.SMSBody,
					"timestamp":  ev.SMSTimestamp,
				},
				"cellular": cellularObj,
				"matches":  matches,
			}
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
	return rePlaceholder.ReplaceAllStringFunc(bodyTemplate, func(tok string) string {
		m := rePlaceholder.FindStringSubmatch(tok)
		if len(m) != 2 {
			return tok
		}
		val, ok := ev.lookup(m[1])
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
