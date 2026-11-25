package rules

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var rePlaceholder = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.]+)\s*\}\}`)

// EventValues carries raw SMS, cellular, and regex match values for context-aware rendering.
type EventValues struct {
	SMSID              string   `json:"sms_id"`
	SMSSlot            int      `json:"sms_slot"`
	SMSSimName         string   `json:"sms_sim_name"`
	SMSSender          string   `json:"sms_sender"`
	SMSSenderTOA       string   `json:"sms_sender_toa"`
	SMSBody            string   `json:"sms_body"`
	SMSTimestamp       string   `json:"sms_timestamp"`
	CellularActiveSlot int      `json:"cellular_active_slot"`
	CellularRAT        string   `json:"cellular_rat"`
	Captures           []string `json:"captures"`
}

func (ev EventValues) lookup(key string) (string, bool) {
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
	case "cellular.active_slot":
		return strconv.Itoa(ev.CellularActiveSlot), true
	case "cellular.rat":
		return ev.CellularRAT, true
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

// RenderPlainTemplate interpolates {{sms.*}} / {{cellular.*}} / {{regex.*}} as plain UTF-8 text (e.g. for send_sms).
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
// (encoding spaces as %20 and '#' as %23) and url.QueryEscape after '?' for untrusted SMS/regex placeholders.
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

// RenderWebhookBody renders a JSON-safe payload body, escaping interpolated template values as JSON strings
// or emitting a structured default JSON body when bodyTemplate is empty.
func RenderWebhookBody(bodyTemplate string, ev EventValues) string {
	if strings.TrimSpace(bodyTemplate) == "" {
		payload := map[string]any{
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
			"cellular": map[string]any{
				"active_slot": ev.CellularActiveSlot,
				"rat":         ev.CellularRAT,
			},
			"matches": ev.Captures,
		}
		b, _ := json.Marshal(payload)
		return string(b)
	}

	return rePlaceholder.ReplaceAllStringFunc(bodyTemplate, func(tok string) string {
		m := rePlaceholder.FindStringSubmatch(tok)
		if len(m) != 2 {
			return tok
		}
		val, ok := ev.lookup(m[1])
		if !ok {
			return ""
		}
		// json.Marshal string produces `"..."`; strip surrounding quotes so it drops cleanly inside JSON string literals
		encoded, _ := json.Marshal(val)
		if len(encoded) >= 2 {
			return string(encoded[1 : len(encoded)-1])
		}
		return val
	})
}
