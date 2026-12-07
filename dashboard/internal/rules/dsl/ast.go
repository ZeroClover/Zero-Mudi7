package dsl

import (
	"regexp"
	"sort"
	"strings"
)

const (
	KindTrigger  = "trigger"
	KindSchedule = "schedule"

	TriggerSourceInboundSMS     = "inbound_sms"
	TriggerSourceInboundWebhook = "inbound_webhook"
	TriggerSourceNetworkMonitor = "network_monitor"

	ProbeExecutorRouter = "router"
	ProbeExecutorDevice = "device"
)

var (
	reDynamicKey = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)
	reRuleID     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$`)
)

// ParseContext configures context-scoped field availability and outbound webhook rule_id validation.
type ParseContext struct {
	Kind                 string
	TriggerSource        string
	OutboundRuleIDs      map[string]struct{}
	SkipOutboundIDLookup bool
}

func normalizeParseContext(pctx ParseContext) ParseContext {
	if pctx.Kind == "" {
		pctx.Kind = KindTrigger
	}
	if pctx.Kind == KindTrigger && pctx.TriggerSource == "" {
		pctx.TriggerSource = TriggerSourceInboundSMS
	}
	if pctx.Kind == KindSchedule {
		pctx.TriggerSource = ""
	}
	return pctx
}

// ValueType identifies static expression types enforced at parse/validation time.
type ValueType int

const (
	TypeUnknown ValueType = iota
	TypeString
	TypeInt
	TypeBool
)

func (t ValueType) String() string {
	switch t {
	case TypeString:
		return "String"
	case TypeInt:
		return "Int"
	case TypeBool:
		return "Bool"
	default:
		return "Unknown"
	}
}

// SMSFieldSchema maps inbound SMS fields to their static types (derived from staticFieldConstraints).
var SMSFieldSchema = fieldSchemaByCategory("sms")

// WebhookFieldSchema maps static inbound webhook fields to their static types (derived from staticFieldConstraints).
var WebhookFieldSchema = fieldSchemaByCategory("webhook")

// MonitorFieldSchema maps network monitor fields to their static types (derived from staticFieldConstraints).
var MonitorFieldSchema = fieldSchemaByCategory("network_monitor")

// CellularFieldSchema maps cellular fields available across all rule modes to their static types (derived from staticFieldConstraints).
var CellularFieldSchema = fieldSchemaByCategory("cellular")

// FieldSchema combines all static fields for inspection helpers (derived from staticFieldConstraints).
var FieldSchema = func() map[string]ValueType {
	m := make(map[string]ValueType, len(staticFieldConstraints))
	for k, fc := range staticFieldConstraints {
		m[k] = fc.Type
	}
	return m
}()

func fieldSchemaByCategory(cat string) map[string]ValueType {
	m := make(map[string]ValueType)
	for k, fc := range staticFieldConstraints {
		if fc.Category == cat {
			m[k] = fc.Type
		}
	}
	return m
}

// ParseProbeField parses on_router_request_{status,body}.<rule_id> or on_device_request_{status,body}.<rule_id>.
func ParseProbeField(name string) (executor string, kind string, ruleID string, ok bool) {
	prefixes := []struct {
		prefix   string
		executor string
		kind     string
	}{
		{"on_router_request_status.", ProbeExecutorRouter, "status"},
		{"on_router_request_body.", ProbeExecutorRouter, "body"},
		{"on_device_request_status.", ProbeExecutorDevice, "status"},
		{"on_device_request_body.", ProbeExecutorDevice, "body"},
	}
	for _, p := range prefixes {
		if strings.HasPrefix(name, p.prefix) {
			rid := name[len(p.prefix):]
			return p.executor, p.kind, rid, true
		}
	}
	return "", "", "", false
}

// IsProbeBodyField reports whether the field name refers to an active HTTP probe body.
func IsProbeBodyField(name string) bool {
	_, kind, _, ok := ParseProbeField(name)
	return ok && kind == "body"
}

// IsProbeStatusField reports whether the field name refers to an active HTTP probe status code.
func IsProbeStatusField(name string) bool {
	_, kind, _, ok := ParseProbeField(name)
	return ok && kind == "status"
}

// ProbeRef uniquely identifies an active HTTP probe target referenced in an AST.
type ProbeRef struct {
	Executor string `json:"executor"` // "router" | "device"
	RuleID   string `json:"rule_id"`
}

// Node is an AST node with static type and source span.
type Node interface {
	NodeSpan() Span
	NodeType() ValueType
}

type LogicalNode struct {
	Op    string // "and" | "or"
	Left  Node
	Right Node
	Span  Span
}

func (n *LogicalNode) NodeSpan() Span      { return n.Span }
func (n *LogicalNode) NodeType() ValueType { return TypeBool }

type NotNode struct {
	Inner Node
	Infix bool
	Span  Span
}

func (n *NotNode) NodeSpan() Span      { return n.Span }
func (n *NotNode) NodeType() ValueType { return TypeBool }

type ParenNode struct {
	Inner Node
	Span  Span
}

func (n *ParenNode) NodeSpan() Span      { return n.Span }
func (n *ParenNode) NodeType() ValueType { return n.Inner.NodeType() }

type CompareNode struct {
	Op           string // eq, ne, lt, le, gt, ge, contains, starts_with, ends_with, matches
	Left         Node
	Right        Node
	CompiledRE   *regexp.Regexp
	FromFunction bool // true if originally parsed as starts_with(f, lit) / ends_with(f, lit) / contains(f, lit)
	Span         Span
}

func (n *CompareNode) NodeSpan() Span      { return n.Span }
func (n *CompareNode) NodeType() ValueType { return TypeBool }

type InNode struct {
	Left  Node
	Items []LiteralNode
	Span  Span
}

func (n *InNode) NodeSpan() Span      { return n.Span }
func (n *InNode) NodeType() ValueType { return TypeBool }

type FieldNode struct {
	Name string
	Type ValueType
	Span Span
}

func (n *FieldNode) NodeSpan() Span      { return n.Span }
func (n *FieldNode) NodeType() ValueType { return n.Type }

type FuncCallNode struct {
	Name string // lower | upper | len
	Arg  Node
	Type ValueType
	Span Span
}

func (n *FuncCallNode) NodeSpan() Span      { return n.Span }
func (n *FuncCallNode) NodeType() ValueType { return n.Type }

type LiteralNode struct {
	Type  ValueType
	Value any    // string | int64 | bool
	Raw   string // original lexeme
	Span  Span
}

func (n *LiteralNode) NodeSpan() Span      { return n.Span }
func (n *LiteralNode) NodeType() ValueType { return n.Type }

// Walk visits every node in the AST depth-first.
func Walk(root Node, fn func(Node)) {
	if root == nil {
		return
	}
	fn(root)
	switch n := root.(type) {
	case *LogicalNode:
		Walk(n.Left, fn)
		Walk(n.Right, fn)
	case *NotNode:
		Walk(n.Inner, fn)
	case *ParenNode:
		Walk(n.Inner, fn)
	case *CompareNode:
		Walk(n.Left, fn)
		Walk(n.Right, fn)
	case *InNode:
		Walk(n.Left, fn)
	case *FuncCallNode:
		Walk(n.Arg, fn)
	}
}

// ReferencedOutboundRuleIDs returns a sorted, deduplicated list of Outbound Webhook rule_ids
// referenced via on_router_request_* or on_device_request_* fields in the AST.
func ReferencedOutboundRuleIDs(root Node) []string {
	seen := make(map[string]struct{})
	Walk(root, func(n Node) {
		if fn, ok := n.(*FieldNode); ok {
			if _, _, rid, isProbe := ParseProbeField(fn.Name); isProbe && rid != "" {
				seen[rid] = struct{}{}
			}
		}
	})
	out := make([]string, 0, len(seen))
	for rid := range seen {
		out = append(out, rid)
	}
	sort.Strings(out)
	return out
}

// ReferencedMonitorRuleIDs extracts sorted unique monitor rule_ids compared against monitor.rule_id
// in forward or reversed CompareNode / InNode predicates.
func ReferencedMonitorRuleIDs(root Node) []string {
	seen := make(map[string]struct{})
	Walk(root, func(n Node) {
		switch node := n.(type) {
		case *CompareNode:
			if node.Op != "eq" && node.Op != "ne" {
				return
			}
			if fn, ok := unwrapFieldNode(node.Left); ok && fn.Name == "monitor.rule_id" {
				if lit, ok := unwrapLiteralNode(node.Right); ok && lit.Type == TypeString {
					if s, ok := lit.Value.(string); ok && s != "" {
						seen[s] = struct{}{}
					}
				}
			}
			if fn, ok := unwrapFieldNode(node.Right); ok && fn.Name == "monitor.rule_id" {
				if lit, ok := unwrapLiteralNode(node.Left); ok && lit.Type == TypeString {
					if s, ok := lit.Value.(string); ok && s != "" {
						seen[s] = struct{}{}
					}
				}
			}
		case *InNode:
			if fn, ok := unwrapFieldNode(node.Left); ok && fn.Name == "monitor.rule_id" {
				for _, it := range node.Items {
					if it.Type == TypeString {
						if s, ok := it.Value.(string); ok && s != "" {
							seen[s] = struct{}{}
						}
					}
				}
			}
		}
	})
	out := make([]string, 0, len(seen))
	for rid := range seen {
		out = append(out, rid)
	}
	sort.Strings(out)
	return out
}

func unwrapFieldNode(n Node) (*FieldNode, bool) {
	for {
		pn, ok := n.(*ParenNode)
		if !ok {
			break
		}
		n = pn.Inner
	}
	fn, ok := n.(*FieldNode)
	return fn, ok
}

func unwrapLiteralNode(n Node) (*LiteralNode, bool) {
	for {
		pn, ok := n.(*ParenNode)
		if !ok {
			break
		}
		n = pn.Inner
	}
	lit, ok := n.(*LiteralNode)
	return lit, ok
}

// ReferencedProbes returns a sorted, deduplicated list of (executor, rule_id) active HTTP probes in the AST.
func ReferencedProbes(root Node) []ProbeRef {
	seen := make(map[ProbeRef]struct{})
	Walk(root, func(n Node) {
		if fn, ok := n.(*FieldNode); ok {
			if exec, _, rid, isProbe := ParseProbeField(fn.Name); isProbe && rid != "" {
				seen[ProbeRef{Executor: exec, RuleID: rid}] = struct{}{}
			}
		}
	})
	out := make([]ProbeRef, 0, len(seen))
	for ref := range seen {
		out = append(out, ref)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Executor != out[j].Executor {
			return out[i].Executor < out[j].Executor
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

// ReferencesCellular reports whether the AST references any cellular.* field.
func ReferencesCellular(root Node) bool {
	found := false
	Walk(root, func(n Node) {
		if fn, ok := n.(*FieldNode); ok && strings.HasPrefix(fn.Name, "cellular.") {
			found = true
		}
	})
	return found
}

// ReferencesESIM reports whether the AST directly references cellular.esim.available.
func ReferencesESIM(root Node) bool {
	found := false
	Walk(root, func(n Node) {
		if fn, ok := n.(*FieldNode); ok && fn.Name == "cellular.esim.available" {
			found = true
		}
	})
	return found
}

// ReferencesSlot2SIM reports whether the AST directly references cellular.slot2.sim_available.
func ReferencesSlot2SIM(root Node) bool {
	found := false
	Walk(root, func(n Node) {
		if fn, ok := n.(*FieldNode); ok && fn.Name == "cellular.slot2.sim_available" {
			found = true
		}
	})
	return found
}

func nodeContainsProbe(n Node) bool {
	found := false
	Walk(n, func(cur Node) {
		if fn, ok := cur.(*FieldNode); ok {
			if _, _, _, isProbe := ParseProbeField(fn.Name); isProbe {
				found = true
			}
		}
	})
	return found
}
