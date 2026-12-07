package dsl

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// ProbeResponse holds the HTTP status code and response body returned by an active HTTP probe executor.
type ProbeResponse struct {
	StatusCode int
	Body       string
	Notice     string
}

// ProbeExecutor executes an active HTTP probe for (executor, webhookRuleID) where executor is "router" or "device".
type ProbeExecutor func(executor string, ruleID string) ProbeResponse

// EvalContext provides SMS, Inbound Webhook, Cellular, and Active HTTP Probe hooks during rule evaluation.
type EvalContext struct {
	// Inbound SMS fields
	SMSBody      string
	SMSSender    string
	SMSSenderTOA string
	SMSSlot      int
	SMSSimName   string
	SMSLength    int

	// Inbound Webhook fields
	WebhookRuleID      string
	WebhookName        string
	WebhookMethod      string
	WebhookBody        string
	WebhookQuery       string
	WebhookContentType string
	WebhookQueryParams map[string][]string
	WebhookHeaders     map[string]string

	// Network Monitor fields
	MonitorRuleID              string
	MonitorName                string
	MonitorStatus              string
	MonitorPrevStatus          string
	MonitorReason              string
	MonitorSlot                int
	MonitorInterface           string
	MonitorConsecutiveFailures int
	MonitorFailedCount         int
	MonitorPassedCount         int
	MonitorLatencyMS           int
	MonitorPacketLossPct       int

	// Cellular fields
	CellularActiveSlot         int
	CellularFailoverEnabled    bool
	CellularRAT                string
	CellularSlot1SIMAvailable  bool
	CellularSlot2SIMAvailable  bool
	CellularESIMAvailable      bool
	CellularSlot1Registered    bool
	CellularSlot2Registered    bool
	CellularSlot1DataAvailable bool
	CellularSlot2DataAvailable bool

	// Active HTTP Probe callback (lazy, memoized per (executor, rule_id) within a single Eval)
	ProbeExec ProbeExecutor
}

// ClauseTrace records per-predicate evaluation outcomes for Dry-Run debugging.
type ClauseTrace struct {
	Expression string   `json:"expression"`
	Result     bool     `json:"result"`
	Skipped    bool     `json:"skipped,omitempty"`
	Notice     string   `json:"notice,omitempty"`
	Captures   []string `json:"captures,omitempty"`
}

// EvalResult holds the overall boolean match, regex capture groups from the first satisfied
// non-negated matches predicate on the winning truth path, and clause traces.
type EvalResult struct {
	Matched  bool          `json:"matched"`
	Captures []string      `json:"captures"`
	Trace    []ClauseTrace `json:"trace"`
}

type triVal uint8

const (
	triFalse triVal = iota
	triTrue
	triUnknown
)

type evalOutcome struct {
	val       triVal
	trueCaps  []string
	falseCaps []string
	notice    string
}

func (o evalOutcome) activeCaps() []string {
	switch o.val {
	case triTrue:
		return o.trueCaps
	case triFalse:
		return o.falseCaps
	default:
		return nil
	}
}

// Eval executes a parsed AST against EvalContext using Kleene 3-valued two-phase deferred evaluation:
// Phase 1 evaluates all passive conditions without firing any active HTTP probes;
// Phase 2 runs only when Phase 1 resolves to Unknown, memoizing each (executor, rule_id) probe once.
func Eval(root Node, ctx EvalContext, sourceExpr string) EvalResult {
	st := &evalState{
		ctx:          ctx,
		src:          sourceExpr,
		passiveCache: make(map[Node]evalOutcome),
		tracedNodes:  make(map[Node]bool),
		probeCache:   make(map[ProbeRef]ProbeResponse),
	}

	// Phase 1: passive three-valued pass (zero active probes)
	outcome := st.evalPassive(root)

	// Phase 2: resolve remaining unknown active-probe branches only if needed
	skipReason := "short-circuited by passive conditions"
	if outcome.val == triUnknown {
		outcome = st.evalActive(root)
		skipReason = "short-circuited by earlier clause"
	}

	// Annotate any active-probe leaf predicates that were short-circuited without execution.
	st.appendSkippedProbeTraces(root, skipReason)

	captures := outcome.trueCaps
	if outcome.val != triTrue || captures == nil {
		captures = []string{}
	}
	return EvalResult{
		Matched:  outcome.val == triTrue,
		Captures: captures,
		Trace:    st.trace,
	}
}

type evalState struct {
	ctx          EvalContext
	src          string
	passiveCache map[Node]evalOutcome
	tracedNodes  map[Node]bool
	probeCache   map[ProbeRef]ProbeResponse
	trace        []ClauseTrace
}

func (s *evalState) evalPassive(n Node) evalOutcome {
	var out evalOutcome
	switch node := n.(type) {
	case *ParenNode:
		out = s.evalPassive(node.Inner)

	case *NotNode:
		if node.Infix {
			if nodeContainsProbe(node.Inner) {
				out = evalOutcome{val: triUnknown}
			} else {
				inner := s.evalLeafWithSuppress(node.Inner, false, true)
				out = invertOutcome(inner)
				s.tracedNodes[node.Inner] = true
				s.recordTrace(node, node.Span, out.val == triTrue, false, inner.notice, nil)
			}
			break
		}
		inner := s.evalPassive(node.Inner)
		out = invertOutcome(inner)

	case *LogicalNode:
		l := s.evalPassive(node.Left)
		r := s.evalPassive(node.Right)
		if node.Op == "and" {
			if l.val == triFalse {
				out = evalOutcome{val: triFalse, falseCaps: l.falseCaps}
			} else if r.val == triFalse {
				out = evalOutcome{val: triFalse, falseCaps: r.falseCaps}
			} else if l.val == triTrue && r.val == triTrue {
				out = evalOutcome{val: triTrue, trueCaps: firstNonNil(l.trueCaps, r.trueCaps)}
			} else {
				out = evalOutcome{val: triUnknown}
			}
		} else { // "or"
			if l.val == triTrue {
				out = evalOutcome{val: triTrue, trueCaps: l.trueCaps}
			} else if r.val == triTrue {
				out = evalOutcome{val: triTrue, trueCaps: r.trueCaps}
			} else if l.val == triFalse && r.val == triFalse {
				out = evalOutcome{val: triFalse, falseCaps: firstNonNil(l.falseCaps, r.falseCaps)}
			} else {
				out = evalOutcome{val: triUnknown}
			}
		}

	case *FieldNode:
		v, _ := s.evalValue(node, false).(bool)
		s.recordTrace(node, node.Span, v, false, "", nil)
		out = evalOutcome{val: boolToTri(v)}

	case *LiteralNode:
		v, _ := node.Value.(bool)
		s.recordTrace(node, node.Span, v, false, "", nil)
		out = evalOutcome{val: boolToTri(v)}

	case *CompareNode:
		if isBoolCompareNode(node) {
			out = s.evalBoolCompare(node, false)
		} else if nodeContainsProbe(node) {
			out = evalOutcome{val: triUnknown}
		} else {
			out = s.evalCompareLeaf(node, false, false)
		}

	case *InNode:
		if nodeContainsProbe(node) {
			out = evalOutcome{val: triUnknown}
		} else {
			out = s.evalInLeaf(node, false, false)
		}
	}
	s.passiveCache[n] = out
	return out
}

func (s *evalState) evalActive(n Node) evalOutcome {
	if cached, ok := s.passiveCache[n]; ok && cached.val != triUnknown {
		return cached
	}

	switch node := n.(type) {
	case *ParenNode:
		return s.evalActive(node.Inner)

	case *NotNode:
		if node.Infix {
			inner := s.evalLeafWithSuppress(node.Inner, true, true)
			out := invertOutcome(inner)
			s.tracedNodes[node.Inner] = true
			s.recordTrace(node, node.Span, out.val == triTrue, false, inner.notice, nil)
			return out
		}
		inner := s.evalActive(node.Inner)
		return invertOutcome(inner)

	case *LogicalNode:
		if node.Op == "and" {
			l := s.evalActive(node.Left)
			if l.val == triFalse {
				return evalOutcome{val: triFalse, falseCaps: l.falseCaps}
			}
			r := s.evalActive(node.Right)
			if r.val == triFalse {
				return evalOutcome{val: triFalse, falseCaps: r.falseCaps}
			}
			return evalOutcome{val: triTrue, trueCaps: firstNonNil(l.trueCaps, r.trueCaps)}
		}
		// "or"
		l := s.evalActive(node.Left)
		if l.val == triTrue {
			return evalOutcome{val: triTrue, trueCaps: l.trueCaps}
		}
		r := s.evalActive(node.Right)
		if r.val == triTrue {
			return evalOutcome{val: triTrue, trueCaps: r.trueCaps}
		}
		return evalOutcome{val: triFalse, falseCaps: firstNonNil(l.falseCaps, r.falseCaps)}

	case *FieldNode:
		v, _ := s.evalValue(node, true).(bool)
		s.recordTrace(node, node.Span, v, false, "", nil)
		return evalOutcome{val: boolToTri(v)}

	case *LiteralNode:
		v, _ := node.Value.(bool)
		s.recordTrace(node, node.Span, v, false, "", nil)
		return evalOutcome{val: boolToTri(v)}

	case *CompareNode:
		if isBoolCompareNode(node) {
			return s.evalBoolCompare(node, true)
		}
		return s.evalCompareLeaf(node, true, false)

	case *InNode:
		return s.evalInLeaf(node, true, false)
	}
	return evalOutcome{val: triFalse}
}

func invertOutcome(inner evalOutcome) evalOutcome {
	switch inner.val {
	case triTrue:
		return evalOutcome{val: triFalse, falseCaps: inner.trueCaps, notice: inner.notice}
	case triFalse:
		return evalOutcome{val: triTrue, trueCaps: inner.falseCaps, notice: inner.notice}
	default:
		return evalOutcome{val: triUnknown}
	}
}

func (s *evalState) evalLeafWithSuppress(n Node, allowProbes bool, suppressTrace bool) evalOutcome {
	switch inner := n.(type) {
	case *CompareNode:
		if isBoolCompareNode(inner) {
			return s.evalBoolCompare(inner, allowProbes)
		}
		return s.evalCompareLeaf(inner, allowProbes, suppressTrace)
	case *InNode:
		return s.evalInLeaf(inner, allowProbes, suppressTrace)
	default:
		if allowProbes {
			return s.evalActive(n)
		}
		return s.evalPassive(n)
	}
}

func isBoolCompareNode(node *CompareNode) bool {
	return (node.Op == "eq" || node.Op == "ne") && node.Left.NodeType() == TypeBool && node.Right.NodeType() == TypeBool
}

func (s *evalState) evalBoolCompare(node *CompareNode, active bool) evalOutcome {
	var l, r evalOutcome
	if active {
		l = s.evalActive(node.Left)
		r = s.evalActive(node.Right)
	} else {
		l = s.evalPassive(node.Left)
		r = s.evalPassive(node.Right)
		if l.val == triUnknown || r.val == triUnknown {
			return evalOutcome{val: triUnknown}
		}
	}

	res := l.val == r.val
	if node.Op == "ne" {
		res = !res
	}
	s.recordTrace(node, node.Span, res, false, "", nil)

	caps := firstNonNil(l.activeCaps(), r.activeCaps())
	if res {
		return evalOutcome{val: triTrue, trueCaps: caps}
	}
	return evalOutcome{val: triFalse, falseCaps: caps}
}

func (s *evalState) evalCompareLeaf(node *CompareNode, allowProbes bool, suppressTrace bool) evalOutcome {
	lv, noticeL := s.evalValueWithNotice(node.Left, allowProbes)
	rv, noticeR := s.evalValueWithNotice(node.Right, allowProbes)
	notice := firstNonEmpty(noticeL, noticeR)

	var res bool
	var caps []string
	switch node.Op {
	case "eq":
		res = lv == rv
	case "ne":
		res = lv != rv
	case "lt":
		res = compareValues(lv, rv) < 0
	case "le":
		res = compareValues(lv, rv) <= 0
	case "gt":
		res = compareValues(lv, rv) > 0
	case "ge":
		res = compareValues(lv, rv) >= 0
	case "contains":
		res = strings.Contains(lv.(string), rv.(string))
	case "starts_with":
		res = strings.HasPrefix(lv.(string), rv.(string))
	case "ends_with":
		res = strings.HasSuffix(lv.(string), rv.(string))
	case "matches":
		matches := node.CompiledRE.FindStringSubmatch(lv.(string))
		if len(matches) > 0 {
			res = true
			if len(matches) > 10 {
				matches = matches[:10]
			}
			caps = matches
		}
	}
	if !suppressTrace {
		s.recordTrace(node, node.Span, res, false, notice, caps)
	}

	if res {
		return evalOutcome{val: triTrue, trueCaps: caps, notice: notice}
	}
	return evalOutcome{val: triFalse, notice: notice}
}

func (s *evalState) evalInLeaf(node *InNode, allowProbes bool, suppressTrace bool) evalOutcome {
	lv, notice := s.evalValueWithNotice(node.Left, allowProbes)
	res := false
	for _, it := range node.Items {
		if lv == it.Value {
			res = true
			break
		}
	}
	if !suppressTrace {
		s.recordTrace(node, node.Span, res, false, notice, nil)
	}
	return evalOutcome{val: boolToTri(res), notice: notice}
}

func (s *evalState) evalValue(n Node, allowProbes bool) any {
	v, _ := s.evalValueWithNotice(n, allowProbes)
	return v
}

func (s *evalState) evalValueWithNotice(n Node, allowProbes bool) (any, string) {
	switch node := n.(type) {
	case *ParenNode:
		return s.evalValueWithNotice(node.Inner, allowProbes)
	case *LiteralNode:
		return node.Value, ""
	case *FieldNode:
		return s.evalField(node.Name, allowProbes)
	case *FuncCallNode:
		argAny, notice := s.evalValueWithNotice(node.Arg, allowProbes)
		arg, _ := argAny.(string)
		switch node.Name {
		case "lower":
			return strings.ToLower(arg), notice
		case "upper":
			return strings.ToUpper(arg), notice
		case "len":
			return int64(utf8.RuneCountInString(arg)), notice
		}
	case *CompareNode, *InNode, *NotNode, *LogicalNode:
		var out evalOutcome
		if allowProbes {
			out = s.evalActive(node)
		} else {
			out = s.evalPassive(node)
		}
		return out.val == triTrue, ""
	}
	return nil, ""
}

func (s *evalState) evalField(name string, allowProbes bool) (any, string) {
	switch name {
	// SMS fields
	case "sms.body":
		return s.ctx.SMSBody, ""
	case "sms.sender":
		return s.ctx.SMSSender, ""
	case "sms.sender.toa":
		return s.ctx.SMSSenderTOA, ""
	case "sms.slot":
		return int64(s.ctx.SMSSlot), ""
	case "sms.sim_name":
		return s.ctx.SMSSimName, ""
	case "sms.length":
		if s.ctx.SMSLength > 0 {
			return int64(s.ctx.SMSLength), ""
		}
		return int64(utf8.RuneCountInString(s.ctx.SMSBody)), ""

	// Inbound Webhook static fields
	case "webhook.rule_id":
		return s.ctx.WebhookRuleID, ""
	case "webhook.name":
		return s.ctx.WebhookName, ""
	case "webhook.method":
		return s.ctx.WebhookMethod, ""
	case "webhook.body":
		return s.ctx.WebhookBody, ""
	case "webhook.query":
		return s.ctx.WebhookQuery, ""
	case "webhook.content_type":
		return s.ctx.WebhookContentType, ""

	// Network Monitor fields
	case "monitor.rule_id":
		return s.ctx.MonitorRuleID, ""
	case "monitor.name":
		return s.ctx.MonitorName, ""
	case "monitor.status":
		return s.ctx.MonitorStatus, ""
	case "monitor.prev_status":
		return s.ctx.MonitorPrevStatus, ""
	case "monitor.reason":
		return s.ctx.MonitorReason, ""
	case "monitor.slot":
		return int64(s.ctx.MonitorSlot), ""
	case "monitor.interface":
		return s.ctx.MonitorInterface, ""
	case "monitor.consecutive_failures":
		return int64(s.ctx.MonitorConsecutiveFailures), ""
	case "monitor.failed_count":
		return int64(s.ctx.MonitorFailedCount), ""
	case "monitor.passed_count":
		return int64(s.ctx.MonitorPassedCount), ""
	case "monitor.latency_ms":
		return int64(s.ctx.MonitorLatencyMS), ""
	case "monitor.packet_loss_pct":
		return int64(s.ctx.MonitorPacketLossPct), ""

	// Cellular fields
	case "cellular.active_slot":
		return int64(s.ctx.CellularActiveSlot), ""
	case "cellular.failover_enabled":
		return s.ctx.CellularFailoverEnabled, ""
	case "cellular.rat":
		return s.ctx.CellularRAT, ""
	case "cellular.slot1.sim_available":
		return s.ctx.CellularSlot1SIMAvailable, ""
	case "cellular.slot2.sim_available":
		return s.ctx.CellularSlot2SIMAvailable, ""
	case "cellular.esim.available":
		return s.ctx.CellularESIMAvailable, ""
	case "cellular.slot1.registered":
		return s.ctx.CellularSlot1Registered, ""
	case "cellular.slot2.registered":
		return s.ctx.CellularSlot2Registered, ""
	case "cellular.slot1.data_available":
		return s.ctx.CellularSlot1DataAvailable, ""
	case "cellular.slot2.data_available":
		return s.ctx.CellularSlot2DataAvailable, ""
	}

	if strings.HasPrefix(name, "webhook.query.") {
		param := name[len("webhook.query."):]
		if vals := s.ctx.WebhookQueryParams[param]; len(vals) > 0 {
			return vals[0], ""
		}
		return "", ""
	}
	if strings.HasPrefix(name, "webhook.header.") {
		hdr := strings.ToLower(name[len("webhook.header."):])
		return lookupWebhookHeader(s.ctx.WebhookHeaders, hdr), ""
	}

	if executor, kind, ruleID, isProbe := ParseProbeField(name); isProbe {
		if !allowProbes {
			if kind == "status" {
				return int64(0), ""
			}
			return "", ""
		}
		resp := s.execProbeMemoized(executor, ruleID)
		if kind == "status" {
			return int64(resp.StatusCode), resp.Notice
		}
		return resp.Body, resp.Notice
	}

	return nil, ""
}

func (s *evalState) execProbeMemoized(executor, ruleID string) ProbeResponse {
	key := ProbeRef{Executor: executor, RuleID: ruleID}
	if cached, ok := s.probeCache[key]; ok {
		return cached
	}
	var resp ProbeResponse
	if s.ctx.ProbeExec != nil {
		resp = s.ctx.ProbeExec(executor, ruleID)
	}
	s.probeCache[key] = resp
	return resp
}

func lookupWebhookHeader(headers map[string]string, normalizedName string) string {
	if len(headers) == 0 {
		return ""
	}
	// normalizedName uses underscores; match case-insensitively with _ <-> -
	dashVariant := strings.ReplaceAll(normalizedName, "_", "-")
	underscoreVariant := strings.ReplaceAll(normalizedName, "-", "_")
	for k, v := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == dashVariant || lk == underscoreVariant || strings.ReplaceAll(lk, "-", "_") == underscoreVariant {
			return v
		}
	}
	return ""
}

func (s *evalState) appendSkippedProbeTraces(root Node, reason string) {
	Walk(root, func(n Node) {
		switch node := n.(type) {
		case *NotNode:
			if node.Infix && nodeContainsProbe(node) && !s.tracedNodes[node] {
				s.tracedNodes[node.Inner] = true
				s.recordTrace(node, node.Span, false, true, reason, nil)
			}
		case *CompareNode:
			if nodeContainsProbe(node) && !s.tracedNodes[node] {
				s.recordTrace(node, node.Span, false, true, reason, nil)
			}
		case *InNode:
			if nodeContainsProbe(node) && !s.tracedNodes[node] {
				s.recordTrace(node, node.Span, false, true, reason, nil)
			}
		}
	})
}

func (s *evalState) recordTrace(node Node, sp Span, res bool, skipped bool, notice string, caps []string) {
	if s.tracedNodes[node] {
		return
	}
	s.tracedNodes[node] = true
	expr := ""
	if sp.Start >= 0 && sp.End <= len(s.src) && sp.Start < sp.End {
		expr = s.src[sp.Start:sp.End]
	} else {
		expr = fmt.Sprintf("[%d:%d]", sp.Start, sp.End)
	}
	s.trace = append(s.trace, ClauseTrace{
		Expression: expr,
		Result:     res,
		Skipped:    skipped,
		Notice:     notice,
		Captures:   caps,
	})
}

func boolToTri(b bool) triVal {
	if b {
		return triTrue
	}
	return triFalse
}

func firstNonNil(a, b []string) []string {
	if len(a) > 0 {
		return a
	}
	return b
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func compareValues(a, b any) int {
	switch av := a.(type) {
	case int64:
		bv := b.(int64)
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
		return 0
	case string:
		bv := b.(string)
		return strings.Compare(av, bv)
	}
	return 0
}
