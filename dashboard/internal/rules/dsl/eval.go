package dsl

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// EvalContext provides SMS and cellular state values during rule evaluation.
type EvalContext struct {
	SMSBody                 string
	SMSSender               string
	SMSSenderTOA            string
	SMSSlot                 int
	SMSSimName              string
	SMSLength               int
	CellularActiveSlot      int
	CellularFailoverEnabled bool
	CellularRAT             string
}

// ClauseTrace records per-predicate evaluation outcomes for Dry-Run debugging.
type ClauseTrace struct {
	Expression string   `json:"expression"`
	Result     bool     `json:"result"`
	Captures   []string `json:"captures,omitempty"`
}

// EvalResult holds the overall boolean match, regex capture groups from the first satisfied
// non-negated matches predicate, and clause traces.
type EvalResult struct {
	Matched  bool          `json:"matched"`
	Captures []string      `json:"captures"`
	Trace    []ClauseTrace `json:"trace"`
}

// Eval executes a parsed AST against EvalContext.
func Eval(root Node, ctx EvalContext, sourceExpr string) EvalResult {
	st := &evalState{
		ctx: ctx,
		src: sourceExpr,
	}
	res := st.evalBool(root, false)
	if st.captures == nil {
		st.captures = []string{}
	}
	return EvalResult{
		Matched:  res,
		Captures: st.captures,
		Trace:    st.trace,
	}
}

type evalState struct {
	ctx            EvalContext
	src            string
	captures       []string
	capturesLocked bool
	trace          []ClauseTrace
}

func (s *evalState) evalBool(n Node, negated bool) bool {
	switch node := n.(type) {
	case *ParenNode:
		return s.evalBool(node.Inner, negated)
	case *NotNode:
		return !s.evalBool(node.Inner, !negated)
	case *LogicalNode:
		if node.Op == "and" {
			l := s.evalBool(node.Left, negated)
			if !l {
				return false
			}
			return s.evalBool(node.Right, negated)
		}
		l := s.evalBool(node.Left, negated)
		if l {
			return true
		}
		return s.evalBool(node.Right, negated)

	case *FieldNode:
		v, _ := s.evalValue(node).(bool)
		s.addTrace(node.Span, v, nil)
		return v

	case *LiteralNode:
		v, _ := node.Value.(bool)
		s.addTrace(node.Span, v, nil)
		return v

	case *CompareNode:
		lv := s.evalValue(node.Left)
		rv := s.evalValue(node.Right)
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
				if !negated && !s.capturesLocked {
					s.captures = matches
					s.capturesLocked = true
				}
			}
		}
		s.addTrace(node.Span, res, caps)
		return res

	case *InNode:
		lv := s.evalValue(node.Left)
		res := false
		for _, it := range node.Items {
			if lv == it.Value {
				res = true
				break
			}
		}
		s.addTrace(node.Span, res, nil)
		return res
	}
	return false
}

func (s *evalState) evalValue(n Node) any {
	switch node := n.(type) {
	case *ParenNode:
		return s.evalValue(node.Inner)
	case *LiteralNode:
		return node.Value
	case *FieldNode:
		switch node.Name {
		case "sms.body":
			return s.ctx.SMSBody
		case "sms.sender":
			return s.ctx.SMSSender
		case "sms.sender.toa":
			return s.ctx.SMSSenderTOA
		case "sms.slot":
			return int64(s.ctx.SMSSlot)
		case "sms.sim_name":
			return s.ctx.SMSSimName
		case "sms.length":
			if s.ctx.SMSLength > 0 {
				return int64(s.ctx.SMSLength)
			}
			return int64(utf8.RuneCountInString(s.ctx.SMSBody))
		case "cellular.active_slot":
			return int64(s.ctx.CellularActiveSlot)
		case "cellular.failover_enabled":
			return s.ctx.CellularFailoverEnabled
		case "cellular.rat":
			return s.ctx.CellularRAT
		}
	case *FuncCallNode:
		arg, _ := s.evalValue(node.Arg).(string)
		switch node.Name {
		case "lower":
			return strings.ToLower(arg)
		case "upper":
			return strings.ToUpper(arg)
		case "len":
			return int64(utf8.RuneCountInString(arg))
		}
	case *CompareNode, *InNode, *NotNode, *LogicalNode:
		return s.evalBool(node, false)
	}
	return nil
}

func (s *evalState) addTrace(sp Span, res bool, caps []string) {
	expr := ""
	if sp.Start >= 0 && sp.End <= len(s.src) && sp.Start < sp.End {
		expr = s.src[sp.Start:sp.End]
	} else {
		expr = fmt.Sprintf("[%d:%d]", sp.Start, sp.End)
	}
	s.trace = append(s.trace, ClauseTrace{
		Expression: expr,
		Result:     res,
		Captures:   caps,
	})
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
