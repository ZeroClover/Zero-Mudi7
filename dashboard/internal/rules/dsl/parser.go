package dsl

import (
	"fmt"
	"regexp"
	"strings"
)

type polarityResult struct {
	leaf    Node
	negated bool
	ok      bool
}

// Parser parses and type-checks a wirefilter expression into an executable AST under a ParseContext.
type Parser struct {
	tokens        []Token
	pos           int
	pctx          ParseContext
	polarityCache map[Node]polarityResult
}

// Parse lexes, parses, and statically type-checks an inbound_sms rule expression (legacy default context).
func Parse(expr string) (Node, *Diagnostic) {
	return ParseForContext(expr, ParseContext{
		Kind:                 KindTrigger,
		TriggerSource:        TriggerSourceInboundSMS,
		SkipOutboundIDLookup: true,
	})
}

// ParseForContext lexes, parses, and statically validates a rule expression for the given rule context.
func ParseForContext(expr string, pctx ParseContext) (Node, *Diagnostic) {
	pctx = normalizeParseContext(pctx)
	tokens, diag := Lex(expr)
	if diag != nil {
		return nil, diag
	}
	if len(tokens) == 1 && tokens[0].Kind == TokEOF {
		return nil, &Diagnostic{Start: 0, End: 0, Message: "expression cannot be empty"}
	}
	p := &Parser{tokens: tokens, pctx: pctx, polarityCache: make(map[Node]polarityResult)}
	node, diag := p.parseOr()
	if diag != nil {
		return nil, diag
	}
	if p.peek().Kind != TokEOF {
		tok := p.peek()
		return nil, &Diagnostic{Start: tok.Span.Start, End: tok.Span.End, Message: fmt.Sprintf("unexpected token %q", tok.Lexeme)}
	}
	if node.NodeType() != TypeBool {
		sp := node.NodeSpan()
		return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: fmt.Sprintf("top-level expression must evaluate to Bool, got %s", node.NodeType())}
	}
	return node, nil
}

func (p *Parser) peek() Token {
	return p.peekAt(0)
}

func (p *Parser) peekAt(offset int) Token {
	idx := p.pos + offset
	if idx >= len(p.tokens) {
		return p.tokens[len(p.tokens)-1]
	}
	return p.tokens[idx]
}

func (p *Parser) next() Token {
	t := p.peek()
	if p.pos < len(p.tokens)-1 {
		p.pos++
	}
	return t
}

func (p *Parser) parseOr() (Node, *Diagnostic) {
	left, diag := p.parseAnd()
	if diag != nil {
		return nil, diag
	}
	for p.peek().Kind == TokOr {
		p.next()
		right, diag := p.parseAnd()
		if diag != nil {
			return nil, diag
		}
		if left.NodeType() != TypeBool || right.NodeType() != TypeBool {
			sp := Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End}
			return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: "'or' requires Bool operands"}
		}
		left = &LogicalNode{
			Op:    "or",
			Left:  left,
			Right: right,
			Span:  Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End},
		}
	}
	return left, nil
}

func (p *Parser) parseAnd() (Node, *Diagnostic) {
	left, diag := p.parseNot()
	if diag != nil {
		return nil, diag
	}
	for p.peek().Kind == TokAnd {
		p.next()
		right, diag := p.parseNot()
		if diag != nil {
			return nil, diag
		}
		if left.NodeType() != TypeBool || right.NodeType() != TypeBool {
			sp := Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End}
			return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: "'and' requires Bool operands"}
		}
		left = &LogicalNode{
			Op:    "and",
			Left:  left,
			Right: right,
			Span:  Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End},
		}
	}
	return left, nil
}

func (p *Parser) parseNot() (Node, *Diagnostic) {
	if p.peek().Kind == TokNot {
		op := p.next()
		inner, diag := p.parseNot()
		if diag != nil {
			return nil, diag
		}
		if inner.NodeType() != TypeBool {
			sp := inner.NodeSpan()
			return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: "'not' requires a Bool operand"}
		}
		notNode := &NotNode{
			Inner: inner,
			Span:  Span{Start: op.Span.Start, End: inner.NodeSpan().End},
		}
		if diag := p.validateLeafPolarity(notNode); diag != nil {
			return nil, diag
		}
		return notNode, nil
	}
	return p.parseComparison()
}

func (p *Parser) parseComparison() (Node, *Diagnostic) {
	left, diag := p.parsePrimary()
	if diag != nil {
		return nil, diag
	}

	tok := p.peek()
	switch tok.Kind {
	case TokNot:
		// Infix negation: field not in {...} | field not matches "..." | field not contains "..." | not starts_with | not ends_with
		nextTok := p.peekAt(1)
		switch nextTok.Kind {
		case TokIn:
			p.next() // consume 'not'
			inNode, diag := p.parseInSuffix(left, true)
			if diag != nil {
				return nil, diag
			}
			return &NotNode{
				Inner: inNode,
				Infix: true,
				Span:  inNode.NodeSpan(),
			}, nil
		case TokMatches:
			p.next() // consume 'not'
			cmpNode, diag := p.parseMatchesSuffix(left, true)
			if diag != nil {
				return nil, diag
			}
			return &NotNode{
				Inner: cmpNode,
				Infix: true,
				Span:  cmpNode.NodeSpan(),
			}, nil
		case TokContains, TokStartsWith, TokEndsWith:
			p.next() // consume 'not'
			opTok := p.next()
			right, diag := p.parsePrimary()
			if diag != nil {
				return nil, diag
			}
			op := canonicalStringOp(opTok.Kind)
			sp := Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End}
			cmpNode, diag := p.buildStringPredicate(op, left, right, true, false, sp)
			if diag != nil {
				return nil, diag
			}
			return &NotNode{
				Inner: cmpNode,
				Infix: true,
				Span:  sp,
			}, nil
		default:
			return nil, &Diagnostic{
				Start:   tok.Span.Start,
				End:     tok.Span.End,
				Message: "infix 'not' must be followed by 'in', 'matches', 'contains', 'starts_with', or 'ends_with'",
			}
		}

	case TokEq, TokNe, TokLt, TokLe, TokGt, TokGe:
		p.next()
		right, diag := p.parsePrimary()
		if diag != nil {
			return nil, diag
		}
		op := canonicalCompareOp(tok.Kind)
		sp := Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End}
		if left.NodeType() != right.NodeType() {
			return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: fmt.Sprintf("type mismatch: cannot compare %s with %s", left.NodeType(), right.NodeType())}
		}
		if fn, ok := isDirectBoolField(left); ok {
			return nil, &Diagnostic{
				Start:   sp.Start,
				End:     sp.End,
				Message: fmt.Sprintf("operator %q is not allowed on Bool field %q; use bare %q or \"not %s\"", op, fn.Name, fn.Name, fn.Name),
			}
		}
		if fn, ok := isDirectBoolField(right); ok {
			return nil, &Diagnostic{
				Start:   sp.Start,
				End:     sp.End,
				Message: fmt.Sprintf("operator %q is not allowed on Bool field %q; use bare %q or \"not %s\"", op, fn.Name, fn.Name, fn.Name),
			}
		}
		if diag := checkOperandAllowedOp(resolveOperandConstraint(left), op, sp); diag != nil {
			return nil, diag
		}
		if diag := checkOperandAllowedOp(resolveOperandConstraint(right), flipCompareOp(op), sp); diag != nil {
			return nil, diag
		}
		if (op == "lt" || op == "le" || op == "gt" || op == "ge") && left.NodeType() != TypeInt {
			return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: fmt.Sprintf("operator %q is only supported on Int operands, got %s", op, left.NodeType())}
		}
		if diag := checkClosedEnumLiteral(resolveOperandConstraint(left), right); diag != nil {
			return nil, diag
		}
		if diag := checkClosedEnumLiteral(resolveOperandConstraint(right), left); diag != nil {
			return nil, diag
		}
		cmp := &CompareNode{
			Op:    op,
			Left:  left,
			Right: right,
			Span:  sp,
		}
		if left.NodeType() == TypeBool {
			if diag := p.validateLeafPolarity(cmp); diag != nil {
				return nil, diag
			}
		}
		return cmp, nil

	case TokContains, TokStartsWith, TokEndsWith:
		p.next()
		right, diag := p.parsePrimary()
		if diag != nil {
			return nil, diag
		}
		op := canonicalStringOp(tok.Kind)
		sp := Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End}
		return p.buildStringPredicate(op, left, right, false, false, sp)

	case TokMatches:
		return p.parseMatchesSuffix(left, false)

	case TokIn:
		return p.parseInSuffix(left, false)
	}

	return left, nil
}

func (p *Parser) buildStringPredicate(op string, left Node, right Node, negated bool, fromFunction bool, sp Span) (*CompareNode, *Diagnostic) {
	if left.NodeType() != TypeString || right.NodeType() != TypeString {
		return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: fmt.Sprintf("operator %q requires String operands (got %s and %s)", op, left.NodeType(), right.NodeType())}
	}
	effOp := op
	if negated {
		effOp = "!" + op
	}
	if diag := checkOperandAllowedOp(resolveOperandConstraint(left), effOp, sp); diag != nil {
		return nil, diag
	}
	if diag := checkOperandAllowedOp(resolveOperandConstraint(right), effOp, sp); diag != nil {
		return nil, diag
	}
	return &CompareNode{
		Op:           op,
		Left:         left,
		Right:        right,
		FromFunction: fromFunction,
		Span:         sp,
	}, nil
}

func (p *Parser) parseMatchesSuffix(left Node, negated bool) (Node, *Diagnostic) {
	p.next() // consume 'matches'
	right, diag := p.parsePrimary()
	if diag != nil {
		return nil, diag
	}
	sp := Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End}
	if left.NodeType() != TypeString {
		lSpan := left.NodeSpan()
		return nil, &Diagnostic{Start: lSpan.Start, End: lSpan.End, Message: fmt.Sprintf("'matches' requires String left operand, got %s", left.NodeType())}
	}
	effOp := "matches"
	if negated {
		effOp = "!matches"
	}
	if diag := checkOperandAllowedOp(resolveOperandConstraint(left), effOp, sp); diag != nil {
		return nil, diag
	}
	if diag := checkOperandAllowedOp(resolveOperandConstraint(right), effOp, sp); diag != nil {
		return nil, diag
	}
	lit, ok := right.(*LiteralNode)
	if !ok || lit.Type != TypeString {
		rSpan := right.NodeSpan()
		return nil, &Diagnostic{Start: rSpan.Start, End: rSpan.End, Message: "'matches' requires a String regex literal"}
	}
	re, err := regexp.Compile(lit.Value.(string))
	if err != nil {
		lSpan := lit.NodeSpan()
		return nil, &Diagnostic{Start: lSpan.Start, End: lSpan.End, Message: fmt.Sprintf("invalid RE2 regular expression: %v", err)}
	}
	return &CompareNode{
		Op:         "matches",
		Left:       left,
		Right:      right,
		CompiledRE: re,
		Span:       sp,
	}, nil
}

func (p *Parser) parseInSuffix(left Node, negated bool) (Node, *Diagnostic) {
	p.next() // consume 'in'
	if left.NodeType() != TypeString && left.NodeType() != TypeInt {
		sp := left.NodeSpan()
		return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: fmt.Sprintf("'in' requires String or Int operand, got %s", left.NodeType())}
	}
	lbrace := p.peek()
	if lbrace.Kind != TokLBrace {
		return nil, &Diagnostic{Start: lbrace.Span.Start, End: lbrace.Span.End, Message: "expected '{' after 'in'"}
	}
	p.next()
	var items []LiteralNode
	for p.peek().Kind != TokRBrace {
		if p.peek().Kind == TokEOF {
			return nil, &Diagnostic{Start: lbrace.Span.Start, End: p.peek().Span.End, Message: "unterminated set literal '{...}'"}
		}
		if p.peek().Kind == TokComma {
			p.next()
			continue
		}
		itemTok := p.next()
		var lit LiteralNode
		switch itemTok.Kind {
		case TokString:
			lit = LiteralNode{Type: TypeString, Value: itemTok.Value, Raw: itemTok.Lexeme, Span: itemTok.Span}
		case TokInt:
			lit = LiteralNode{Type: TypeInt, Value: itemTok.Value, Raw: itemTok.Lexeme, Span: itemTok.Span}
		default:
			return nil, &Diagnostic{Start: itemTok.Span.Start, End: itemTok.Span.End, Message: "set items must be String or Int literals"}
		}
		if lit.Type != left.NodeType() {
			return nil, &Diagnostic{Start: lit.Span.Start, End: lit.Span.End, Message: fmt.Sprintf("set element type %s does not match left operand %s", lit.Type, left.NodeType())}
		}
		items = append(items, lit)
	}
	rbrace := p.next()
	if len(items) == 0 {
		return nil, &Diagnostic{Start: lbrace.Span.Start, End: rbrace.Span.End, Message: "set literal cannot be empty"}
	}
	sp := Span{Start: left.NodeSpan().Start, End: rbrace.Span.End}
	effOp := "in"
	if negated {
		effOp = "!in"
	}
	lc := resolveOperandConstraint(left)
	if diag := checkOperandAllowedOp(lc, effOp, sp); diag != nil {
		return nil, diag
	}
	if lc != nil && lc.Constraint.HasClosedEnum() {
		for i := range items {
			it := items[i]
			if diag := checkClosedEnumLiteral(lc, &it); diag != nil {
				return nil, diag
			}
		}
	}
	return &InNode{
		Left:  left,
		Items: items,
		Span:  sp,
	}, nil
}

func (p *Parser) parsePrimary() (Node, *Diagnostic) {
	tok := p.peek()
	switch tok.Kind {
	case TokLParen:
		lp := p.next()
		inner, diag := p.parseOr()
		if diag != nil {
			return nil, diag
		}
		rp := p.peek()
		if rp.Kind != TokRParen {
			return nil, &Diagnostic{Start: lp.Span.Start, End: rp.Span.End, Message: "expected closing ')'"}
		}
		p.next()
		return &ParenNode{Inner: inner, Span: Span{Start: lp.Span.Start, End: rp.Span.End}}, nil

	case TokString:
		p.next()
		return &LiteralNode{Type: TypeString, Value: tok.Value, Raw: tok.Lexeme, Span: tok.Span}, nil

	case TokInt:
		p.next()
		return &LiteralNode{Type: TypeInt, Value: tok.Value, Raw: tok.Lexeme, Span: tok.Span}, nil

	case TokBool:
		p.next()
		return &LiteralNode{Type: TypeBool, Value: tok.Value, Raw: tok.Lexeme, Span: tok.Span}, nil

	case TokStartsWith, TokEndsWith, TokContains:
		fnTok := p.next()
		if p.peek().Kind != TokLParen {
			return nil, &Diagnostic{Start: fnTok.Span.Start, End: p.peek().Span.End, Message: fmt.Sprintf("expected '(' after %s", fnTok.Lexeme)}
		}
		p.next()
		arg1, diag := p.parsePrimary()
		if diag != nil {
			return nil, diag
		}
		if p.peek().Kind != TokComma {
			return nil, &Diagnostic{Start: p.peek().Span.Start, End: p.peek().Span.End, Message: "expected ',' between function arguments"}
		}
		p.next()
		arg2, diag := p.parsePrimary()
		if diag != nil {
			return nil, diag
		}
		rp := p.peek()
		if rp.Kind != TokRParen {
			return nil, &Diagnostic{Start: fnTok.Span.Start, End: rp.Span.End, Message: "expected ')' closing function call"}
		}
		p.next()
		sp := Span{Start: fnTok.Span.Start, End: rp.Span.End}
		return p.buildStringPredicate(canonicalStringOp(fnTok.Kind), arg1, arg2, false, true, sp)

	case TokIdent:
		p.next()
		// Function call: lower(...), upper(...), len(...)
		if p.peek().Kind == TokLParen {
			if tok.Lexeme != "lower" && tok.Lexeme != "upper" && tok.Lexeme != "len" {
				return nil, &Diagnostic{Start: tok.Span.Start, End: tok.Span.End, Message: fmt.Sprintf("unknown function %q", tok.Lexeme)}
			}
			p.next()
			arg, diag := p.parsePrimary()
			if diag != nil {
				return nil, diag
			}
			rp := p.peek()
			if rp.Kind != TokRParen {
				return nil, &Diagnostic{Start: tok.Span.Start, End: rp.Span.End, Message: "expected ')'"}
			}
			p.next()
			sp := Span{Start: tok.Span.Start, End: rp.Span.End}
			if arg.NodeType() != TypeString {
				return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: fmt.Sprintf("function %s() requires String argument, got %s", tok.Lexeme, arg.NodeType())}
			}
			if oc := resolveOperandConstraint(arg); oc != nil && !oc.Constraint.AllowTransforms {
				return nil, &Diagnostic{
					Start:   sp.Start,
					End:     sp.End,
					Message: fmt.Sprintf("function %s() is not allowed on %q", tok.Lexeme, oc.Label),
				}
			}
			var retType ValueType
			switch tok.Lexeme {
			case "lower", "upper":
				retType = TypeString
			case "len":
				retType = TypeInt
			}
			return &FuncCallNode{
				Name: tok.Lexeme,
				Arg:  arg,
				Type: retType,
				Span: sp,
			}, nil
		}

		ft, diag := p.resolveField(tok)
		if diag != nil {
			return nil, diag
		}
		return &FieldNode{Name: tok.Lexeme, Type: ft, Span: tok.Span}, nil

	default:
		return nil, &Diagnostic{Start: tok.Span.Start, End: tok.Span.End, Message: fmt.Sprintf("unexpected token %q", tok.Lexeme)}
	}
}

func (p *Parser) resolveField(tok Token) (ValueType, *Diagnostic) {
	name := tok.Lexeme

	// 1. Cellular fields (allowed in all rule modes)
	if ft, ok := CellularFieldSchema[name]; ok {
		return ft, nil
	}

	// 2. Inbound SMS fields (only in trigger + inbound_sms)
	if ft, ok := SMSFieldSchema[name]; ok {
		if p.pctx.Kind == KindSchedule {
			return TypeUnknown, &Diagnostic{
				Start:   tok.Span.Start,
				End:     tok.Span.End,
				Message: fmt.Sprintf("field %q is unavailable in scheduled rules (inbound SMS and inbound webhook fields are forbidden)", name),
			}
		}
		if p.pctx.TriggerSource != TriggerSourceInboundSMS {
			return TypeUnknown, &Diagnostic{
				Start:   tok.Span.Start,
				End:     tok.Span.End,
				Message: fmt.Sprintf("field %q is only available in inbound_sms trigger rules", name),
			}
		}
		return ft, nil
	}

	// 3. Inbound Webhook fields (only in trigger + inbound_webhook)
	if strings.HasPrefix(name, "webhook.") {
		if p.pctx.Kind == KindSchedule {
			return TypeUnknown, &Diagnostic{
				Start:   tok.Span.Start,
				End:     tok.Span.End,
				Message: fmt.Sprintf("field %q is unavailable in scheduled rules (inbound SMS and inbound webhook fields are forbidden)", name),
			}
		}
		if p.pctx.TriggerSource != TriggerSourceInboundWebhook {
			return TypeUnknown, &Diagnostic{
				Start:   tok.Span.Start,
				End:     tok.Span.End,
				Message: fmt.Sprintf("field %q is only available in inbound_webhook trigger rules", name),
			}
		}
		if ft, ok := WebhookFieldSchema[name]; ok {
			return ft, nil
		}
		if strings.HasPrefix(name, "webhook.query.") {
			param := name[len("webhook.query."):]
			if !reDynamicKey.MatchString(param) {
				return TypeUnknown, &Diagnostic{
					Start:   tok.Span.Start,
					End:     tok.Span.End,
					Message: fmt.Sprintf("invalid webhook query parameter name %q (expected [a-zA-Z0-9_]+)", param),
				}
			}
			if fc, ok := LookupFieldConstraint(name); ok {
				return fc.Type, nil
			}
			return TypeString, nil
		}
		if strings.HasPrefix(name, "webhook.header.") {
			hdr := name[len("webhook.header."):]
			if !reDynamicKey.MatchString(hdr) {
				return TypeUnknown, &Diagnostic{
					Start:   tok.Span.Start,
					End:     tok.Span.End,
					Message: fmt.Sprintf("invalid webhook header name %q (expected [a-zA-Z0-9_]+)", hdr),
				}
			}
			lowered := strings.ToLower(hdr)
			if lowered == "authorization" || lowered == "proxy_authorization" || lowered == "cookie" {
				return TypeUnknown, &Diagnostic{
					Start:   tok.Span.Start,
					End:     tok.Span.End,
					Message: fmt.Sprintf("header %q is forbidden in rule expressions for security", lowered),
				}
			}
			if fc, ok := LookupFieldConstraint(name); ok {
				return fc.Type, nil
			}
			return TypeString, nil
		}
		return TypeUnknown, &Diagnostic{
			Start:   tok.Span.Start,
			End:     tok.Span.End,
			Message: fmt.Sprintf("unknown webhook field %q", name),
		}
	}

	// 3b. Network Monitor fields (only in trigger + network_monitor)
	if strings.HasPrefix(name, "monitor.") {
		if p.pctx.Kind == KindSchedule {
			return TypeUnknown, &Diagnostic{
				Start:   tok.Span.Start,
				End:     tok.Span.End,
				Message: fmt.Sprintf("field %q is unavailable in scheduled rules (trigger-source fields are forbidden)", name),
			}
		}
		if p.pctx.TriggerSource != TriggerSourceNetworkMonitor {
			return TypeUnknown, &Diagnostic{
				Start:   tok.Span.Start,
				End:     tok.Span.End,
				Message: fmt.Sprintf("field %q is only available in network_monitor trigger rules", name),
			}
		}
		if ft, ok := MonitorFieldSchema[name]; ok {
			return ft, nil
		}
		return TypeUnknown, &Diagnostic{
			Start:   tok.Span.Start,
			End:     tok.Span.End,
			Message: fmt.Sprintf("unknown monitor field %q", name),
		}
	}

	// 4. Active HTTP probe fields (allowed in all rule modes)
	if _, _, ruleID, isProbe := ParseProbeField(name); isProbe {
		if len(ruleID) < 1 || len(ruleID) > 64 || !reRuleID.MatchString(ruleID) {
			return TypeUnknown, &Diagnostic{
				Start:   tok.Span.Start,
				End:     tok.Span.End,
				Message: fmt.Sprintf("invalid outbound webhook rule_id %q in field %q", ruleID, name),
			}
		}
		if !p.pctx.SkipOutboundIDLookup {
			if _, exists := p.pctx.OutboundRuleIDs[ruleID]; !exists {
				return TypeUnknown, &Diagnostic{
					Start:   tok.Span.Start,
					End:     tok.Span.End,
					Message: fmt.Sprintf("unknown outbound webhook rule_id %q", ruleID),
				}
			}
		}
		if fc, ok := LookupFieldConstraint(name); ok {
			return fc.Type, nil
		}
		return TypeUnknown, &Diagnostic{
			Start:   tok.Span.Start,
			End:     tok.Span.End,
			Message: fmt.Sprintf("unknown field %q", name),
		}
	}

	return TypeUnknown, &Diagnostic{
		Start:   tok.Span.Start,
		End:     tok.Span.End,
		Message: fmt.Sprintf("unknown field %q", name),
	}
}

func canonicalCompareOp(k TokenKind) string {
	switch k {
	case TokEq:
		return "eq"
	case TokNe:
		return "ne"
	case TokLt:
		return "lt"
	case TokLe:
		return "le"
	case TokGt:
		return "gt"
	case TokGe:
		return "ge"
	default:
		return ""
	}
}

func canonicalStringOp(k TokenKind) string {
	switch k {
	case TokContains:
		return "contains"
	case TokStartsWith:
		return "starts_with"
	case TokEndsWith:
		return "ends_with"
	default:
		return ""
	}
}

func isDirectBoolField(n Node) (*FieldNode, bool) {
	for {
		switch x := n.(type) {
		case *ParenNode:
			n = x.Inner
		case *NotNode:
			n = x.Inner
		case *FieldNode:
			if x.Type == TypeBool {
				return x, true
			}
			return nil, false
		default:
			return nil, false
		}
	}
}

func flipCompareOp(op string) string {
	switch op {
	case "lt":
		return "gt"
	case "le":
		return "ge"
	case "gt":
		return "lt"
	case "ge":
		return "le"
	default:
		return op
	}
}

func checkOperandAllowedOp(oc *OperandConstraint, op string, sp Span) *Diagnostic {
	if oc == nil {
		return nil
	}
	if oc.Constraint.AllowsOp(op) {
		return nil
	}
	return &Diagnostic{
		Start:   sp.Start,
		End:     sp.End,
		Message: fmt.Sprintf("operator %q is not allowed for %s (allowed: %s)", formatOpForDiagnostic(op), oc.Label, oc.Constraint.FormatAllowedOps()),
	}
}

func checkClosedEnumLiteral(oc *OperandConstraint, operand Node) *Diagnostic {
	if oc == nil || !oc.Constraint.HasClosedEnum() {
		return nil
	}
	lit, ok := unwrapParens(operand).(*LiteralNode)
	if !ok {
		return nil
	}
	if len(oc.Constraint.AllowedIntValues) > 0 {
		v, ok := lit.Value.(int64)
		if !ok {
			return nil
		}
		for _, allowed := range oc.Constraint.AllowedIntValues {
			if v == allowed {
				return nil
			}
		}
		strs := make([]string, len(oc.Constraint.AllowedIntValues))
		for i, a := range oc.Constraint.AllowedIntValues {
			strs[i] = fmt.Sprintf("%d", a)
		}
		return &Diagnostic{
			Start:   lit.Span.Start,
			End:     lit.Span.End,
			Message: fmt.Sprintf("value %d is not allowed for %s (allowed: %s)", v, oc.Label, strings.Join(strs, ", ")),
		}
	}
	if len(oc.Constraint.AllowedStrValues) > 0 {
		s, ok := lit.Value.(string)
		if !ok {
			return nil
		}
		for _, allowed := range oc.Constraint.AllowedStrValues {
			if s == allowed {
				return nil
			}
		}
		quoted := make([]string, len(oc.Constraint.AllowedStrValues))
		for i, a := range oc.Constraint.AllowedStrValues {
			quoted[i] = fmt.Sprintf("%q", a)
		}
		return &Diagnostic{
			Start:   lit.Span.Start,
			End:     lit.Span.End,
			Message: fmt.Sprintf("value %q is not allowed for %s (allowed: %s)", s, oc.Label, strings.Join(quoted, ", ")),
		}
	}
	return nil
}

func evalConstBoolLiteral(n Node) (val bool, ok bool) {
	neg := false
	for {
		switch x := n.(type) {
		case *ParenNode:
			n = x.Inner
		case *NotNode:
			neg = !neg
			n = x.Inner
		case *LiteralNode:
			if x.Type != TypeBool {
				return false, false
			}
			b, isBool := x.Value.(bool)
			if !isBool {
				return false, false
			}
			if neg {
				return !b, true
			}
			return b, true
		default:
			return false, false
		}
	}
}

func (p *Parser) leafPolarity(n Node) (leaf Node, negated bool, ok bool) {
	n = unwrapParens(n)
	if p != nil && p.polarityCache != nil {
		if cached, hit := p.polarityCache[n]; hit {
			return cached.leaf, cached.negated, cached.ok
		}
	}
	res := p.computeLeafPolarity(n)
	if p != nil && p.polarityCache != nil {
		p.polarityCache[n] = res
	}
	return res.leaf, res.negated, res.ok
}

func (p *Parser) computeLeafPolarity(n Node) polarityResult {
	switch node := n.(type) {
	case *NotNode:
		innerLeaf, neg, isLeaf := p.leafPolarity(node.Inner)
		if !isLeaf {
			return polarityResult{}
		}
		return polarityResult{leaf: innerLeaf, negated: !neg, ok: true}

	case *CompareNode:
		if (node.Op == "eq" || node.Op == "ne") && node.Left.NodeType() == TypeBool && node.Right.NodeType() == TypeBool {
			lVal, lConst := evalConstBoolLiteral(node.Left)
			rVal, rConst := evalConstBoolLiteral(node.Right)
			if lConst && !rConst {
				innerLeaf, neg, isLeaf := p.leafPolarity(node.Right)
				if !isLeaf {
					return polarityResult{}
				}
				if (node.Op == "eq" && !lVal) || (node.Op == "ne" && lVal) {
					neg = !neg
				}
				return polarityResult{leaf: innerLeaf, negated: neg, ok: true}
			}
			if rConst && !lConst {
				innerLeaf, neg, isLeaf := p.leafPolarity(node.Left)
				if !isLeaf {
					return polarityResult{}
				}
				if (node.Op == "eq" && !rVal) || (node.Op == "ne" && rVal) {
					neg = !neg
				}
				return polarityResult{leaf: innerLeaf, negated: neg, ok: true}
			}
			return polarityResult{}
		}
		if resolveOperandConstraint(node.Left) != nil || resolveOperandConstraint(node.Right) != nil {
			return polarityResult{leaf: node, ok: true}
		}
		return polarityResult{}

	case *InNode:
		if resolveOperandConstraint(node.Left) != nil {
			return polarityResult{leaf: node, ok: true}
		}
		return polarityResult{}

	default:
		return polarityResult{}
	}
}

func (p *Parser) validateLeafPolarity(root Node) *Diagnostic {
	leaf, negated, ok := p.leafPolarity(root)
	if !ok {
		return nil
	}
	sp := root.NodeSpan()
	switch l := leaf.(type) {
	case *CompareNode:
		lOp := l.Op
		rOp := flipCompareOp(l.Op)
		if negated {
			lOp = "!" + lOp
			rOp = "!" + rOp
		}
		if diag := checkOperandAllowedOp(resolveOperandConstraint(l.Left), lOp, sp); diag != nil {
			return diag
		}
		if diag := checkOperandAllowedOp(resolveOperandConstraint(l.Right), rOp, sp); diag != nil {
			return diag
		}
	case *InNode:
		op := "in"
		if negated {
			op = "!in"
		}
		if diag := checkOperandAllowedOp(resolveOperandConstraint(l.Left), op, sp); diag != nil {
			return diag
		}
	}
	return nil
}
