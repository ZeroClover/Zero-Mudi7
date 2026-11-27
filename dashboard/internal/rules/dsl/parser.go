package dsl

import (
	"fmt"
	"regexp"
	"strings"
)

// Parser parses and type-checks a wirefilter expression into an executable AST under a ParseContext.
type Parser struct {
	tokens []Token
	pos    int
	pctx   ParseContext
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
	p := &Parser{tokens: tokens, pctx: pctx}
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
		return &NotNode{
			Inner: inner,
			Span:  Span{Start: op.Span.Start, End: inner.NodeSpan().End},
		}, nil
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
		// Infix negation: field not in {...} | field not matches "..."
		nextTok := p.peekAt(1)
		switch nextTok.Kind {
		case TokIn:
			p.next() // consume 'not'
			inNode, diag := p.parseInSuffix(left)
			if diag != nil {
				return nil, diag
			}
			return &NotNode{
				Inner: inNode,
				Span:  Span{Start: left.NodeSpan().Start, End: inNode.NodeSpan().End},
			}, nil
		case TokMatches:
			p.next() // consume 'not'
			cmpNode, diag := p.parseMatchesSuffix(left)
			if diag != nil {
				return nil, diag
			}
			return &NotNode{
				Inner: cmpNode,
				Span:  Span{Start: left.NodeSpan().Start, End: cmpNode.NodeSpan().End},
			}, nil
		default:
			return nil, &Diagnostic{
				Start:   tok.Span.Start,
				End:     tok.Span.End,
				Message: "infix 'not' must be followed by 'in' or 'matches'",
			}
		}

	case TokEq, TokNe, TokLt, TokLe, TokGt, TokGe:
		p.next()
		right, diag := p.parsePrimary()
		if diag != nil {
			return nil, diag
		}
		op := canonicalCompareOp(tok.Kind)
		if (left.NodeType() != TypeBool && nodeContainsProbeBody(left)) || (right.NodeType() != TypeBool && nodeContainsProbeBody(right)) {
			sp := Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End}
			return nil, &Diagnostic{
				Start:   sp.Start,
				End:     sp.End,
				Message: fmt.Sprintf("operator %q is not allowed on active HTTP probe body fields; use 'matches' or 'not matches' with a RE2 regex", op),
			}
		}
		if left.NodeType() != right.NodeType() {
			sp := Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End}
			return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: fmt.Sprintf("type mismatch: cannot compare %s with %s", left.NodeType(), right.NodeType())}
		}
		if (op == "lt" || op == "le" || op == "gt" || op == "ge") && left.NodeType() == TypeBool {
			sp := Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End}
			return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: fmt.Sprintf("operator %q is not supported on Bool", op)}
		}
		return &CompareNode{
			Op:    op,
			Left:  left,
			Right: right,
			Span:  Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End},
		}, nil

	case TokContains, TokStartsWith, TokEndsWith:
		p.next()
		right, diag := p.parsePrimary()
		if diag != nil {
			return nil, diag
		}
		op := canonicalStringOp(tok.Kind)
		if nodeContainsProbeBody(left) || nodeContainsProbeBody(right) {
			sp := Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End}
			return nil, &Diagnostic{
				Start:   sp.Start,
				End:     sp.End,
				Message: fmt.Sprintf("operator %q is not allowed on active HTTP probe body fields; use 'matches' or 'not matches' with a RE2 regex", op),
			}
		}
		if left.NodeType() != TypeString || right.NodeType() != TypeString {
			sp := Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End}
			return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: fmt.Sprintf("operator %q requires String operands (got %s and %s)", op, left.NodeType(), right.NodeType())}
		}
		return &CompareNode{
			Op:    op,
			Left:  left,
			Right: right,
			Span:  Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End},
		}, nil

	case TokMatches:
		return p.parseMatchesSuffix(left)

	case TokIn:
		return p.parseInSuffix(left)
	}

	return left, nil
}

func (p *Parser) parseMatchesSuffix(left Node) (Node, *Diagnostic) {
	p.next() // consume 'matches'
	right, diag := p.parsePrimary()
	if diag != nil {
		return nil, diag
	}
	if left.NodeType() != TypeString {
		sp := left.NodeSpan()
		return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: fmt.Sprintf("'matches' requires String left operand, got %s", left.NodeType())}
	}
	lit, ok := right.(*LiteralNode)
	if !ok || lit.Type != TypeString {
		sp := right.NodeSpan()
		return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: "'matches' requires a String regex literal"}
	}
	re, err := regexp.Compile(lit.Value.(string))
	if err != nil {
		sp := lit.NodeSpan()
		return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: fmt.Sprintf("invalid RE2 regular expression: %v", err)}
	}
	return &CompareNode{
		Op:         "matches",
		Left:       left,
		Right:      right,
		CompiledRE: re,
		Span:       Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End},
	}, nil
}

func (p *Parser) parseInSuffix(left Node) (Node, *Diagnostic) {
	p.next() // consume 'in'
	if nodeContainsProbeBody(left) {
		sp := left.NodeSpan()
		return nil, &Diagnostic{
			Start:   sp.Start,
			End:     sp.End,
			Message: "operator 'in' is not allowed on active HTTP probe body fields; use 'matches' or 'not matches' with a RE2 regex",
		}
	}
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
	return &InNode{
		Left:  left,
		Items: items,
		Span:  Span{Start: left.NodeSpan().Start, End: rbrace.Span.End},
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
		if nodeContainsProbeBody(arg1) || nodeContainsProbeBody(arg2) {
			sp := Span{Start: fnTok.Span.Start, End: rp.Span.End}
			return nil, &Diagnostic{
				Start:   sp.Start,
				End:     sp.End,
				Message: fmt.Sprintf("%s() is not allowed on active HTTP probe body fields; use 'matches' or 'not matches' with a RE2 regex", fnTok.Lexeme),
			}
		}
		if arg1.NodeType() != TypeString || arg2.NodeType() != TypeString {
			sp := Span{Start: fnTok.Span.Start, End: rp.Span.End}
			return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: fmt.Sprintf("%s() requires String arguments", fnTok.Lexeme)}
		}
		return &CompareNode{
			Op:           canonicalStringOp(fnTok.Kind),
			Left:         arg1,
			Right:        arg2,
			FromFunction: true,
			Span:         Span{Start: fnTok.Span.Start, End: rp.Span.End},
		}, nil

	case TokIdent:
		p.next()
		// Function call: lower(...), upper(...), len(...)
		if p.peek().Kind == TokLParen {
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
			if nodeContainsProbeBody(arg) {
				sp := Span{Start: tok.Span.Start, End: rp.Span.End}
				return nil, &Diagnostic{
					Start:   sp.Start,
					End:     sp.End,
					Message: fmt.Sprintf("function %s() is not allowed on active HTTP probe body fields", tok.Lexeme),
				}
			}
			if arg.NodeType() != TypeString {
				sp := Span{Start: tok.Span.Start, End: rp.Span.End}
				return nil, &Diagnostic{Start: sp.Start, End: sp.End, Message: fmt.Sprintf("function %s() requires String argument, got %s", tok.Lexeme, arg.NodeType())}
			}
			var retType ValueType
			switch tok.Lexeme {
			case "lower", "upper":
				retType = TypeString
			case "len":
				retType = TypeInt
			default:
				return nil, &Diagnostic{Start: tok.Span.Start, End: tok.Span.End, Message: fmt.Sprintf("unknown function %q", tok.Lexeme)}
			}
			return &FuncCallNode{
				Name: tok.Lexeme,
				Arg:  arg,
				Type: retType,
				Span: Span{Start: tok.Span.Start, End: rp.Span.End},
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
			return TypeString, nil
		}
		return TypeUnknown, &Diagnostic{
			Start:   tok.Span.Start,
			End:     tok.Span.End,
			Message: fmt.Sprintf("unknown webhook field %q", name),
		}
	}

	// 4. Active HTTP probe fields (allowed in all rule modes)
	if _, kind, ruleID, isProbe := ParseProbeField(name); isProbe {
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
		if kind == "status" {
			return TypeInt, nil
		}
		return TypeString, nil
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
