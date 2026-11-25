package dsl

import (
	"fmt"
	"regexp"
)

// Parser parses and type-checks a wirefilter expression into an executable AST.
type Parser struct {
	tokens []Token
	pos    int
}

// Parse lexes, parses, and statically type-checks a rule expression (including RE2 compilation).
func Parse(expr string) (Node, *Diagnostic) {
	tokens, diag := Lex(expr)
	if diag != nil {
		return nil, diag
	}
	if len(tokens) == 1 && tokens[0].Kind == TokEOF {
		return nil, &Diagnostic{Start: 0, End: 0, Message: "expression cannot be empty"}
	}
	p := &Parser{tokens: tokens}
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
	if p.pos >= len(p.tokens) {
		return p.tokens[len(p.tokens)-1]
	}
	return p.tokens[p.pos]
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
	case TokEq, TokNe, TokLt, TokLe, TokGt, TokGe:
		p.next()
		right, diag := p.parsePrimary()
		if diag != nil {
			return nil, diag
		}
		op := canonicalCompareOp(tok.Kind)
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
		p.next()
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

	case TokIn:
		p.next()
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

	return left, nil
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
		// Function-call predicate form: starts_with(expr, "lit") / ends_with(expr, "lit") / contains(expr, "lit")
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

		// Known field identifier
		ft, ok := FieldSchema[tok.Lexeme]
		if !ok {
			return nil, &Diagnostic{Start: tok.Span.Start, End: tok.Span.End, Message: fmt.Sprintf("unknown field %q", tok.Lexeme)}
		}
		return &FieldNode{Name: tok.Lexeme, Type: ft, Span: tok.Span}, nil

	default:
		return nil, &Diagnostic{Start: tok.Span.Start, End: tok.Span.End, Message: fmt.Sprintf("unexpected token %q", tok.Lexeme)}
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
