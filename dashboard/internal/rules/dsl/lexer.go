package dsl

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// TokenKind identifies lexical token categories in wirefilter expressions.
type TokenKind int

const (
	TokEOF TokenKind = iota
	TokIdent
	TokString
	TokInt
	TokBool
	TokLParen
	TokRParen
	TokLBrace
	TokRBrace
	TokComma
	TokAnd
	TokOr
	TokNot
	TokEq
	TokNe
	TokLt
	TokLe
	TokGt
	TokGe
	TokContains
	TokStartsWith
	TokEndsWith
	TokMatches
	TokIn
)

// Span marks a [Start, End) byte/character range in the source expression.
type Span struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// Token is a single lexed token with source span.
type Token struct {
	Kind   TokenKind
	Lexeme string
	Value  any
	Span   Span
}

// Diagnostic describes a syntax, type, or regex compile error with exact source span.
type Diagnostic struct {
	Start   int    `json:"start"`
	End     int    `json:"end"`
	Message string `json:"message"`
}

func (d *Diagnostic) Error() string {
	return fmt.Sprintf("[%d:%d] %s", d.Start, d.End, d.Message)
}

// Lex tokenizes a Cloudflare wirefilter-style expression into tokens.
func Lex(input string) ([]Token, *Diagnostic) {
	var tokens []Token
	i := 0
	n := len(input)

	for i < n {
		c := input[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}

		// Raw string literal: r#"..."# or r"..."
		if c == 'r' && i+1 < n && (input[i+1] == '"' || input[i+1] == '#') {
			start := i
			hashes := 0
			j := i + 1
			for j < n && input[j] == '#' {
				hashes++
				j++
			}
			if j < n && input[j] == '"' {
				j++
				closing := `"` + strings.Repeat("#", hashes)
				endIdx := strings.Index(input[j:], closing)
				if endIdx < 0 {
					return nil, &Diagnostic{Start: start, End: n, Message: "unterminated raw string literal"}
				}
				val := input[j : j+endIdx]
				end := j + endIdx + len(closing)
				tokens = append(tokens, Token{Kind: TokString, Lexeme: input[start:end], Value: val, Span: Span{Start: start, End: end}})
				i = end
				continue
			}
		}

		// Standard quoted string "..."
		if c == '"' {
			start := i
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				ch := input[i]
				if ch == '\\' {
					i++
					if i >= n {
						return nil, &Diagnostic{Start: start, End: n, Message: "unterminated escape in string literal"}
					}
					switch input[i] {
					case '"', '\\', '/':
						sb.WriteByte(input[i])
					case 'n':
						sb.WriteByte('\n')
					case 'r':
						sb.WriteByte('\r')
					case 't':
						sb.WriteByte('\t')
					case 'u', 'U':
						hexLen := 4
						if input[i] == 'U' {
							hexLen = 8
						}
						if i+1+hexLen > n {
							return nil, &Diagnostic{Start: start, End: n, Message: "unterminated unicode escape in string literal"}
						}
						hexDigits := input[i+1 : i+1+hexLen]
						codePt, err := strconv.ParseUint(hexDigits, 16, 32)
						if err != nil {
							return nil, &Diagnostic{Start: i - 1, End: i + 1 + hexLen, Message: fmt.Sprintf("invalid unicode escape \\%c%s", input[i], hexDigits)}
						}
						sb.WriteRune(rune(codePt))
						i += 1 + hexLen
						continue
					default:
						sb.WriteByte('\\')
						sb.WriteByte(input[i])
					}
					i++
					continue
				}
				if ch == '"' {
					i++
					closed = true
					break
				}
				sb.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, &Diagnostic{Start: start, End: n, Message: "unterminated string literal"}
			}
			tokens = append(tokens, Token{Kind: TokString, Lexeme: input[start:i], Value: sb.String(), Span: Span{Start: start, End: i}})
			continue
		}

		// Punctuation and symbolic operators
		switch c {
		case '(':
			tokens = append(tokens, Token{Kind: TokLParen, Lexeme: "(", Span: Span{Start: i, End: i + 1}})
			i++
			continue
		case ')':
			tokens = append(tokens, Token{Kind: TokRParen, Lexeme: ")", Span: Span{Start: i, End: i + 1}})
			i++
			continue
		case '{':
			tokens = append(tokens, Token{Kind: TokLBrace, Lexeme: "{", Span: Span{Start: i, End: i + 1}})
			i++
			continue
		case '}':
			tokens = append(tokens, Token{Kind: TokRBrace, Lexeme: "}", Span: Span{Start: i, End: i + 1}})
			i++
			continue
		case ',':
			tokens = append(tokens, Token{Kind: TokComma, Lexeme: ",", Span: Span{Start: i, End: i + 1}})
			i++
			continue
		case '&':
			if i+1 < n && input[i+1] == '&' {
				tokens = append(tokens, Token{Kind: TokAnd, Lexeme: "&&", Span: Span{Start: i, End: i + 2}})
				i += 2
				continue
			}
			return nil, &Diagnostic{Start: i, End: i + 1, Message: "unexpected '&' (use '&&' or 'and')"}
		case '|':
			if i+1 < n && input[i+1] == '|' {
				tokens = append(tokens, Token{Kind: TokOr, Lexeme: "||", Span: Span{Start: i, End: i + 2}})
				i += 2
				continue
			}
			return nil, &Diagnostic{Start: i, End: i + 1, Message: "unexpected '|' (use '||' or 'or')"}
		case '=':
			if i+1 < n && input[i+1] == '=' {
				tokens = append(tokens, Token{Kind: TokEq, Lexeme: "==", Span: Span{Start: i, End: i + 2}})
				i += 2
				continue
			}
			return nil, &Diagnostic{Start: i, End: i + 1, Message: "unexpected '=' (use '==' or 'eq')"}
		case '!':
			if i+1 < n && input[i+1] == '=' {
				tokens = append(tokens, Token{Kind: TokNe, Lexeme: "!=", Span: Span{Start: i, End: i + 2}})
				i += 2
				continue
			}
			tokens = append(tokens, Token{Kind: TokNot, Lexeme: "!", Span: Span{Start: i, End: i + 1}})
			i++
			continue
		case '<':
			if i+1 < n && input[i+1] == '=' {
				tokens = append(tokens, Token{Kind: TokLe, Lexeme: "<=", Span: Span{Start: i, End: i + 2}})
				i += 2
				continue
			}
			tokens = append(tokens, Token{Kind: TokLt, Lexeme: "<", Span: Span{Start: i, End: i + 1}})
			i++
			continue
		case '>':
			if i+1 < n && input[i+1] == '=' {
				tokens = append(tokens, Token{Kind: TokGe, Lexeme: ">=", Span: Span{Start: i, End: i + 2}})
				i += 2
				continue
			}
			tokens = append(tokens, Token{Kind: TokGt, Lexeme: ">", Span: Span{Start: i, End: i + 1}})
			i++
			continue
		}

		// Integer literal (including negative integer)
		if (c >= '0' && c <= '9') || (c == '-' && i+1 < n && input[i+1] >= '0' && input[i+1] <= '9') {
			start := i
			if c == '-' {
				i++
			}
			for i < n && input[i] >= '0' && input[i] <= '9' {
				i++
			}
			val, err := strconv.ParseInt(input[start:i], 10, 64)
			if err != nil {
				return nil, &Diagnostic{Start: start, End: i, Message: "invalid integer literal"}
			}
			tokens = append(tokens, Token{Kind: TokInt, Lexeme: input[start:i], Value: val, Span: Span{Start: start, End: i}})
			continue
		}

		// Identifier / keyword / dotted field name
		if isIdentStart(rune(c)) {
			start := i
			for i < n && isIdentCont(rune(input[i])) {
				i++
			}
			word := input[start:i]
			kind := keywordOrIdent(word)
			tok := Token{Kind: kind, Lexeme: word, Span: Span{Start: start, End: i}}
			if kind == TokBool {
				tok.Value = word == "true"
			}
			tokens = append(tokens, tok)
			continue
		}

		r, size := utf8.DecodeRuneInString(input[i:])
		if size < 1 {
			size = 1
		}
		return nil, &Diagnostic{Start: i, End: i + size, Message: fmt.Sprintf("unexpected character %q", r)}
	}

	tokens = append(tokens, Token{Kind: TokEOF, Span: Span{Start: n, End: n}})
	return tokens, nil
}

func isIdentStart(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_'
}

func isIdentCont(r rune) bool {
	return isIdentStart(r) || (r >= '0' && r <= '9') || r == '.'
}

func keywordOrIdent(w string) TokenKind {
	switch w {
	case "true", "false":
		return TokBool
	case "and":
		return TokAnd
	case "or":
		return TokOr
	case "not":
		return TokNot
	case "eq":
		return TokEq
	case "ne":
		return TokNe
	case "lt":
		return TokLt
	case "le":
		return TokLe
	case "gt":
		return TokGt
	case "ge":
		return TokGe
	case "contains":
		return TokContains
	case "starts_with":
		return TokStartsWith
	case "ends_with":
		return TokEndsWith
	case "matches":
		return TokMatches
	case "in":
		return TokIn
	default:
		return TokIdent
	}
}
