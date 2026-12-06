package dsl

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// DNFLeaf represents a single visual builder row inside an AND group.
type DNFLeaf struct {
	Negated   bool   `json:"negated"`
	Field     string `json:"field"`
	Transform string `json:"transform,omitempty"` // "" | "lower" | "upper" | "len"
	Operator  string `json:"operator"`            // "bool" | "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "contains" | "starts_with" | "ends_with" | "matches" | "in"
	Value     any    `json:"value,omitempty"`     // string | int64 | bool | []string | []int64
}

// DNFGroup represents an AND-conjunction of leaves; top-level DNFModel is an OR of groups.
type DNFGroup struct {
	Leaves []DNFLeaf `json:"leaves"`
}

// DNFModel is the structured bidirectional representation used by the Visual Expression Builder.
type DNFModel struct {
	MatchAll bool       `json:"match_all,omitempty"`
	Groups   []DNFGroup `json:"groups"`
}

// ParseResponse is returned by POST /api/rules/parse.
type ParseResponse struct {
	Valid                bool        `json:"valid"`
	IsDNF                bool        `json:"is_dnf"`
	NormalizedExpression string      `json:"normalized_expression,omitempty"`
	DNF                  *DNFModel   `json:"dnf,omitempty"`
	Diagnostic           *Diagnostic `json:"diagnostic,omitempty"`
}

// ToDNF converts a parsed AST into a Visual Builder DNFModel if it strictly conforms to DNF
// (unconditional `true`, or OR of ANDs of normalized leaf predicates). Returns (nil, false) for nested non-DNF trees.
func ToDNF(root Node) (*DNFModel, bool) {
	if lit, ok := unwrapParens(root).(*LiteralNode); ok && lit.Type == TypeBool {
		if b, ok := lit.Value.(bool); ok && b {
			return &DNFModel{MatchAll: true, Groups: []DNFGroup{}}, true
		}
		return nil, false
	}
	orBranches := flattenLogical(root, "or")
	groups := make([]DNFGroup, 0, len(orBranches))
	for _, br := range orBranches {
		andLeaves := flattenLogical(br, "and")
		leaves := make([]DNFLeaf, 0, len(andLeaves))
		for _, leafNode := range andLeaves {
			leaf, ok := nodeToDNFLeaf(leafNode, false)
			if !ok {
				return nil, false
			}
			leaves = append(leaves, leaf)
		}
		groups = append(groups, DNFGroup{Leaves: leaves})
	}
	return &DNFModel{Groups: groups}, true
}

func flattenLogical(n Node, op string) []Node {
	n = unwrapParens(n)
	if ln, ok := n.(*LogicalNode); ok && ln.Op == op {
		left := flattenLogical(ln.Left, op)
		right := flattenLogical(ln.Right, op)
		return append(left, right...)
	}
	return []Node{n}
}

func unwrapParens(n Node) Node {
	for {
		pn, ok := n.(*ParenNode)
		if !ok {
			return n
		}
		n = pn.Inner
	}
}

const (
	jsMinSafeInt int64 = -9007199254740991
	jsMaxSafeInt int64 = 9007199254740991
)

func isJSSafeInt64(v int64) bool {
	return v >= jsMinSafeInt && v <= jsMaxSafeInt
}

func nodeToDNFLeaf(n Node, negated bool) (DNFLeaf, bool) {
	n = unwrapParens(n)
	switch node := n.(type) {
	case *NotNode:
		return nodeToDNFLeaf(node.Inner, !negated)

	case *FieldNode:
		if node.Type != TypeBool {
			return DNFLeaf{}, false
		}
		return DNFLeaf{
			Negated:  negated,
			Field:    node.Name,
			Operator: "bool",
		}, true

	case *CompareNode:
		field, transform, ok := extractFieldOrTransform(node.Left)
		if !ok {
			return DNFLeaf{}, false
		}
		lit, ok := unwrapParens(node.Right).(*LiteralNode)
		if !ok {
			return DNFLeaf{}, false
		}
		if lit.Type == TypeInt {
			if iv, isInt := lit.Value.(int64); isInt && !isJSSafeInt64(iv) {
				return DNFLeaf{}, false
			}
		}
		return DNFLeaf{
			Negated:   negated,
			Field:     field,
			Transform: transform,
			Operator:  node.Op,
			Value:     lit.Value,
		}, true

	case *InNode:
		field, transform, ok := extractFieldOrTransform(node.Left)
		if !ok {
			return DNFLeaf{}, false
		}
		vals := make([]any, 0, len(node.Items))
		for _, it := range node.Items {
			if it.Type == TypeInt {
				if iv, isInt := it.Value.(int64); isInt && !isJSSafeInt64(iv) {
					return DNFLeaf{}, false
				}
			}
			vals = append(vals, it.Value)
		}
		return DNFLeaf{
			Negated:   negated,
			Field:     field,
			Transform: transform,
			Operator:  "in",
			Value:     vals,
		}, true
	}
	return DNFLeaf{}, false
}

func extractFieldOrTransform(n Node) (field string, transform string, ok bool) {
	n = unwrapParens(n)
	switch x := n.(type) {
	case *FieldNode:
		return x.Name, "", true
	case *FuncCallNode:
		inner, ok := unwrapParens(x.Arg).(*FieldNode)
		if !ok {
			return "", "", false
		}
		return inner.Name, x.Name, true
	default:
		return "", "", false
	}
}

// FromDNF serializes a Visual Builder DNFModel into a canonical wirefilter expression using legacy inbound_sms defaults.
func FromDNF(model DNFModel) (string, *Diagnostic) {
	return FromDNFForContext(model, ParseContext{
		Kind:                 KindTrigger,
		TriggerSource:        TriggerSourceInboundSMS,
		SkipOutboundIDLookup: true,
	})
}

// FromDNFForContext serializes a Visual Builder DNFModel into a canonical wirefilter expression
// and validates it against the supplied ParseContext.
func FromDNFForContext(model DNFModel, pctx ParseContext) (string, *Diagnostic) {
	pctx = normalizeParseContext(pctx)
	if model.MatchAll {
		if len(model.Groups) > 0 {
			return "", &Diagnostic{Message: "match_all cannot be combined with condition groups"}
		}
		if _, diag := ParseForContext("true", pctx); diag != nil {
			return "", diag
		}
		return "true", nil
	}
	if len(model.Groups) == 0 {
		return "", &Diagnostic{Message: "at least one OR group is required"}
	}
	groupStrs := make([]string, 0, len(model.Groups))
	for _, g := range model.Groups {
		if len(g.Leaves) == 0 {
			return "", &Diagnostic{Message: "each OR group must have at least one condition"}
		}
		leafStrs := make([]string, 0, len(g.Leaves))
		for _, lf := range g.Leaves {
			s, err := validateAndFormatDNFLeaf(lf, pctx)
			if err != nil {
				return "", &Diagnostic{Message: err.Error()}
			}
			leafStrs = append(leafStrs, s)
		}
		joined := strings.Join(leafStrs, " and ")
		if len(model.Groups) > 1 && len(g.Leaves) > 1 {
			joined = "(" + joined + ")"
		}
		groupStrs = append(groupStrs, joined)
	}
	expr := strings.Join(groupStrs, " or ")
	if _, diag := ParseForContext(expr, pctx); diag != nil {
		return "", diag
	}
	return expr, nil
}

func isKnownDNFOperator(op string) bool {
	switch op {
	case "bool", "eq", "ne", "lt", "le", "gt", "ge", "contains", "starts_with", "ends_with", "matches", "in":
		return true
	default:
		return false
	}
}

func isSignedDecimalDigits(s string) bool {
	if s == "" {
		return false
	}
	start := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		start = 1
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func checkJSSafeInt64(n int64) (int64, error) {
	if !isJSSafeInt64(n) {
		return 0, fmt.Errorf("integer %d exceeds Visual Builder safe range (±9007199254740991); use a safe placeholder to switch to raw expression mode for 64-bit values", n)
	}
	return n, nil
}

func parseStrictDNFInt(v any) (int64, error) {
	switch x := v.(type) {
	case int:
		return checkJSSafeInt64(int64(x))
	case int64:
		return checkJSSafeInt64(x)
	case json.Number:
		n, err := strconv.ParseInt(x.String(), 10, 64)
		if err != nil {
			if isSignedDecimalDigits(x.String()) {
				return 0, fmt.Errorf("integer %s exceeds Visual Builder safe range (±9007199254740991); use a safe placeholder to switch to raw expression mode for 64-bit values", x.String())
			}
			return 0, fmt.Errorf("expected exact integer value, got %q", x.String())
		}
		return checkJSSafeInt64(n)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x || x < -9007199254740991 || x > 9007199254740991 {
			return 0, fmt.Errorf("expected exact JS-safe integer (±9007199254740991), got %v", x)
		}
		return int64(x), nil
	case string:
		if isSignedDecimalDigits(x) {
			n, err := strconv.ParseInt(x, 10, 64)
			if err != nil || !isJSSafeInt64(n) {
				return 0, fmt.Errorf("integer %s exceeds Visual Builder safe range (±9007199254740991); use a safe placeholder to switch to raw expression mode for 64-bit values", x)
			}
		}
		return 0, fmt.Errorf("expected integer value, got %T", v)
	default:
		return 0, fmt.Errorf("expected integer value, got %T", v)
	}
}

func validateAndFormatDNFLeaf(lf DNFLeaf, pctx ParseContext) (string, error) {
	if lf.Field == "" {
		return "", fmt.Errorf("field cannot be empty")
	}
	toks, diag := Lex(lf.Field)
	if diag != nil || len(toks) != 2 || toks[0].Kind != TokIdent || toks[1].Kind != TokEOF || toks[0].Lexeme != lf.Field {
		return "", fmt.Errorf("invalid DNF field %q", lf.Field)
	}
	p := &Parser{pctx: pctx}
	if _, fDiag := p.resolveField(toks[0]); fDiag != nil {
		return "", fmt.Errorf("%s", fDiag.Message)
	}
	fc, ok := LookupFieldConstraint(lf.Field)
	if !ok {
		return "", fmt.Errorf("unknown field %q", lf.Field)
	}

	if !isKnownDNFOperator(lf.Operator) {
		return "", fmt.Errorf("unsupported DNF operator %q", lf.Operator)
	}

	switch lf.Transform {
	case "", "lower", "upper", "len":
	default:
		return "", fmt.Errorf("unsupported transform %q", lf.Transform)
	}
	if lf.Transform != "" {
		if lf.Operator == "bool" || fc.Type != TypeString || !fc.AllowTransforms {
			return "", fmt.Errorf("transform %s() is not allowed on %q", lf.Transform, lf.Field)
		}
	}

	if fc.Type == TypeBool {
		if lf.Operator != "bool" || !fc.AllowsOp("bool") {
			return "", fmt.Errorf("operator %q is not allowed for Bool field %q (use \"bool\")", lf.Operator, lf.Field)
		}
		if lf.Value != nil {
			return "", fmt.Errorf("Bool field %q must not carry a comparison value", lf.Field)
		}
		if lf.Negated {
			return "not " + lf.Field, nil
		}
		return lf.Field, nil
	}

	if lf.Operator == "bool" {
		return "", fmt.Errorf("operator \"bool\" is only allowed on Bool fields, got %s field %q", fc.Type, lf.Field)
	}

	lhs := lf.Field
	if lf.Transform != "" {
		lhs = fmt.Sprintf("%s(%s)", lf.Transform, lf.Field)
	}

	effConstraint := fc
	if lf.Transform == "len" {
		effConstraint = LenConstraint
	}
	effOp := lf.Operator
	if lf.Negated {
		effOp = "!" + lf.Operator
	}
	if !effConstraint.AllowsOp(effOp) {
		return "", fmt.Errorf("operator %q is not allowed for %s (allowed: %s)", formatOpForDiagnostic(effOp), lhs, effConstraint.FormatAllowedOps())
	}

	if lf.Operator == "in" {
		items, ok := toAnySlice(lf.Value)
		if !ok || len(items) == 0 {
			return "", fmt.Errorf("operator 'in' requires non-empty set values")
		}
		parts := make([]string, 0, len(items))
		for _, it := range items {
			switch effConstraint.Type {
			case TypeString:
				s, isStr := it.(string)
				if !isStr {
					return "", fmt.Errorf("set element for String operand %q must be string, got %T", lhs, it)
				}
				parts = append(parts, quoteWirefilterString(s))
			case TypeInt:
				n, err := parseStrictDNFInt(it)
				if err != nil {
					return "", fmt.Errorf("set element for Int operand %q: %w", lhs, err)
				}
				parts = append(parts, strconv.FormatInt(n, 10))
			default:
				return "", fmt.Errorf("unsupported set operand type %s", effConstraint.Type)
			}
		}
		if lf.Negated {
			return fmt.Sprintf("%s not in {%s}", lhs, strings.Join(parts, " ")), nil
		}
		return fmt.Sprintf("%s in {%s}", lhs, strings.Join(parts, " ")), nil
	}

	if lf.Operator == "matches" {
		strVal, isStr := lf.Value.(string)
		if !isStr {
			return "", fmt.Errorf("operator 'matches' requires string pattern, got %T", lf.Value)
		}
		if lf.Negated {
			return fmt.Sprintf("%s not matches %s", lhs, formatRegexLiteral(strVal)), nil
		}
		return fmt.Sprintf("%s matches %s", lhs, formatRegexLiteral(strVal)), nil
	}

	var litStr string
	switch effConstraint.Type {
	case TypeString:
		strVal, isStr := lf.Value.(string)
		if !isStr {
			return "", fmt.Errorf("value for String operand %q must be string, got %T", lhs, lf.Value)
		}
		litStr = quoteWirefilterString(strVal)
	case TypeInt:
		n, err := parseStrictDNFInt(lf.Value)
		if err != nil {
			return "", fmt.Errorf("value for Int operand %q: %w", lhs, err)
		}
		litStr = strconv.FormatInt(n, 10)
	default:
		return "", fmt.Errorf("unsupported operand type %s", effConstraint.Type)
	}

	switch lf.Operator {
	case "contains", "starts_with", "ends_with":
		if lf.Negated {
			return fmt.Sprintf("%s not %s %s", lhs, lf.Operator, litStr), nil
		}
		return fmt.Sprintf("%s %s %s", lhs, lf.Operator, litStr), nil
	default:
		core := fmt.Sprintf("%s %s %s", lhs, lf.Operator, litStr)
		if lf.Negated {
			return fmt.Sprintf("not (%s)", core), nil
		}
		return core, nil
	}
}

// quoteWirefilterString encodes a string preserving valid UTF-8 runes (such as U+3000) without \uXXXX mangling.
func quoteWirefilterString(s string) string {
	var sb strings.Builder
	sb.Grow(len(s) + 2)
	sb.WriteByte('"')
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			switch b {
			case '\\':
				sb.WriteString(`\\`)
			case '"':
				sb.WriteString(`\"`)
			case '\n':
				sb.WriteString(`\n`)
			case '\r':
				sb.WriteString(`\r`)
			case '\t':
				sb.WriteString(`\t`)
			default:
				if b < 0x20 || b == 0x7f {
					fmt.Fprintf(&sb, `\u%04x`, b)
				} else {
					sb.WriteByte(b)
				}
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&sb, `\u%04x`, s[i])
			i++
			continue
		}
		sb.WriteRune(r)
		i += size
	}
	sb.WriteByte('"')
	return sb.String()
}

func formatRegexLiteral(pat string) string {
	if !strings.Contains(pat, `"#`) {
		return `r#"` + pat + `"#`
	}
	return strconv.Quote(pat)
}

func toAnySlice(v any) ([]any, bool) {
	switch s := v.(type) {
	case []any:
		return s, true
	case []string:
		out := make([]any, len(s))
		for i, x := range s {
			out[i] = x
		}
		return out, true
	case []int64:
		out := make([]any, len(s))
		for i, x := range s {
			out[i] = x
		}
		return out, true
	case []int:
		out := make([]any, len(s))
		for i, x := range s {
			out[i] = x
		}
		return out, true
	case []json.Number:
		out := make([]any, len(s))
		for i, x := range s {
			out[i] = x
		}
		return out, true
	default:
		return nil, false
	}
}
