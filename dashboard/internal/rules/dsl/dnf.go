package dsl

import (
	"fmt"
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
	if model.MatchAll {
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
			s, err := formatDNFLeaf(lf)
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

func formatDNFLeaf(lf DNFLeaf) (string, error) {
	lhs := lf.Field
	if lf.Transform != "" {
		lhs = fmt.Sprintf("%s(%s)", lf.Transform, lf.Field)
	}
	switch lf.Operator {
	case "bool":
		if lf.Negated {
			return "not " + lhs, nil
		}
		return lhs, nil
	case "in":
		items, ok := toAnySlice(lf.Value)
		if !ok || len(items) == 0 {
			return "", fmt.Errorf("operator 'in' requires non-empty set values")
		}
		parts := make([]string, 0, len(items))
		for _, it := range items {
			parts = append(parts, formatLiteral(it))
		}
		if lf.Negated {
			return fmt.Sprintf("%s not in {%s}", lhs, strings.Join(parts, " ")), nil
		}
		return fmt.Sprintf("%s in {%s}", lhs, strings.Join(parts, " ")), nil
	case "matches":
		strVal := fmt.Sprintf("%v", lf.Value)
		if lf.Negated {
			return fmt.Sprintf("%s not matches %s", lhs, formatRegexLiteral(strVal)), nil
		}
		return fmt.Sprintf("%s matches %s", lhs, formatRegexLiteral(strVal)), nil
	default:
		core := fmt.Sprintf("%s %s %s", lhs, lf.Operator, formatLiteral(lf.Value))
		if lf.Negated {
			return fmt.Sprintf("not (%s)", core), nil
		}
		return core, nil
	}
}

func formatLiteral(v any) string {
	switch x := v.(type) {
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatInt(int64(x), 10)
	default:
		return quoteWirefilterString(fmt.Sprintf("%v", x))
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
	default:
		return nil, false
	}
}
