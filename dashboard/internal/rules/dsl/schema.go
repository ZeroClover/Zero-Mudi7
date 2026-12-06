package dsl

import (
	"fmt"
	"sort"
	"strings"
)

// FieldConstraint defines static type, operator allowlist, transform permission, and closed-enum domain for a field.
type FieldConstraint struct {
	Category         string // "sms" | "webhook" | "cellular" | ""
	Type             ValueType
	AllowedOps       []string
	AllowTransforms  bool
	AllowedIntValues []int64
	AllowedStrValues []string
}

// AllowsOp reports whether op (such as "eq", "!in", "bool") is permitted on this constraint.
func (c FieldConstraint) AllowsOp(op string) bool {
	for _, allowed := range c.AllowedOps {
		if allowed == op {
			return true
		}
	}
	return false
}

// HasClosedEnum reports whether this constraint restricts literals to a fixed finite domain.
func (c FieldConstraint) HasClosedEnum() bool {
	return len(c.AllowedIntValues) > 0 || len(c.AllowedStrValues) > 0
}

// FormatAllowedOps returns a human-readable list of allowed operators for diagnostics.
func (c FieldConstraint) FormatAllowedOps() string {
	if len(c.AllowedOps) == 0 {
		return "(none)"
	}
	parts := make([]string, len(c.AllowedOps))
	for i, op := range c.AllowedOps {
		parts[i] = formatOpForDiagnostic(op)
	}
	return strings.Join(parts, ", ")
}

func formatOpForDiagnostic(op string) string {
	switch op {
	case "!in":
		return "not in"
	case "!matches":
		return "not matches"
	case "!contains":
		return "not contains"
	case "!starts_with":
		return "not starts_with"
	case "!ends_with":
		return "not ends_with"
	default:
		if strings.HasPrefix(op, "!") {
			return "negated " + op[1:]
		}
		return op
	}
}

// OperandConstraint pairs a human-readable operand label with its resolved FieldConstraint.
type OperandConstraint struct {
	Label      string
	Constraint FieldConstraint
}

// ExportedFieldConstraint is the JSON-serializable constraint shape shared with the frontend.
type ExportedFieldConstraint struct {
	Type                string   `json:"type"`
	AllowedOperators    []string `json:"allowed_operators"`
	AllowTransforms     bool     `json:"allow_transforms"`
	AllowedIntValues    []int64  `json:"allowed_int_values,omitempty"`
	AllowedStringValues []string `json:"allowed_string_values,omitempty"`
}

// ExportedConstraintsSchema mirrors the backend constraint registry for frontend parity checks.
type ExportedConstraintsSchema struct {
	LenOperators    []string                           `json:"len_operators"`
	StaticFields    map[string]ExportedFieldConstraint `json:"static_fields"`
	DynamicFamilies map[string]ExportedFieldConstraint `json:"dynamic_families"`
}

var (
	lenOperators = []string{"eq", "ne", "gt", "ge", "lt", "le"}

	fullStringOps = []string{
		"eq", "ne",
		"contains", "!contains",
		"starts_with", "!starts_with",
		"ends_with", "!ends_with",
		"matches", "!matches",
		"in", "!in",
	}

	webhookQueryRawOps = []string{
		"eq", "ne",
		"contains", "!contains",
		"starts_with", "!starts_with",
		"ends_with", "!ends_with",
		"matches", "!matches",
	}

	probeStatusOps = []string{"eq", "ne", "gt", "ge", "lt", "le", "in", "!in"}
	probeBodyOps   = []string{"matches", "!matches"}
	boolFieldOps   = []string{"bool"}

	// LenConstraint describes the effective Int operand produced by len(<string>).
	LenConstraint = FieldConstraint{
		Type:            TypeInt,
		AllowedOps:      lenOperators,
		AllowTransforms: false,
	}

	staticFieldConstraints = map[string]FieldConstraint{
		// Inbound SMS fields
		"sms.body": {
			Category:        "sms",
			Type:            TypeString,
			AllowedOps:      fullStringOps,
			AllowTransforms: true,
		},
		"sms.sender": {
			Category:        "sms",
			Type:            TypeString,
			AllowedOps:      fullStringOps,
			AllowTransforms: true,
		},
		"sms.sender.toa": {
			Category:        "sms",
			Type:            TypeString,
			AllowedOps:      []string{"eq", "ne", "in", "!in"},
			AllowTransforms: false,
		},
		"sms.slot": {
			Category:         "sms",
			Type:             TypeInt,
			AllowedOps:       []string{"eq"},
			AllowTransforms:  false,
			AllowedIntValues: []int64{1, 2},
		},
		"sms.sim_name": {
			Category:        "sms",
			Type:            TypeString,
			AllowedOps:      []string{"eq", "ne", "contains", "!contains", "in", "!in"},
			AllowTransforms: false,
		},
		"sms.length": {
			Category:        "sms",
			Type:            TypeInt,
			AllowedOps:      []string{"gt", "ge", "lt", "le", "eq", "ne"},
			AllowTransforms: false,
		},

		// Inbound Webhook static fields
		"webhook.rule_id": {
			Category:        "webhook",
			Type:            TypeString,
			AllowedOps:      []string{"eq", "ne", "in", "!in"},
			AllowTransforms: false,
		},
		"webhook.name": {
			Category:        "webhook",
			Type:            TypeString,
			AllowedOps:      []string{"eq", "ne", "contains", "!contains", "in", "!in"},
			AllowTransforms: false,
		},
		"webhook.method": {
			Category:         "webhook",
			Type:             TypeString,
			AllowedOps:       []string{"eq", "ne", "in", "!in"},
			AllowTransforms:  false,
			AllowedStrValues: []string{"GET", "POST", "PUT", "PATCH", "DELETE"},
		},
		"webhook.body": {
			Category:        "webhook",
			Type:            TypeString,
			AllowedOps:      fullStringOps,
			AllowTransforms: true,
		},
		"webhook.query": {
			Category:        "webhook",
			Type:            TypeString,
			AllowedOps:      webhookQueryRawOps,
			AllowTransforms: true,
		},
		"webhook.content_type": {
			Category:        "webhook",
			Type:            TypeString,
			AllowedOps:      []string{"eq", "ne", "starts_with", "!starts_with", "in", "!in"},
			AllowTransforms: false,
		},

		// Cellular fields
		"cellular.active_slot": {
			Category:         "cellular",
			Type:             TypeInt,
			AllowedOps:       []string{"eq"},
			AllowTransforms:  false,
			AllowedIntValues: []int64{1, 2},
		},
		"cellular.rat": {
			Category:         "cellular",
			Type:             TypeString,
			AllowedOps:       []string{"eq", "ne", "in", "!in"},
			AllowTransforms:  false,
			AllowedStrValues: []string{"NR5G-SA", "NR5G-NSA", "NR5G", "LTE", "WCDMA"},
		},
		"cellular.failover_enabled": {
			Category:        "cellular",
			Type:            TypeBool,
			AllowedOps:      boolFieldOps,
			AllowTransforms: false,
		},
		"cellular.slot1.sim_available": {
			Category:        "cellular",
			Type:            TypeBool,
			AllowedOps:      boolFieldOps,
			AllowTransforms: false,
		},
		"cellular.slot2.sim_available": {
			Category:        "cellular",
			Type:            TypeBool,
			AllowedOps:      boolFieldOps,
			AllowTransforms: false,
		},
		"cellular.esim.available": {
			Category:        "cellular",
			Type:            TypeBool,
			AllowedOps:      boolFieldOps,
			AllowTransforms: false,
		},
		"cellular.slot1.registered": {
			Category:        "cellular",
			Type:            TypeBool,
			AllowedOps:      boolFieldOps,
			AllowTransforms: false,
		},
		"cellular.slot2.registered": {
			Category:        "cellular",
			Type:            TypeBool,
			AllowedOps:      boolFieldOps,
			AllowTransforms: false,
		},
		"cellular.slot1.data_available": {
			Category:        "cellular",
			Type:            TypeBool,
			AllowedOps:      boolFieldOps,
			AllowTransforms: false,
		},
		"cellular.slot2.data_available": {
			Category:        "cellular",
			Type:            TypeBool,
			AllowedOps:      boolFieldOps,
			AllowTransforms: false,
		},
	}

	dynamicFamilyConstraints = map[string]FieldConstraint{
		"webhook.header.*": {
			Category:        "webhook",
			Type:            TypeString,
			AllowedOps:      fullStringOps,
			AllowTransforms: true,
		},
		"webhook.query.*": {
			Category:        "webhook",
			Type:            TypeString,
			AllowedOps:      fullStringOps,
			AllowTransforms: true,
		},
		"probe_status": {
			Type:            TypeInt,
			AllowedOps:      probeStatusOps,
			AllowTransforms: false,
		},
		"probe_body": {
			Type:            TypeString,
			AllowedOps:      probeBodyOps,
			AllowTransforms: false,
		},
	}
)

// LookupFieldConstraint returns the authoritative FieldConstraint for a static or dynamic field name.
func LookupFieldConstraint(name string) (FieldConstraint, bool) {
	if fc, ok := staticFieldConstraints[name]; ok {
		return fc, true
	}
	if strings.HasPrefix(name, "webhook.header.") && len(name) > len("webhook.header.") {
		return dynamicFamilyConstraints["webhook.header.*"], true
	}
	if strings.HasPrefix(name, "webhook.query.") && len(name) > len("webhook.query.") {
		return dynamicFamilyConstraints["webhook.query.*"], true
	}
	if _, kind, rid, ok := ParseProbeField(name); ok && rid != "" {
		if kind == "status" {
			return dynamicFamilyConstraints["probe_status"], true
		}
		if kind == "body" {
			return dynamicFamilyConstraints["probe_body"], true
		}
	}
	return FieldConstraint{}, false
}

// resolveOperandConstraint resolves the effective constraint of a comparison/function operand AST node.
// Fails closed with empty AllowedOps if a FieldNode has no registered constraint.
func resolveOperandConstraint(n Node) *OperandConstraint {
	for {
		pn, ok := n.(*ParenNode)
		if !ok {
			break
		}
		n = pn.Inner
	}
	switch node := n.(type) {
	case *FieldNode:
		fc, ok := LookupFieldConstraint(node.Name)
		if !ok {
			return &OperandConstraint{
				Label:      node.Name,
				Constraint: FieldConstraint{Type: node.Type},
			}
		}
		return &OperandConstraint{
			Label:      node.Name,
			Constraint: fc,
		}
	case *FuncCallNode:
		switch node.Name {
		case "len":
			return &OperandConstraint{
				Label:      "len()",
				Constraint: LenConstraint,
			}
		case "lower", "upper":
			inner := resolveOperandConstraint(node.Arg)
			if inner == nil {
				return nil
			}
			return &OperandConstraint{
				Label:      fmt.Sprintf("%s(%s)", node.Name, inner.Label),
				Constraint: inner.Constraint,
			}
		}
	}
	return nil
}

func cloneStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneInt64Slice(in []int64) []int64 {
	if len(in) == 0 {
		return nil
	}
	out := make([]int64, len(in))
	copy(out, in)
	return out
}

func toExportedConstraint(fc FieldConstraint) ExportedFieldConstraint {
	return ExportedFieldConstraint{
		Type:                fc.Type.String(),
		AllowedOperators:    cloneStringSlice(fc.AllowedOps),
		AllowTransforms:     fc.AllowTransforms,
		AllowedIntValues:    cloneInt64Slice(fc.AllowedIntValues),
		AllowedStringValues: cloneStringSlice(fc.AllowedStrValues),
	}
}

// ExportFieldConstraints exports the full authoritative field constraint registry for frontend parity checks.
func ExportFieldConstraints() ExportedConstraintsSchema {
	staticOut := make(map[string]ExportedFieldConstraint, len(staticFieldConstraints))
	for name, fc := range staticFieldConstraints {
		staticOut[name] = toExportedConstraint(fc)
	}
	dynOut := make(map[string]ExportedFieldConstraint, len(dynamicFamilyConstraints))
	for name, fc := range dynamicFamilyConstraints {
		dynOut[name] = toExportedConstraint(fc)
	}
	return ExportedConstraintsSchema{
		LenOperators:    cloneStringSlice(lenOperators),
		StaticFields:    staticOut,
		DynamicFamilies: dynOut,
	}
}

// ExtractOutboundRuleIDsLexical lexes expr and extracts sorted unique outbound webhook rule_ids
// from TokIdent active-probe tokens only (ignoring string/regex literals).
func ExtractOutboundRuleIDsLexical(expr string) []string {
	tokens, diag := Lex(expr)
	if diag != nil {
		return nil
	}
	seen := make(map[string]struct{})
	for _, tok := range tokens {
		if tok.Kind != TokIdent {
			continue
		}
		if _, _, rid, isProbe := ParseProbeField(tok.Lexeme); isProbe && rid != "" && len(rid) <= 64 && reRuleID.MatchString(rid) {
			seen[rid] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for rid := range seen {
		out = append(out, rid)
	}
	sort.Strings(out)
	return out
}
