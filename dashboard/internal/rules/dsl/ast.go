package dsl

import "regexp"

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

// FieldSchema maps supported SMS and cellular fields to their static types.
var FieldSchema = map[string]ValueType{
	"sms.body":                  TypeString,
	"sms.sender":                TypeString,
	"sms.sender.toa":            TypeString,
	"sms.slot":                  TypeInt,
	"sms.sim_name":              TypeString,
	"sms.length":                TypeInt,
	"cellular.active_slot":      TypeInt,
	"cellular.failover_enabled": TypeBool,
	"cellular.rat":              TypeString,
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
