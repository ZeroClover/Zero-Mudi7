# Design

## Context

See `proposal.md` for motivation. Today the rule expression subsystem spans two independent stacks inside `dashboard/`:

- **Backend Go (`dashboard/internal/rules/dsl/` and `dashboard/internal/rules/`)**: `ast.go` maps fields only to coarse `ValueType` (`String`, `Int`, `Bool`); `parser.go` enforces context scoping, sensitive webhook headers, and active-probe body regex-only rules, but accepts any operator compatible with `ValueType` (including `lt`/`le`/`gt`/`ge` on `String`, `ne`/`gt`/`in` on `cellular.active_slot` and `sms.slot`, arbitrary values on closed-enum fields, `lower`/`upper`/`len` on structured fields, and `eq`/`ne` on `Bool` fields). Infix `TokNot` (both `not` and `!`) accepts only `in` and `matches`; `eval.go` records Dry-Run clause traces on the inner `CompareNode`/`InNode` whose span already includes infix `not`, inverting the displayed trace truth value. `Store.OutboundReferences` (`store.go:463-477`) extracts probe references only when `ParseForContext` succeeds. `handler.go:320` decodes `POST /api/rules/parse` without `UseNumber()`, turning JSON numbers in `DNFLeaf.Value` into `float64`. `lexer.go` emits UTF-8 byte spans.
- **Frontend React/TypeScript (`dashboard/web/src/lib/rules.ts`, `ExpressionEditor.tsx`, `RuleEditor.tsx`, `RulesPage.tsx`)**: Commit `357a147` added `allowedOperators`, `noTransform`, and `pickOnly` presets solely in `rules.ts`, while keeping fallback injection in `getOperatorsForLeaf` (appending unauthorized operators from Raw mode, which unlocks single-operator selects), silent full-pool fallback in `getBaseOperatorsForField`, and unlisted value injection in `pickOptions`. `ExpressionEditor.tsx` slices `expression` directly using backend UTF-8 byte offsets, renders `{!isDNF && (...)}` ("This expression is valid...") even when `diagError != null`, renders a static `RAW_QUICK_OPERATORS` bar, and uses `menuClassName="min-w-[220px]"` on the Operator `RuleSelect`. `RulesPage.tsx` does not cancel pending debounced validation timers on context switches, does not invalidate in-flight `switchToVisual` conversions on edit, and does not handle `PUT` errors in `toggleRuleEnabled`.
- **Build constraint (`dashboard/Dockerfile`)**: `web-builder` copies only `dashboard/web/`; `go-builder` copies only `cmd/`, `internal/`, `web/embed.go`, and `web/dist`. Both `go test -race ./...` and `npm run build` run in the full checked-out repository during CI (`.github/workflows/ci.yml`). The lockfile-pinned TypeScript `5.9.3` (`dashboard/web/package-lock.json`) enables `resolveJsonModule` automatically under `moduleResolution: "bundler"`.

## Goals / Non-Goals

**Goals:**
- Make a single Go registry (`dashboard/internal/rules/dsl/schema.go`) the authoritative source of field types and per-field constraints enforced across every API entry point (`/api/rules/parse`, `POST /api/rules`, `PUT /api/rules/{id}`, `POST /api/rules/dry-run`).
- Support native infix `not contains`, `not starts_with`, and `not ends_with` in both the DSL parser and canonical DNF serializer (`FromDNFForContext`) with accurate Dry-Run trace polarity and active-probe notice preservation, while preserving prefix `not (...)` and existing symbolic `!` lexer behavior.
- Guarantee zero drift between backend and frontend constraint definitions (including static fields, dynamic families, and closed-enum choices) without breaking Docker multi-stage build isolation or adding runtime fetch indirection.
- Preserve Outbound Webhook `409 Conflict` guards, secret-free deduplicated evaluation warnings, and clear Rules-list visibility for pre-existing rules invalidated by the stricter constraints.
- Eliminate all Visual Builder fallback leaks, fix Operator dropdown label truncation, fix UTF-8/UTF-16 diagnostic highlighting, and dynamically restrict invalid operators in the Raw Expression Editor without stale-context or conversion races.

**Non-Goals:**
- Migrating or auto-rewriting pre-existing SQLite rule expressions in place (no backward-compatibility shims or silent rewrites).
- Performing general boolean SAT/tautology analysis or constant folding on compound/constant expressions (e.g., `not (cellular.active_slot eq 1 and true)`, `(cellular.active_slot eq 1) eq (1 eq 2)`, `cellular.active_slot eq len("")`, or `webhook.method eq lower("TRACE")`).
- Adding a new runtime HTTP schema endpoint or replacing the raw `<textarea>` with a third-party code editor (CodeMirror/Monaco).

## Decisions

### 1. Single Go Registry (`schema.go`) + Typed JSON Mirror Verified by Parity Test

- **Decision**: Consolidate all static field types and per-field constraints into one authoritative registry in `dashboard/internal/rules/dsl/schema.go` (deriving `SMSFieldSchema`, `WebhookFieldSchema`, `CellularFieldSchema`, and `FieldSchema` in `ast.go` from it so no field can ever exist without a `FieldConstraint`, and failing closed if a lookup misses). Store an identical JSON mirror at `dashboard/web/src/lib/rule-field-constraints.json` imported directly by `dashboard/web/src/lib/rules.ts`, and verify exact 1-to-1 structural equality in `TestFieldConstraintsParityWithFrontend` (`dsl_test.go`).
- **JSON Contract Shape (`rule-field-constraints.json` and `dsl.ExportFieldConstraints()`)**:
  ```json
  {
    "len_operators": ["eq", "ne", "gt", "ge", "lt", "le"],
    "static_fields": {
      "cellular.active_slot": {
        "type": "Int",
        "allowed_operators": ["eq"],
        "allow_transforms": false,
        "allowed_int_values": [1, 2]
      },
      "webhook.method": {
        "type": "String",
        "allowed_operators": ["eq", "ne", "in", "!in"],
        "allow_transforms": false,
        "allowed_string_values": ["GET", "POST", "PUT", "PATCH", "DELETE"]
      }
    },
    "dynamic_families": {
      "webhook.header.*": { "type": "String", "allowed_operators": ["..."], "allow_transforms": true },
      "webhook.query.*":  { "type": "String", "allowed_operators": ["..."], "allow_transforms": true },
      "probe_status":     { "type": "Int",    "allowed_operators": ["..."], "allow_transforms": false },
      "probe_body":       { "type": "String", "allowed_operators": ["matches", "!matches"], "allow_transforms": false }
    }
  }
  ```
- **TypeScript consumption & compile-time enforcement (`rules.ts`)**:
  - Type static field entries against `type StaticFieldName = keyof typeof ruleFieldConstraints.static_fields` so TypeScript compilation fails immediately if any static `RULE_FIELDS` entry lacks a key in `rule-field-constraints.json`.
  - Derive `allowedOperators`, `noTransform` (`!allow_transforms`), `pickOnly` (`allowed_int_values != null || allowed_string_values != null`), and closed-enum `presets` (with an optional value→label map such as `1 → "SIM 1"`, `2 → "SIM 2"`) directly from `rule-field-constraints.json` so rendered choices can never drift from `allowed_*_values`.
  - Consume `dynamic_families` (`"webhook.header.*"`, `"webhook.query.*"`, `"probe_status"`, `"probe_body"`) directly inside `getFieldDef`, `buildProbeFields`, and `getAvailableFieldsForContext` so narrowing any dynamic family in Go + JSON immediately propagates to the UI.
  - Fail closed (`return []` operators) if `getBaseOperatorsForField` ever encounters an empty intersection or missing constraint entry, rather than widening to the full type pool.
- **Rationale**: Preserves `dashboard/Dockerfile` stage isolation (`web-builder` copies `web/`; `go-builder` copies `cmd/` + `internal/`), requires zero runtime schema fetch or prop-drilling, and makes CI fail immediately on any Go/JSON or JSON/TS drift.
- **Alternatives considered**:
  - *Runtime `GET /api/rules/schema`*: Adds async loading states and prop-drilling while `rules.ts` still owns UI labels/tooltips/Quick Pick metadata.
  - *Cross-folder file import*: Violates `dashboard/Dockerfile` stage copy boundaries and Go `//go:embed` rules.

### 2. Complete Per-Field Constraint Matrix

The exact constraint matrix enforced identically by `schema.go` and `rule-field-constraints.json`:

| Field / Family | Type | Allowed Operators | Transforms (`lower`/`upper`/`len`) | Closed Enum Values |
|---|---|---|---|---|
| `sms.body`, `sms.sender`, `webhook.body`, `webhook.header.<name>`, `webhook.query.<param>` | `String` | `eq`, `ne`, `contains`, `!contains`, `starts_with`, `!starts_with`, `ends_with`, `!ends_with`, `matches`, `!matches`, `in`, `!in` | Allowed (`len()` → `eq`, `ne`, `gt`, `ge`, `lt`, `le`) | Open |
| `webhook.query` | `String` | `eq`, `ne`, `contains`, `!contains`, `starts_with`, `!starts_with`, `ends_with`, `!ends_with`, `matches`, `!matches` | Allowed (`len()` → `eq`, `ne`, `gt`, `ge`, `lt`, `le`; `lower()`/`upper()` preserve no-`in`) | Open |
| `sms.sim_name`, `webhook.name` | `String` | `eq`, `ne`, `contains`, `!contains`, `in`, `!in` | Forbidden | Open |
| `webhook.content_type` | `String` | `eq`, `ne`, `starts_with`, `!starts_with`, `in`, `!in` | Forbidden | Open |
| `sms.sender.toa`, `webhook.rule_id` | `String` | `eq`, `ne`, `in`, `!in` | Forbidden | Open |
| `webhook.method` | `String` | `eq`, `ne`, `in`, `!in` | Forbidden | `GET`, `POST`, `PUT`, `PATCH`, `DELETE` |
| `cellular.rat` | `String` | `eq`, `ne`, `in`, `!in` | Forbidden | `NR5G-SA`, `NR5G-NSA`, `NR5G`, `LTE`, `WCDMA` |
| `on_router_request_body.<id>`, `on_device_request_body.<id>` | `String` | `matches`, `!matches` | Forbidden | Open (valid RE2) |
| `sms.slot`, `cellular.active_slot` | `Int` | `eq` | N/A (`Int`) | `1`, `2` |
| `sms.length` | `Int` | `gt`, `ge`, `lt`, `le`, `eq`, `ne` | N/A (`Int`) | Open |
| `on_router_request_status.<id>`, `on_device_request_status.<id>` | `Int` | `eq`, `ne`, `gt`, `ge`, `lt`, `le`, `in`, `!in` | N/A (`Int`) | Open |
| `cellular.failover_enabled`, `cellular.slot1.*`, `cellular.slot2.*`, `cellular.esim.available` | `Bool` | `bool` (bare field / `not field`) | N/A (`Bool`) | `Bool` |

### 3. Recursive Operand Constraint Resolution, Spans, and AST Validation Rules

Validation in `parser.go` resolves constraints structurally on AST nodes:

1. **`resolveOperandConstraint(n Node)`**:
   - Unwraps `ParenNode`.
   - `*FieldNode` → returns the field's `FieldConstraint` (static field, `webhook.header.*` / `webhook.query.*`, or `probe_status` / `probe_body`). Fails closed (empty `AllowedOps`) if a resolved field name has no entry.
   - `*FuncCallNode`:
     - `len(...)` → returns `LenConstraint` (`TypeInt`, `AllowedOps: {eq, ne, gt, ge, lt, le}`).
     - `lower(...)` / `upper(...)` → recursively returns `resolveOperandConstraint(n.Arg)` so inner field operator restrictions (such as `webhook.query` forbidding `in`/`!in`) survive transforms.
   - Literals and compound boolean nodes → returns `nil`.
2. **Diagnostic spans (UTF-8 byte offsets)**:
   - Comparison/operator allowlist & `Bool`-field errors report the full comparison span (`[left.Start : right.End]`, matching existing `parser.go` and `dsl_test.go:98`).
   - Closed-enum literal errors report the offending literal's exact span (`lit.Span`).
   - Transform errors report the function call span (`[fn.Start : rp.End]`).
   - Single-leaf negation / `Bool`-literal inversion errors report the outer `NotNode` or `CompareNode` span.
3. **Transform validation (`parsePrimary` for `lower`/`upper`/`len`)**:
   - After verifying `arg.NodeType() == TypeString`, check `resolveOperandConstraint(arg)`: if non-nil and `!constraint.AllowTransforms`, reject with a span diagnostic naming the field and function. Catches parenthesized (`lower((cellular.rat))`) and nested (`lower(upper(cellular.rat))`, `len(lower(sms.sender.toa))`) arguments automatically.
4. **Comparison validation (`eq`/`ne`/`lt`/`le`/`gt`/`ge`, infix/function `contains`/`starts_with`/`ends_with`, `matches`, and `in`)**:
   - **Direct `Bool` field guard**: `isDirectBoolField(n)` unwraps `ParenNode` and `NotNode`; if the result is a `*FieldNode` of `TypeBool`, reject `eq`/`ne` whenever either `left` or `right` satisfies `isDirectBoolField` (instructing bare `field` or `not field`).
   - **Check ordering**: verify `left.NodeType() == right.NodeType()`, then run per-field `AllowedOps` validation BEFORE the generic `TypeInt`-only ordering check so field operands such as `sms.body gt "a"` produce diagnostics naming the field and its allowed operators, while literal-only `"b" gt "a"` still fails the `TypeInt`-only ordering check.
   - **Shared symmetric/reversed comparison check**:
     - For `eq`/`ne`/`lt`/`le`/`gt`/`ge`: validate `op` against `left`'s constraint (if any) AND `flipOp(op)` (`lt`↔`gt`, `le`↔`ge`, `eq`↔`eq`, `ne`↔`ne`) against `right`'s constraint (if any).
     - For `contains`/`starts_with`/`ends_with` (positive infix, infix `not <op>`, and function form) and `matches` (`matches` / `not matches`): run ONE shared helper validating the effective operator (`op` or `"!"+op`) against BOTH `left`'s constraint AND `right`'s constraint (rejecting e.g. `"NR5G" contains cellular.rat`, `"NR5G" not contains cellular.rat`, `sms.body not contains cellular.rat`, and `"ok" not ends_with on_router_request_body.wan_check`).
     - For `in` / `not in`: validate `"in"` (or `"!in"`) against `left`'s constraint.
   - **Closed-enum literal check**:
     - On `CompareNode`: if `left` has `AllowedIntValues`/`AllowedStrValues` and `unwrapParens(right)` is `*LiteralNode`, require the literal to be in the allowed set (reporting `lit.Span`); symmetrically when `right` has a closed enum and `left` is `*LiteralNode`. Field-to-field equality (`sms.slot eq cellular.active_slot`) passes both checks and stays non-DNF in Raw mode.
     - On `InNode`: validate every literal item in `{...}` against `left`'s closed enum set, reporting the span of the first offending item.
5. **Infix `TokNot` and recursive single-leaf negation / `Bool`-literal inversion (`leafPolarity`)**:
   - **Infix `TokNot`**: keep existing lexer behavior accepting `TokNot` (`not` and `!`) followed by `in`, `matches`, `contains`, `starts_with`, or `ends_with`, validate both operands using the shared operator/enum helpers with `"!" + op`, and construct `&NotNode{Inner: ..., Infix: true, Span: ...}`.
   - **Constant Bool literal helper (`evalConstBoolLiteral(n Node) (val bool, ok bool)`)**: unwraps `ParenNode` and `NotNode` (flipping `val` on each `NotNode`) to recognize `true`, `false`, `(false)`, `(not true)`, `not (not false)`, etc.
   - **Recursive `leafPolarity(n Node) (leaf Node, negated bool, ok bool)`**:
     1. Unwrap `ParenNode`.
     2. On `*NotNode`: recurse into `Inner` and flip `negated`.
     3. On `*CompareNode` with `Op == "eq" || Op == "ne"` and `TypeBool` operands:
        - If `evalConstBoolLiteral(Left)` is `(bVal, true)` (and `Right` is not also a const bool literal): flip polarity when `(Op == "eq" && !bVal) || (Op == "ne" && bVal)`, then recurse into `Right`.
        - Symmetrically if `evalConstBoolLiteral(Right)` is `(bVal, true)`: flip polarity on effective `eq false` / `ne true`, then recurse into `Left`.
        - Otherwise (two non-constant boolean predicates, e.g. `(not (sms.body matches "(OK)")) eq (sms.slot eq 2)`): return `(nil, false, false)` (compound — allowed).
     4. On `*CompareNode` or `*InNode` carrying at least one non-nil operand constraint (`resolveOperandConstraint(Left) != nil || resolveOperandConstraint(Right) != nil`): return `(n, false, true)`.
     5. Any other node (`*LogicalNode`, `*FieldNode`, `*LiteralNode`): return `(nil, false, false)`.
   - **Enforcement**: invoke `validateLeafPolarity(node)` whenever constructing a prefix `*NotNode` in `parseNot()` AND whenever constructing a `Bool` `eq`/`ne` `*CompareNode` where one side is a const bool literal. When `leafPolarity` returns `(leaf, negated, true)`, require `"!" + op` (when `negated == true`) or `op` (when `negated == false`) on both constrained operands of `leaf` (with `flipOp` on `Right` for ordering ops).
   - Result: rejects `not (cellular.active_slot eq 1)`, `not not (cellular.active_slot eq 1)`, `(cellular.active_slot eq 1) eq false`, `(cellular.active_slot eq 1) eq (false)`, `(cellular.active_slot eq 1) eq (not true)`, `not ((cellular.active_slot eq 1) eq true)`, `((cellular.active_slot eq 1) eq true) eq false`, `(sms.slot eq 2) ne true`, `not (sms.body eq "x")`, and `not (sms.length gt 10)` — while preserving `(sms.body contains "spam") eq (not true)`, `(not (sms.body matches "(OK)")) eq (false or false)`, `(on_device_request_status.p eq 200 and sms.slot eq 2) eq false`, `not (sms.slot eq 1 and sms.body contains "X")`, and `not not (sms.body matches "(OK)")`.

### 4. Infix Negation Dry-Run Trace Polarity & Active-Probe Notice Propagation (`ast.go`, `eval.go`)

- Add `Infix bool` to `NotNode` in `ast.go` (set `true` for infix `not in`, `not matches`, `not contains`, `not starts_with`, `not ends_with`).
- Add `notice string` to `evalOutcome` in `eval.go` so inner leaf evaluators (`evalCompareLeaf`, `evalInLeaf`) return the `ProbeResponse.Notice` alongside `val`.
- When evaluating a `NotNode` with `Infix == true` (in both `evalPassive` and `evalActive`):
  1. Evaluate `node.Inner` with `suppressTrace = true` (so the inner leaf does NOT emit a trace under the negated span).
  2. If `inner.val == triUnknown` (active probe in Phase 1 `evalPassive`): return `evalOutcome{val: triUnknown}` WITHOUT recording any trace, so Phase 2 or `appendSkippedProbeTraces` handles it cleanly.
  3. When `out.val != triUnknown`: mark `s.tracedNodes[node.Inner] = true` (preventing `appendSkippedProbeTraces` from emitting a bogus `Skipped` trace for an already-evaluated active probe) and record ONE `ClauseTrace` on `node` with `node.Span`, `Result: out.val == triTrue`, and `Notice: inner.notice`.
- Update `appendSkippedProbeTraces` (`eval.go:512-525`): when encountering an `Infix: true` `*NotNode` whose `nodeContainsProbe(node)` is true and `!s.tracedNodes[node]`, record ONE `Skipped` trace on `node` and mark `s.tracedNodes[node.Inner] = true` so the inner leaf is not traced a second time.

### 5. Exact Structured DNF Validation, Canonical Serialization & Pre-Existing Stored Rules

  - **Critical correctness fix on `lexer.go` multi-byte diagnostics**: Lexer identifiers (`isIdentStart`/`isIdentCont`) restrict strictly to ASCII `[A-Za-z_][A-Za-z0-9_.]*` rather than casting raw bytes with `unicode.IsLetter`, and unexpected character errors decode full UTF-8 rune byte width (`Span{Start: i, End: i + size}`) via `utf8.DecodeRuneInString`.
  - **Preserve exact JSON numbers & browser safe integer bounds (`handler.go`, `dnf.go`)**:
    - In `handleParse`, configure `dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)); dec.UseNumber()` before decoding `req`, so JSON numbers inside `DNFLeaf.Value` decode as `json.Number` preserving their exact raw text rather than rounding via `float64`. When `req.DNF != nil`, run `ParseForContext` + `ToDNF` on the formatted canonical expression so `is_dnf` and normalized AST state match expression parsing consistently.
    - In `ToDNF` (`nodeToDNFLeaf`), keep any `CompareNode` or `InNode` containing an `int64` literal outside IEEE-754 safe bounds (`[-9007199254740991, 9007199254740991]`) out of DNF (`ToDNF` returns `false`) so `JSON.parse` in the browser never silently mutates 64-bit integers during Raw → Visual → Raw conversion.
- **Strict `FromDNFForContext` validation (`dashboard/internal/rules/dsl/dnf.go`)**:
  - If `model.MatchAll`: reject with a diagnostic when `len(model.Groups) > 0`; otherwise return `"true", nil`.
  - For each leaf BEFORE formatting:
    1. Validate `lf.Field` via `Lex(lf.Field)` requiring `len(toks) == 2 && toks[0].Kind == TokIdent && toks[0].Lexeme == lf.Field` (rejects keywords like `true`/`false`, parens, operators, control chars, AND leading/trailing whitespace such as `" cellular.active_slot "` or `" sms.body\n"`).
    2. Resolve `lf.Field` in `pctx` against the authoritative `FieldConstraint` registry.
    3. Validate `lf.Transform` is one of `""`, `"lower"`, `"upper"`, `"len"`; reject non-empty `lf.Transform` when `lf.Operator == "bool"` or `!constraint.AllowTransforms`.
    4. Resolve the effective operand constraint (`LenConstraint` when `lf.Transform == "len"`, otherwise the field's `FieldConstraint`), validate `lf.Operator` is in the known operator set (`bool`, `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `contains`, `starts_with`, `ends_with`, `matches`, `in`), and verify the effective key (`"bool"` for Bool, or `"!"+op` when `lf.Negated` else `op`) is in the effective operand's `AllowedOps`.
    5. Validate `lf.Value` exact type and integrality BEFORE formatting:
       - `operator == "bool"`: `lf.Value` must be `nil`.
       - Exact integer parser helper (`parseStrictDNFInt(v any) (int64, error)`): accepts `int`, `int64`, `json.Number` parsed strictly via `strconv.ParseInt(n.String(), 10, 64)` (rejecting `1.5`, `1.0000000000000001`, `1e0`, and overflow), or finite integral `float64` (`!IsNaN && !IsInf && Trunc(x) == x`), requiring every integer in Visual `DNFModel` to lie within IEEE-754 safe integer bounds (`[-9007199254740991, 9007199254740991]`); rejects strings, booleans, slices, maps (while reporting a clear safe-range error for raw digit strings outside `±9007199254740991`).
       - `operator == "in"`: `lf.Value` must be a non-empty slice where every element is `string` (for `TypeString`) or passes `parseStrictDNFInt` (for `TypeInt`).
       - Scalar operators: `lf.Value` must strictly be `string` (for `TypeString`) or pass `parseStrictDNFInt` (for `TypeInt`); never coerce arbitrary types with `fmt.Sprintf("%v", x)`.
  - Emit canonical infix negation for all five infix-negatable operators when `lf.Negated == true`: `not in {...}`, `not matches ...`, `not contains "..."`, `not starts_with "..."`, and `not ends_with "..."`.
  - Still run `ParseForContext` on the final serialized expression (verifying RE2 compilation, outbound webhook ID existence, and closed-enum domains).
- **Pre-existing persisted rules (`store.go`, `engine.go`)**:
  - `dsl.ExtractOutboundRuleIDsLexical(expr string) []string`: lexes `expr` with `dsl.Lex` and extracts `ruleID` via `ParseProbeField` on `TokIdent` tokens only (no string-blind regex fallback, so quoted string/regex literals can never trigger false `409 Conflict` errors; all rules previously persisted via the API are lexically valid). `Store.OutboundReferences` uses `ReferencedOutboundRuleIDs(ast)` when `ParseForContext` succeeds and falls back to `ExtractOutboundRuleIDsLexical(r.Expression)` when it fails — preserving HTTP `409 Conflict` delete and `rule_id`-rename guards on all stored rules.
  - `Rule` struct in `store.go` adds `ExpressionValid bool` (`expression_valid`) and `ExpressionError string` (`expression_error,omitempty`), populated by `scanRule` from its existing `ParseForContext` call.
  - `engine.go` `evaluateAndExecuteRule` continues to fail closed (`return false`) on `diag != nil` and logs a secret-free structured warning (`rule_id`, `trigger_type`, `reason: "invalid_expression"`, `span_start: diag.Start`, `span_end: diag.End` — NEVER logging `diag.Message` or `rule.Expression`), deduplicated in memory per `(rule.ID, rule.UpdatedAt)` so an invalid `@every 1m` scheduled rule logs once per revision rather than every minute.

### 6. Frontend Hardening: UTF-8 Spans, Visual Builder, Raw Editor & List Visibility

- **UTF-8 byte span conversion (`ExpressionEditor.tsx`, `RulesPage.tsx`, `lib/rules.ts`)**:
  - Add `utf8ByteOffsetToUtf16Index(text: string, byteOffset: number): number` iterating UTF-8 byte widths per Unicode code point.
  - Use converted UTF-16 indices in `ExpressionEditor.tsx` for both `renderDiagnosticSnippet` slicing and the diagnostic header `[start:end]` label (and in `RulesPage.tsx` Dry-Run error display) so multibyte/CJK expressions such as `sms.body contains "验证码" and cellular.active_slot ne 1` highlight `cellular.active_slot ne 1` and display matching offsets accurately instead of returning `null`.
- **Visual Builder (`rules.ts`, `ExpressionEditor.tsx`, `ValueTagInput.tsx`)**:
  - Drive `allowedOperators`, `noTransform`, `pickOnly`, closed-enum `presets`, dynamic-family constraints, and `LEN_INT_OPERATORS` from `rule-field-constraints.json`.
  - Remove unauthorized fallback operator injection in `getOperatorsForLeaf` (deleting dead `FALLBACK_LABELS`), remove the empty-intersection full-pool fallback in `getBaseOperatorsForField` (fail closed to `[]`), fail closed on unknown fields in `getFieldDef` (`allowedOperators: []`), derive `ORDERED_STATIC_FIELDS` exhaustively from `STATIC_FIELD_UI_META`, guard empty operator lists in `changeLeafField`/`changeLeafTransform`, remove unlisted value injection in `pickOptions`, and simplify `getBoolLeafValue` to `!leaf.negated`.
  - Enforce safe integer bounds (`±9007199254740991`) via `parseSafeVisualInt` in `NumericValueInput` (`ExpressionEditor.tsx`) and `ValueTagInput.tsx` (rejecting/warning out-of-range integers rather than silently rounding with `parseInt`).
  - Widen the Operator `RuleSelect` menu (`menuClassName="w-max min-w-full sm:min-w-[310px] max-w-[calc(100vw-2rem)]"`) so `does not contain`, `does not start with`, `does not end with`, and `does not match regex` display untruncated with badges and checkmarks.
- **Raw Expression Editor (`ExpressionEditor.tsx`, `RuleEditor.tsx`, `RulesPage.tsx`)**:
  - Group quick-insert chips into logical tokens (`and`, `or`, `not`, `true`) and comparison/predicate operators (`eq`, `ne`, `gt`, `ge`, `lt`, `le`, `contains`, `not contains`, `starts_with`, `not starts_with`, `ends_with`, `not ends_with`, `matches`, `not matches`, `in {…}`, `not in {…}`), adapting `in`/`not in` insert snippets to the detected operand type (`String` vs `Int`).
  - Track textarea `selectionStart` (`onChange`, `onSelect`, `onClick`, `onKeyUp`, and after `insertAtCursor`).
  - `resolveRawCursorOperand(beforeCursor, ctx, sources)`:
    - Matches an immediately preceding field or `transform(field)` with optional surrounding parentheses and zero or more trailing whitespace characters.
    - Checks field availability strictly against the active `(ruleKind, triggerSource, outboundWebhooks)` context (and rejects reserved webhook headers `authorization`/`proxy_authorization`/`cookie`).
    - If a syntactically recognizable field/transform precedes the cursor but is unavailable in the active context or applies a transform to a non-transformable/non-String field, returns `{ status: "invalid", label, reason }` → disables ALL comparison/predicate chips with an explanatory `title` tooltip.
    - If valid: enables ONLY comparison/predicate operators in that operand's `AllowedOps` (for `Bool` fields, disables all comparison chips while keeping `and`/`or` enabled) and labels the bar `Operators (for <operand>):`.
    - If no field/transform precedes the cursor: filters comparison/predicate chips to the context-wide union across all context-available fields, INCLUDING `LEN_INT_OPERATORS` whenever any context-available `String` field has `allow_transforms: true`.
  - **Context-keyed raw validation, timer cancellation & stale conversion/save guards (`RulesPage.tsx`, `RuleEditor.tsx`, `ExpressionEditor.tsx`)**:
    - Call `clearTimers()` at the start of `handleRuleKindChange`, `handleTriggerSourceChange`, `saveRule`, and `openDryRun` so queued debounced validations from a prior context can never overwrite the new context's result; in `openDryRun`, re-validate unvalidated raw expressions immediately and abort opening Dry-Run when Visual DNF sync fails.
    - Increment `parseSeqRef.current` immediately inside `handleChangeRawExpression` so any in-flight `switchToVisual` parse cannot overwrite a newer keystroke made before the 240 ms debounce fires; disable editable form controls inside `<fieldset disabled={saving}>` (and Back/Dry-Run/Cancel buttons) while saving; and guard `saveRule`'s `try`/`catch` handlers with `seqAtSubmit === parseSeqRef.current` so a delayed response or HTTP 400 from an earlier draft never silently closes a newer edit or overwrites its `diagError`/`validatedRawKey`.
    - Track `validatedRawKey` (`${kind}:${triggerSource}:${expression}`), updating it across `validateRawExpression`, `openEditRule` (preserving `expression_valid === false` on parse errors and supplying a fallback diagnostic message when needed), `switchToVisual` (clearing `validatedRawKey` on transient catch), and matching `saveRule` catch, and resetting on `openNewRule` / `switchToRaw` / visual sync.
    - Compute `rawInvalid = editorMode === "raw" && diagError !== null && validatedRawKey === currentRawKey` and pass it from `RulesPage.tsx` → `RuleEditor.tsx` (disables Save) → `ExpressionEditor.tsx` (disables `Use expression builder`).
    - Gate the raw-only amber banner in `ExpressionEditor.tsx` on `{!isDNF && !diagError && (...)}` with copy covering both nested non-DNF logic and 64-bit integer literals outside `±9007199254740991`.
  - **Rules list visibility (`RulesPage.tsx`)**:
    - Render a destructive `Invalid expression` badge (with `title={r.expression_error}`) when `r.expression_valid === false` instead of `Raw AST`.
    - Wrap `toggleRuleEnabled`, `moveRule`, and `deleteRule` in `try/catch` displaying API errors via `setError(...)`.

## Risks / Trade-offs

- **[Pre-existing saved rules using now-disallowed operators fail closed and cannot be toggled without editing]** → Previously saved rules like `cellular.active_slot ne 1` or `sms.sender.toa contains "inter"` stop matching live events, and toggling their enable switch via `PUT /api/rules/{id}` returns HTTP `400` until the expression is fixed (intentional: `PUT /api/rules/{id}` always validates the full rule payload without adding a validation-bypass path). Mitigation: `GET /api/rules` flags them with `expression_valid: false` and an `Invalid expression` badge in the Rules list; `toggleRuleEnabled` catches the error and displays an error banner guiding the operator to edit the rule; `engine.go` logs one secret-free warning per `(rule_id, updated_at)`; `Store.OutboundReferences` keeps their Outbound Webhook `409 Conflict` guards active via lexical extraction; opening the rule lands in Raw mode with inline diagnostics (and no contradictory valid-non-DNF notice).
- **[Modem reporting a `cellular.rat` string outside the 5 closed presets]** → Runtime `cellular.rat` can also carry `UMTS`, `Unknown`, `RAT-<n>` (`types.go:236-252`), raw `AT+QNWINFO` access tech (`qos.go:125`, e.g., `HSPA+` or `GSM`), or `""` when no RAT is known (`engine.go:1159-1168`), whereas the closed enum intentionally locks `cellular.rat` to the five UI presets (`NR5G-SA`, `NR5G-NSA`, `NR5G`, `LTE`, `WCDMA`). Mitigation: matches the user-confirmed closed-enum requirement; adding a RAT value later updates one entry in `schema.go` and `rule-field-constraints.json` (enforced by parity test, automatically updating frontend `pickOnly` choices).
- **[Existing unit test fixtures with relaxed expressions]** → `dsl_test.go:42` uses `sms.sender.toa contains "inter"` (with `SMSSenderTOA: "91 international"` at `:50`) and `dsl_test.go:126` uses `(sms.slot eq 2) eq false` (with `EvalContext{SMSSlot: 1}` at `:130`). Mitigation: update `dsl_test.go:42` & `:50` together to `"91 international, ISDN/telephone"` with `eq`, update `dsl_test.go:126` & `:130` together to `(sms.slot eq 1 and sms.body contains "a") eq true and (sms.slot eq 1 and sms.body contains "b") eq false` with `EvalContext{SMSSlot: 1, SMSBody: "a"}`, and add explicit negative assertions for both old expressions.
- **[Cursor look-behind heuristic in Raw Expression Editor]** → Regex look-behind on `expression.slice(0, selectionStart)` handles bare fields, `transform(field)`, optional parentheses, and zero+ trailing spaces, but does not parse arbitrary nested expressions. Mitigation: falls back cleanly to context-wide allowed operators when no field/transform precedes the cursor, and backend `/api/rules/parse` always acts as the authoritative gate.
