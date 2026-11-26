package dsl

import "testing"

func TestDSLPrecedenceFieldsRegexAndDNFRoundTrip(t *testing.T) {
	// 1. Compound expression with raw regex and cellular state
	expr := `(sms.slot eq 1 and cellular.active_slot eq 1) and sms.body matches r#"告警.*?(触发|恢复)"#`
	ast, diag := Parse(expr)
	if diag != nil {
		t.Fatalf("unexpected parse diagnostic: %v", diag)
	}
	res := Eval(ast, EvalContext{
		SMSBody:                 "测试告警已触发，请检查",
		SMSSlot:                 1,
		CellularActiveSlot:      1,
		CellularFailoverEnabled: true,
		CellularRAT:             "NR5G-SA",
	}, expr)
	if !res.Matched {
		t.Fatal("expected expression to match")
	}
	if len(res.Captures) < 2 || res.Captures[1] != "触发" {
		t.Fatalf("expected lazy capture group 1 = '触发', got %v", res.Captures)
	}

	// Negated matches must NOT bind regex captures
	negExpr := `not (sms.body matches r#"code=(\d+)"#) and sms.body matches r#"pin=(\d+)"#`
	negAST, diag := Parse(negExpr)
	if diag != nil {
		t.Fatal(diag)
	}
	negRes := Eval(negAST, EvalContext{SMSBody: "pin=7788"}, negExpr)
	if !negRes.Matched || len(negRes.Captures) < 2 || negRes.Captures[1] != "7788" {
		t.Fatalf("expected capture from non-negated matches only, got %+v", negRes)
	}

	// 2. All fields, bare Bool leaves, functions, and operator precedence (and binds tighter than or)
	allFieldsExpr := `cellular.failover_enabled and sms.length > 5 and sms.sender.toa contains "inter" and sms.sim_name != "" and cellular.rat == "NR5G-SA" or sms.slot == 2 and not cellular.failover_enabled`
	allAST, diag := Parse(allFieldsExpr)
	if diag != nil {
		t.Fatalf("allFieldsExpr failed: %v", diag)
	}
	allRes := Eval(allAST, EvalContext{
		SMSBody:                 "Hello World",
		SMSSender:               "+15550100123",
		SMSSenderTOA:            "91 international",
		SMSSlot:                 1,
		SMSSimName:              "SIM1",
		CellularActiveSlot:      1,
		CellularFailoverEnabled: true,
		CellularRAT:             "NR5G-SA",
	}, allFieldsExpr)
	if !allRes.Matched {
		t.Fatal("expected allFieldsExpr to evaluate true")
	}

	// 3. Round-trip DNF including function-form starts_with and lower()
	dnfExpr := `(sms.slot eq 1 and lower(sms.body) contains "otp" and starts_with(sms.sender, "+1555")) or (sms.sender in {"55501" "CarrierA"} and not cellular.failover_enabled)`
	dnfAST, diag := Parse(dnfExpr)
	if diag != nil {
		t.Fatal(diag)
	}
	model, isDNF := ToDNF(dnfAST)
	if !isDNF || len(model.Groups) != 2 || len(model.Groups[0].Leaves) != 3 || len(model.Groups[1].Leaves) != 2 {
		t.Fatalf("unexpected DNF conversion: isDNF=%v model=%+v", isDNF, model)
	}
	if model.Groups[0].Leaves[1].Transform != "lower" || model.Groups[0].Leaves[2].Operator != "starts_with" {
		t.Fatalf("expected normalized lower() and starts_with() leaves, got %+v", model.Groups[0].Leaves)
	}
	canonical, diag := FromDNF(*model)
	if diag != nil {
		t.Fatalf("FromDNF failed: %v", diag)
	}
	reAST, diag := Parse(canonical)
	if diag != nil {
		t.Fatalf("re-parse canonical failed: %v", diag)
	}
	model2, isDNF2 := ToDNF(reAST)
	if !isDNF2 || len(model2.Groups) != 2 {
		t.Fatalf("round-trip DNF mismatch: %+v", model2)
	}

	// 4. Non-DNF nested expression stays non-DNF without error
	nonDNFExpr := `sms.slot eq 1 and not (sms.sender eq "A" and (sms.body contains "X" or sms.body contains "Y"))`
	nonDNFAST, diag := Parse(nonDNFExpr)
	if diag != nil {
		t.Fatal(diag)
	}
	if _, ok := ToDNF(nonDNFAST); ok {
		t.Fatal("expected deeply nested expression to be detected as non-DNF")
	}

	// 5. Type mismatch and invalid RE2 return character-span diagnostics
	if _, diag := Parse(`sms.slot contains "1"`); diag == nil || diag.Start != 0 || diag.End == 0 {
		t.Fatalf("expected character-span diagnostic for type mismatch, got %+v", diag)
	}
	if _, diag := Parse(`sms.body matches r#"(unclosed"#`); diag == nil || diag.Start < 10 {
		t.Fatalf("expected character-span diagnostic for invalid RE2, got %+v", diag)
	}

	// 6. Ideographic space (U+3000) & non-ASCII UTF-8 round-trip through DNF without \u3000 corruption
	uniExpr := `sms.body contains "测试　消息"`
	uniAST, diag := Parse(uniExpr)
	if diag != nil {
		t.Fatalf("unicode parse failed: %+v", diag)
	}
	uniDNF, ok := ToDNF(uniAST)
	if !ok {
		t.Fatal("expected DNF")
	}
	uniOut, diag := FromDNF(*uniDNF)
	if diag != nil || uniOut != uniExpr {
		t.Fatalf("expected exact unicode round-trip %q, got %q diag=%+v", uniExpr, uniOut, diag)
	}
	// \uXXXX escapes are also decoded accurately by lexer
	escAST, diag := Parse(`sms.body contains "A\u3000B"`)
	if diag != nil || !Eval(escAST, EvalContext{SMSBody: "A\u3000B"}, "").Matched {
		t.Fatalf("expected \\u3000 escape match, diag=%+v", diag)
	}

	// 7. Boolean sub-expression comparison evaluates accurately
	boolCmpAST, diag := Parse(`(sms.slot eq 1) eq true and (sms.slot eq 2) eq false`)
	if diag != nil {
		t.Fatal(diag)
	}
	if !Eval(boolCmpAST, EvalContext{SMSSlot: 1}, "").Matched {
		t.Fatal("expected (sms.slot eq 1) eq true and (sms.slot eq 2) eq false to evaluate true")
	}
}
