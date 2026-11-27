package dsl

import (
	"reflect"
	"strings"
	"testing"
)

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

func TestContextScopedFieldsInfixNegationAndCellularAvailability(t *testing.T) {
	outboundIDs := map[string]struct{}{
		"wan_check": {},
		"api_probe": {},
	}
	schedCtx := ParseContext{Kind: KindSchedule, OutboundRuleIDs: outboundIDs}
	whCtx := ParseContext{Kind: KindTrigger, TriggerSource: TriggerSourceInboundWebhook, OutboundRuleIDs: outboundIDs}
	smsCtx := ParseContext{Kind: KindTrigger, TriggerSource: TriggerSourceInboundSMS, OutboundRuleIDs: outboundIDs}

	// Scheduled rules reject sms.* and webhook.*
	for _, bad := range []string{`sms.body contains "OTP"`, `webhook.body contains "restart"`} {
		if _, diag := ParseForContext(bad, schedCtx); diag == nil || diag.End <= diag.Start {
			t.Fatalf("expected schedule rejection with span for %q, got %+v", bad, diag)
		}
	}
	// inbound_sms rejects webhook.* and inbound_webhook rejects sms.*
	if _, diag := ParseForContext(`webhook.rule_id eq "ha"`, smsCtx); diag == nil {
		t.Fatal("expected inbound_sms to reject webhook.rule_id")
	}
	if _, diag := ParseForContext(`sms.slot eq 1`, whCtx); diag == nil {
		t.Fatal("expected inbound_webhook to reject sms.slot")
	}

	// Sensitive webhook headers rejected case-insensitively
	for _, badHdr := range []string{
		`webhook.header.authorization eq "x"`,
		`webhook.header.Authorization eq "x"`,
		`webhook.header.PROXY_AUTHORIZATION eq "x"`,
		`webhook.header.Cookie eq "x"`,
	} {
		if _, diag := ParseForContext(badHdr, whCtx); diag == nil {
			t.Fatalf("expected sensitive header rejection for %q", badHdr)
		}
	}

	// Allowed inbound_webhook dynamic header & query fields
	whExpr := `webhook.rule_id eq "ha" and webhook.method eq "POST" and webhook.header.X_Custom_Sig eq "ok" and webhook.query.action eq "switch"`
	whAST, diag := ParseForContext(whExpr, whCtx)
	if diag != nil {
		t.Fatalf("valid inbound_webhook expr failed: %v", diag)
	}
	whRes := Eval(whAST, EvalContext{
		WebhookRuleID:      "ha",
		WebhookMethod:      "POST",
		WebhookHeaders:     map[string]string{"x-custom-sig": "ok"},
		WebhookQueryParams: map[string][]string{"action": {"switch"}},
	}, whExpr)
	if !whRes.Matched {
		t.Fatal("expected inbound_webhook expr to match")
	}

	// Unknown outbound webhook rule_id rejected when SkipOutboundIDLookup=false
	if _, diag := ParseForContext(`on_router_request_status.nonexistent eq 200`, schedCtx); diag == nil || !strings.Contains(diag.Message, "nonexistent") {
		t.Fatalf("expected unknown outbound rule_id error, got %+v", diag)
	}
	// Non-regex operator or transform on probe body rejected
	for _, badProbe := range []string{
		`on_device_request_body.api_probe eq "ok"`,
		`on_device_request_body.api_probe contains "ok"`,
		`on_device_request_body.api_probe in {"ok"}`,
		`contains(on_device_request_body.api_probe, "ok")`,
		`lower(on_device_request_body.api_probe) matches r#"ok"#`,
		`len(on_router_request_body.wan_check) gt 0`,
	} {
		if _, diag := ParseForContext(badProbe, schedCtx); diag == nil {
			t.Fatalf("expected probe body restriction error for %q", badProbe)
		}
	}

	// All 7 cellular availability booleans + infix `not in` + infix `not matches` + MatchAll DNF round-trips
	schedExpr := `(cellular.slot1.data_available and on_router_request_status.wan_check not in {200 204}) or (not cellular.slot1.registered and cellular.esim.available and on_device_request_body.api_probe not matches r#"healthy"#)`
	schedAST, diag := ParseForContext(schedExpr, schedCtx)
	if diag != nil {
		t.Fatalf("valid schedule probe/cellular expr failed: %v", diag)
	}
	refs := ReferencedOutboundRuleIDs(schedAST)
	if !reflect.DeepEqual(refs, []string{"api_probe", "wan_check"}) {
		t.Fatalf("unexpected ReferencedOutboundRuleIDs: %v", refs)
	}
	if !ReferencesCellular(schedAST) || !ReferencesESIM(schedAST) {
		t.Fatal("expected ReferencesCellular and ReferencesESIM true")
	}
	model, isDNF := ToDNF(schedAST)
	if !isDNF || len(model.Groups) != 2 {
		t.Fatalf("expected DNF with 2 groups, got isDNF=%v model=%+v", isDNF, model)
	}
	if !model.Groups[0].Leaves[1].Negated || model.Groups[0].Leaves[1].Operator != "in" {
		t.Fatalf("expected infix 'not in' converted to Negated=true Operator='in', got %+v", model.Groups[0].Leaves[1])
	}
	if !model.Groups[1].Leaves[2].Negated || model.Groups[1].Leaves[2].Operator != "matches" {
		t.Fatalf("expected infix 'not matches' converted to Negated=true Operator='matches', got %+v", model.Groups[1].Leaves[2])
	}
	serialized, diag := FromDNFForContext(*model, schedCtx)
	if diag != nil {
		t.Fatalf("FromDNFForContext failed: %v", diag)
	}
	reAST, diag := ParseForContext(serialized, schedCtx)
	if diag != nil {
		t.Fatalf("re-parse serialized DNF failed (%q): %v", serialized, diag)
	}
	if _, ok := ToDNF(reAST); !ok {
		t.Fatalf("expected re-parsed DNF valid")
	}

	// Prefix negation produces identical DNF leaf to infix negation
	prefAST, diag := ParseForContext(`not (on_router_request_status.wan_check in {200 204}) and not (on_device_request_body.api_probe matches r#"err"#)`, schedCtx)
	if diag != nil {
		t.Fatalf("prefix negation failed: %v", diag)
	}
	prefDNF, ok := ToDNF(prefAST)
	if !ok || !prefDNF.Groups[0].Leaves[0].Negated || !prefDNF.Groups[0].Leaves[1].Negated {
		t.Fatalf("expected prefix negation DNF leaves, got %+v", prefDNF)
	}

	// MatchAll (`true`) across all modes
	for _, pctx := range []ParseContext{smsCtx, whCtx, schedCtx} {
		tAST, diag := ParseForContext("true", pctx)
		if diag != nil {
			t.Fatalf("ParseForContext(true) failed for %+v: %v", pctx, diag)
		}
		tDNF, ok := ToDNF(tAST)
		if !ok || !tDNF.MatchAll {
			t.Fatalf("expected MatchAll=true for 'true', got ok=%v dnf=%+v", ok, tDNF)
		}
		out, diag := FromDNFForContext(*tDNF, pctx)
		if diag != nil || out != "true" {
			t.Fatalf("FromDNFForContext(MatchAll) = %q, %v", out, diag)
		}
	}

	// Verify all 7 cellular availability fields evaluate cleanly
	allCellExpr := `cellular.slot1.sim_available and cellular.slot2.sim_available and cellular.esim.available and cellular.slot1.registered and cellular.slot2.registered and cellular.slot1.data_available and not cellular.slot2.data_available`
	allCellAST, diag := ParseForContext(allCellExpr, schedCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	allCellRes := Eval(allCellAST, EvalContext{
		CellularSlot1SIMAvailable:  true,
		CellularSlot2SIMAvailable:  true,
		CellularESIMAvailable:      true,
		CellularSlot1Registered:    true,
		CellularSlot2Registered:    true,
		CellularSlot1DataAvailable: true,
		CellularSlot2DataAvailable: false,
	}, allCellExpr)
	if !allCellRes.Matched {
		t.Fatal("expected all 7 cellular availability booleans to evaluate true")
	}
}

func TestThreeValuedDeferredEvaluationMemoizationAndBranchCaptures(t *testing.T) {
	outboundIDs := map[string]struct{}{
		"wan_check": {},
		"health":    {},
		"api_probe": {},
	}
	smsCtx := ParseContext{Kind: KindTrigger, TriggerSource: TriggerSourceInboundSMS, OutboundRuleIDs: outboundIDs}
	schedCtx := ParseContext{Kind: KindSchedule, OutboundRuleIDs: outboundIDs}

	// Case (a): AND short-circuits passively -> 0 probes
	exprA := `on_router_request_status.wan_check ne 200 and sms.sender eq "10086"`
	astA, diag := ParseForContext(exprA, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	probeCalls := 0
	resA := Eval(astA, EvalContext{
		SMSSender: "10010",
		ProbeExec: func(string, string) ProbeResponse {
			probeCalls++
			return ProbeResponse{StatusCode: 500}
		},
	}, exprA)
	if resA.Matched || probeCalls != 0 {
		t.Fatalf("case (a) expected false with 0 probes, got matched=%v calls=%d", resA.Matched, probeCalls)
	}
	var sawSkipped bool
	for _, tr := range resA.Trace {
		if tr.Skipped {
			sawSkipped = true
		}
	}
	if !sawSkipped {
		t.Fatalf("expected skipped probe trace in case (a), got %+v", resA.Trace)
	}

	// Case (b): OR short-circuits passively -> 0 probes
	exprB := `(sms.slot eq 1 and on_router_request_status.wan_check ne 200) or sms.body contains "URGENT"`
	astB, diag := ParseForContext(exprB, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	probeCalls = 0
	resB := Eval(astB, EvalContext{
		SMSSlot: 1,
		SMSBody: "URGENT alert",
		ProbeExec: func(string, string) ProbeResponse {
			probeCalls++
			return ProbeResponse{StatusCode: 500}
		},
	}, exprB)
	if !resB.Matched || probeCalls != 0 {
		t.Fatalf("case (b) expected true with 0 probes, got matched=%v calls=%d", resB.Matched, probeCalls)
	}

	// Case (c): OR evaluates active probe when passive disjunct is false (`sms.slot eq 1 or on_device_request_status.health eq 200`)
	exprC := `sms.slot eq 1 or on_device_request_status.health eq 200`
	astC, diag := ParseForContext(exprC, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	probeCalls = 0
	resC := Eval(astC, EvalContext{
		SMSSlot: 2,
		ProbeExec: func(exec, rid string) ProbeResponse {
			probeCalls++
			if exec != "device" || rid != "health" {
				t.Fatalf("unexpected probe target (%q, %q)", exec, rid)
			}
			return ProbeResponse{StatusCode: 200}
		},
	}, exprC)
	if !resC.Matched || probeCalls != 1 {
		t.Fatalf("case (c) expected true with 1 probe, got matched=%v calls=%d", resC.Matched, probeCalls)
	}

	// Per-evaluation memoization across status + body on the same (executor, rule_id)
	exprMemo := `on_device_request_status.api_probe eq 200 and on_device_request_body.api_probe matches r#"status":"(ok|degraded)"#`
	astMemo, diag := ParseForContext(exprMemo, schedCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	probeCalls = 0
	resMemo := Eval(astMemo, EvalContext{
		ProbeExec: func(string, string) ProbeResponse {
			probeCalls++
			return ProbeResponse{StatusCode: 200, Body: `{"status":"degraded"}`}
		},
	}, exprMemo)
	if !resMemo.Matched || probeCalls != 1 || len(resMemo.Captures) < 2 || resMemo.Captures[1] != "degraded" {
		t.Fatalf("memoization/capture failed: res=%+v calls=%d", resMemo, probeCalls)
	}

	// Branch-accurate capture binding: falsified AND branch must NOT shadow winning OR branch
	exprCap := `(sms.body matches r#"bad=(\w+)"# and sms.slot eq 2) or sms.body matches r#"good=(\w+)"#`
	astCap, diag := ParseForContext(exprCap, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	resCap := Eval(astCap, EvalContext{
		SMSSlot: 1,
		SMSBody: "bad=WRONG good=RIGHT",
	}, exprCap)
	if !resCap.Matched || len(resCap.Captures) < 2 || resCap.Captures[1] != "RIGHT" {
		t.Fatalf("expected winning OR branch capture RIGHT, got %+v", resCap.Captures)
	}
}

func TestDoubleNegationCapturesRoundTripAndBoolCompareShortCircuit(t *testing.T) {
	smsCtx := ParseContext{
		Kind:            KindTrigger,
		TriggerSource:   TriggerSourceInboundSMS,
		OutboundRuleIDs: map[string]struct{}{"p": {}},
	}

	// 1. Double negation Visual <-> Raw round-trip must preserve identical captures (astra-B5 / I-5)
	expr := `not not (sms.body matches "(OK)")`
	root, diag := ParseForContext(expr, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	m, ok := ToDNF(root)
	if !ok {
		t.Fatalf("expected %q to convert to DNF", expr)
	}
	formatted, diag := FromDNFForContext(*m, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	other, diag := ParseForContext(formatted, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	ctx := EvalContext{SMSBody: "OK", SMSSlot: 1}
	a := Eval(root, ctx, expr)
	b := Eval(other, ctx, formatted)
	if !a.Matched || !b.Matched || len(a.Captures) != 2 || len(b.Captures) != 2 || a.Captures[1] != "OK" || b.Captures[1] != "OK" {
		t.Fatalf("round-trip capture mismatch %q -> %q: a=%+v b=%+v", expr, formatted, a, b)
	}

	// Triple negation must NOT bind captures when matching non-matching body
	exprTriple := `not not not (sms.body matches "(OK)")`
	astTriple, diag := ParseForContext(exprTriple, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	resTriple := Eval(astTriple, EvalContext{SMSBody: "NO"}, exprTriple)
	if !resTriple.Matched || len(resTriple.Captures) != 0 {
		t.Fatalf("expected triple-negated match on non-matching body with 0 captures, got %+v", resTriple)
	}

	// De Morgan equivalent: not (not (sms.body matches "(OK)") or sms.slot eq 2) === sms.body matches "(OK)" and sms.slot ne 2
	exprDM := `not (not (sms.body matches "(OK)") or sms.slot eq 2)`
	astDM, diag := ParseForContext(exprDM, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	resDM := Eval(astDM, EvalContext{SMSBody: "OK", SMSSlot: 1}, exprDM)
	if !resDM.Matched || len(resDM.Captures) != 2 || resDM.Captures[1] != "OK" {
		t.Fatalf("expected De Morgan double-negated capture OK, got %+v", resDM)
	}

	// Double-negated active probe body match must also preserve captures in Phase 2
	exprProbeDN := `not not (on_device_request_body.p matches "(OK)")`
	astProbeDN, diag := ParseForContext(exprProbeDN, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	resProbeDN := Eval(astProbeDN, EvalContext{
		ProbeExec: func(string, string) ProbeResponse {
			return ProbeResponse{StatusCode: 200, Body: "OK"}
		},
	}, exprProbeDN)
	if !resProbeDN.Matched || len(resProbeDN.Captures) != 2 || resProbeDN.Captures[1] != "OK" {
		t.Fatalf("expected active probe double-negated capture OK, got %+v", resProbeDN)
	}

	// 2. Non-DNF Bool equality wrapping probe-bearing logical subexpression must short-circuit passively in Phase 1 (gemini-N2 / I-18)
	exprBoolEq := `(on_device_request_status.p eq 200 and sms.slot eq 2) eq false`
	astBoolEq, diag := ParseForContext(exprBoolEq, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	probeCalls := 0
	resBoolEq := Eval(astBoolEq, EvalContext{
		SMSSlot: 1,
		ProbeExec: func(string, string) ProbeResponse {
			probeCalls++
			return ProbeResponse{StatusCode: 200}
		},
	}, exprBoolEq)
	if !resBoolEq.Matched || probeCalls != 0 {
		t.Fatalf("expected passive short-circuit to true with 0 probes, got matched=%v calls=%d trace=%+v", resBoolEq.Matched, probeCalls, resBoolEq.Trace)
	}

	// 3. Winning-polarity capture preservation through Bool eq/ne and De Morgan / Phase-1 vs Phase-2 symmetry (astra-R2-B2, astra-R2-B3, claude-N1)
	for _, tc := range []struct {
		expr    string
		ctx     EvalContext
		wantCap []string
	}{
		{
			expr:    `(sms.body matches "(OK)") eq true`,
			ctx:     EvalContext{SMSBody: "OK"},
			wantCap: []string{"OK", "OK"},
		},
		{
			expr:    `true eq (sms.body matches "(OK)")`,
			ctx:     EvalContext{SMSBody: "OK"},
			wantCap: []string{"OK", "OK"},
		},
		{
			expr:    `(not (sms.body matches "(OK)")) eq false`,
			ctx:     EvalContext{SMSBody: "OK"},
			wantCap: []string{"OK", "OK"},
		},
		{
			expr:    `(not (sms.body matches "(OK)")) eq (false or false)`,
			ctx:     EvalContext{SMSBody: "OK"},
			wantCap: []string{"OK", "OK"},
		},
		{
			expr:    `(not (sms.body matches "(OK)")) eq (sms.slot eq 2)`,
			ctx:     EvalContext{SMSSlot: 1, SMSBody: "OK"},
			wantCap: []string{"OK", "OK"},
		},
		{
			expr:    `(not (on_device_request_body.p matches "(OK)")) eq (sms.slot eq 2)`,
			ctx:     EvalContext{SMSSlot: 1, ProbeExec: func(string, string) ProbeResponse { return ProbeResponse{StatusCode: 200, Body: "OK"} }},
			wantCap: []string{"OK", "OK"},
		},
		{
			expr:    `not ((sms.body matches "(OK)") eq (sms.slot eq 2))`,
			ctx:     EvalContext{SMSSlot: 1, SMSBody: "OK"},
			wantCap: []string{"OK", "OK"},
		},
		{
			expr:    `(on_device_request_body.p matches "(OK)") eq true`,
			ctx:     EvalContext{ProbeExec: func(string, string) ProbeResponse { return ProbeResponse{StatusCode: 200, Body: "OK"} }},
			wantCap: []string{"OK", "OK"},
		},
		{
			// Left branch (false) decides negated AND -> 0 captures, matching De Morgan equivalent `true or (sms.body matches "(OK)")`
			expr:    `not (false and not (sms.body matches "(OK)"))`,
			ctx:     EvalContext{SMSBody: "OK"},
			wantCap: []string{},
		},
		{
			// Left branch (sms.slot eq 2 -> false) decides negated AND -> 0 captures, matching `not (sms.slot eq 2) or sms.body matches ...`
			expr:    `not (sms.slot eq 2 and not (sms.body matches r#"code=(\d+)"#))`,
			ctx:     EvalContext{SMSSlot: 1, SMSBody: "OK code=123"},
			wantCap: []string{},
		},
		{
			// Left branch is true, so right branch decides negated AND -> binds right captures
			expr:    `not (sms.slot eq 1 and not (sms.body matches r#"code=(\d+)"#))`,
			ctx:     EvalContext{SMSSlot: 1, SMSBody: "OK code=123"},
			wantCap: []string{"code=123", "123"},
		},
		{
			// Probe-bearing analog of negated AND matches passive-only behavior (0 captures when left is false)
			expr: `not (on_device_request_status.p eq 500 and not (on_device_request_body.p matches r#"st=(\w+)"#))`,
			ctx: EvalContext{ProbeExec: func(string, string) ProbeResponse {
				return ProbeResponse{StatusCode: 200, Body: "st=green"}
			}},
			wantCap: []string{},
		},
	} {
		ast, diag := ParseForContext(tc.expr, smsCtx)
		if diag != nil {
			t.Fatalf("parse %q: %v", tc.expr, diag)
		}
		got := Eval(ast, tc.ctx, tc.expr)
		if !got.Matched || len(got.Captures) != len(tc.wantCap) {
			t.Fatalf("expr=%q matched=%v captures=%q want=%q", tc.expr, got.Matched, got.Captures, tc.wantCap)
		}
		for i := range tc.wantCap {
			if got.Captures[i] != tc.wantCap[i] {
				t.Fatalf("expr=%q capture[%d]=%q want=%q", tc.expr, i, got.Captures[i], tc.wantCap[i])
			}
		}
	}
}
