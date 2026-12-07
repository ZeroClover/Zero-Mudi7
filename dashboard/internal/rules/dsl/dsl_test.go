package dsl

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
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
	allFieldsExpr := `cellular.failover_enabled and sms.length > 5 and sms.sender.toa eq "91 international, ISDN/telephone" and sms.sim_name != "" and cellular.rat == "NR5G-SA" or sms.slot == 2 and not cellular.failover_enabled`
	allAST, diag := Parse(allFieldsExpr)
	if diag != nil {
		t.Fatalf("allFieldsExpr failed: %v", diag)
	}
	allRes := Eval(allAST, EvalContext{
		SMSBody:                 "Hello World",
		SMSSender:               "+15550100123",
		SMSSenderTOA:            "91 international, ISDN/telephone",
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

	// 7. Compound boolean sub-expression comparison evaluates accurately
	boolCmpAST, diag := Parse(`(sms.slot eq 1 and sms.body contains "a") eq true and (sms.slot eq 1 and sms.body contains "b") eq false`)
	if diag != nil {
		t.Fatal(diag)
	}
	if !Eval(boolCmpAST, EvalContext{SMSSlot: 1, SMSBody: "a"}, "").Matched {
		t.Fatal("expected compound boolean comparison to evaluate true")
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

func TestPerFieldConstraintsOperatorsNegationTransformsAndEnums(t *testing.T) {
	outboundIDs := map[string]struct{}{
		"wan_check": {},
		"api_probe": {},
	}
	smsCtx := ParseContext{Kind: KindTrigger, TriggerSource: TriggerSourceInboundSMS, OutboundRuleIDs: outboundIDs}
	whCtx := ParseContext{Kind: KindTrigger, TriggerSource: TriggerSourceInboundWebhook, OutboundRuleIDs: outboundIDs}

	// 1. Disallowed field operators across direct, reversed, field-to-field, and function forms
	disallowedSMS := []string{
		`cellular.active_slot ne 1`,
		`1 ne cellular.active_slot`,
		`cellular.active_slot ne sms.slot`,
		`sms.slot gt 1`,
		`sms.sender.toa contains "inter"`,
		`contains(sms.sender.toa, "91")`,
		`"NR5G" not contains cellular.rat`,
		`sms.body not contains cellular.rat`,
		`sms.length in {10 20}`,
		`len(sms.body) in {10 20}`,
		`sms.body gt "a"`,
		`sms.sim_name starts_with "SIM"`,
		`sms.sim_name !starts_with "SIM"`,
		`sms.sim_name matches r#"SIM"#`,
		`on_router_request_body.wan_check contains "ok"`,
		`"ok" not ends_with on_router_request_body.wan_check`,
	}
	for _, expr := range disallowedSMS {
		if _, diag := ParseForContext(expr, smsCtx); diag == nil || diag.End <= diag.Start {
			t.Fatalf("expected operator rejection with non-empty span for %q, got %+v", expr, diag)
		}
	}
	for _, expr := range []string{
		`webhook.query in {"a=1"}`,
		`webhook.query not in {"a=1"}`,
		`webhook.content_type contains "json"`,
		`webhook.name ends_with "hook"`,
		`webhook.rule_id contains "ha"`,
		`webhook.method contains "POST"`,
	} {
		if _, diag := ParseForContext(expr, whCtx); diag == nil || diag.End <= diag.Start {
			t.Fatalf("expected webhook operator rejection with span for %q, got %+v", expr, diag)
		}
	}

	// 2. Single-leaf negation and Bool-literal inversion bypasses rejected vs valid ones accepted
	rejectedNegations := []string{
		`not (cellular.active_slot eq 1)`,
		`(sms.slot eq 2) eq false`,
		`not ((sms.slot eq 2))`,
		`not not (cellular.active_slot eq 1)`,
		`(cellular.active_slot eq 1) eq false`,
		`(cellular.active_slot eq 1) eq (false)`,
		`(cellular.active_slot eq 1) eq (not true)`,
		`not ((cellular.active_slot eq 1) eq true)`,
		`((cellular.active_slot eq 1) eq true) eq false`,
		`(sms.slot eq 2) ne true`,
		`false eq (sms.slot eq 1)`,
		`not (sms.body eq "x")`,
		`not (sms.length gt 10)`,
		`!(cellular.active_slot eq 1)`,
	}
	for _, expr := range rejectedNegations {
		if _, diag := ParseForContext(expr, smsCtx); diag == nil {
			t.Fatalf("expected single-leaf negation/inversion rejection for %q", expr)
		}
	}
	allowedNegationsAndCompound := []string{
		`not (sms.body contains "spam")`,
		`(sms.body contains "spam") eq false`,
		`(sms.body contains "spam") eq (not true)`,
		`not (on_router_request_status.wan_check in {200 204})`,
		`not (sms.slot eq 1 and sms.body contains "spam")`,
		`(on_device_request_status.wan_check eq 200 and sms.slot eq 2) eq false`,
		`not not (sms.body matches "(OK)")`,
		`(not (sms.body matches "(OK)")) eq (false or false)`,
	}
	for _, expr := range allowedNegationsAndCompound {
		if _, diag := ParseForContext(expr, smsCtx); diag != nil {
			t.Fatalf("expected %q to be accepted, got %v", expr, diag)
		}
	}

	// 3. Transform permissions & inner-field operator preservation
	for _, expr := range []string{
		`lower(cellular.rat) eq "lte"`,
		`lower((cellular.rat)) eq "lte"`,
		`len(sms.sender.toa) gt 5`,
		`lower(upper(cellular.rat)) eq "lte"`,
		`len(lower(sms.sender.toa)) gt 1`,
		`lower(sms.sim_name) eq "sim1"`,
	} {
		if _, diag := ParseForContext(expr, smsCtx); diag == nil {
			t.Fatalf("expected transform rejection for %q", expr)
		}
	}
	for _, expr := range []string{
		`upper(webhook.method) eq "POST"`,
		`lower(webhook.query) in {"a=1"}`,
		`lower(webhook.content_type) eq "application/json"`,
		`len(webhook.rule_id) gt 0`,
		`lower(webhook.name) eq "test"`,
	} {
		if _, diag := ParseForContext(expr, whCtx); diag == nil {
			t.Fatalf("expected webhook transform/op rejection for %q", expr)
		}
	}
	for _, expr := range []string{
		`lower(sms.body) not starts_with "ad"`,
		`len(sms.body) ge 20`,
		`len(lower(sms.body)) eq 5`,
	} {
		if _, diag := ParseForContext(expr, smsCtx); diag != nil {
			t.Fatalf("expected valid transformed sms expr %q, got %v", expr, diag)
		}
	}
	if _, diag := ParseForContext(`lower(webhook.query) starts_with "a=" and len(webhook.query) gt 0`, whCtx); diag != nil {
		t.Fatalf("expected valid transformed webhook.query expr, got %v", diag)
	}

	// 4. Closed-enum literal validation vs valid field-to-field equality
	for _, bad := range []string{
		`cellular.active_slot eq 3`,
		`3 eq cellular.active_slot`,
		`sms.slot eq 0`,
		`cellular.rat eq "4G"`,
		`cellular.rat not in {"LTE" "6G"}`,
	} {
		if _, diag := ParseForContext(bad, smsCtx); diag == nil || diag.End <= diag.Start {
			t.Fatalf("expected closed-enum rejection with literal span for %q, got %+v", bad, diag)
		}
	}
	for _, bad := range []string{
		`webhook.method eq "TRACE"`,
		`webhook.method in {"POST" "OPTIONS"}`,
	} {
		if _, diag := ParseForContext(bad, whCtx); diag == nil || diag.End <= diag.Start {
			t.Fatalf("expected webhook.method enum rejection for %q, got %+v", bad, diag)
		}
	}
	for _, good := range []string{
		`cellular.active_slot eq 2`,
		`sms.slot eq cellular.active_slot`,
		`cellular.rat not in {"WCDMA"}`,
	} {
		if _, diag := ParseForContext(good, smsCtx); diag != nil {
			t.Fatalf("expected valid closed-enum/field-to-field expr %q, got %v", good, diag)
		}
	}
	if _, diag := ParseForContext(`webhook.method in {"POST" "PUT"}`, whCtx); diag != nil {
		t.Fatalf("expected valid webhook.method set expr, got %v", diag)
	}

	// 5. Direct Bool-field comparisons rejected while bare/negated Bool fields accepted
	for _, bad := range []string{
		`cellular.failover_enabled eq true`,
		`true eq cellular.failover_enabled`,
		`(not cellular.slot1.registered) ne false`,
		`cellular.slot1.registered eq cellular.slot2.registered`,
		`not cellular.failover_enabled eq true`,
	} {
		if _, diag := ParseForContext(bad, smsCtx); diag == nil {
			t.Fatalf("expected Bool-field comparison rejection for %q", bad)
		}
	}
	for _, good := range []string{
		`cellular.failover_enabled`,
		`not cellular.slot1.registered`,
	} {
		if _, diag := ParseForContext(good, smsCtx); diag != nil {
			t.Fatalf("expected bare/negated Bool field %q to pass, got %v", good, diag)
		}
	}

	// 6. Native infix `not` and `!` aliases for contains / starts_with / ends_with + UTF-8 byte spans on CJK text
	infixExpr := `sms.body not contains "spam" and sms.sender !starts_with "+1900" and lower(sms.body) not ends_with "promo"`
	if _, diag := ParseForContext(infixExpr, smsCtx); diag != nil {
		t.Fatalf("expected infix negated string predicates to parse, got %v", diag)
	}
	cjkExpr := `sms.body contains "验证码" and cellular.active_slot ne 1`
	_, cjkDiag := ParseForContext(cjkExpr, smsCtx)
	if cjkDiag == nil {
		t.Fatal("expected diagnostic for cellular.active_slot ne 1 after CJK text")
	}
	wantSub := "cellular.active_slot ne 1"
	wantStart := strings.Index(cjkExpr, wantSub)
	wantEnd := wantStart + len(wantSub)
	if cjkDiag.Start != wantStart || cjkDiag.End != wantEnd {
		t.Fatalf("CJK diagnostic span = [%d:%d] (%q), want [%d:%d] (%q)",
			cjkDiag.Start, cjkDiag.End, cjkExpr[cjkDiag.Start:cjkDiag.End], wantStart, wantEnd, wantSub)
	}
}

func TestInfixNegationTracePolarityAndProbeNotice(t *testing.T) {
	smsCtx := ParseContext{
		Kind:            KindTrigger,
		TriggerSource:   TriggerSourceInboundSMS,
		OutboundRuleIDs: map[string]struct{}{"wan_check": {}},
	}

	// 1. Passive infix-negated string predicates evaluate true with Result=true on every trace row
	exprPassive := `sms.body not contains "spam" and sms.sender not starts_with "+1900" and lower(sms.body) not ends_with "promo"`
	astPassive, diag := ParseForContext(exprPassive, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	resPassive := Eval(astPassive, EvalContext{SMSBody: "hello", SMSSender: "10086"}, exprPassive)
	if !resPassive.Matched || len(resPassive.Trace) != 3 {
		t.Fatalf("expected matched=true with 3 trace rows, got %+v", resPassive)
	}
	for i, tr := range resPassive.Trace {
		if !tr.Result || tr.Skipped {
			t.Fatalf("trace[%d] expected Result=true Skipped=false, got %+v", i, tr)
		}
	}

	// 2. Evaluated active probe with infix `not in` preserves Result=true and Notice without double-tracing inner leaf
	exprProbe := `on_router_request_status.wan_check not in {200}`
	astProbe, diag := ParseForContext(exprProbe, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	resProbe := Eval(astProbe, EvalContext{
		ProbeExec: func(string, string) ProbeResponse {
			return ProbeResponse{StatusCode: 0, Notice: "simulated default (status 0, empty body; no live probe executed)"}
		},
	}, exprProbe)
	if !resProbe.Matched || len(resProbe.Trace) != 1 {
		t.Fatalf("expected matched=true with 1 trace row, got %+v", resProbe)
	}
	tr := resProbe.Trace[0]
	if !tr.Result || tr.Skipped || tr.Expression != exprProbe || !strings.Contains(tr.Notice, "simulated default") {
		t.Fatalf("unexpected probe infix-negated trace: %+v", tr)
	}

	// 3. Passively short-circuited infix-negated probe emits a single Skipped=true trace (no inner leaf duplicate)
	exprShort := `sms.slot eq 2 and on_router_request_status.wan_check not in {200}`
	astShort, diag := ParseForContext(exprShort, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	resShort := Eval(astShort, EvalContext{
		SMSSlot: 1,
		ProbeExec: func(string, string) ProbeResponse {
			t.Fatal("probe must not be executed when passively short-circuited")
			return ProbeResponse{}
		},
	}, exprShort)
	if resShort.Matched || len(resShort.Trace) != 2 {
		t.Fatalf("expected matched=false with 2 trace rows, got %+v", resShort)
	}
	if resShort.Trace[0].Result || resShort.Trace[0].Skipped {
		t.Fatalf("expected first passive trace Result=false Skipped=false, got %+v", resShort.Trace[0])
	}
	if !resShort.Trace[1].Skipped || resShort.Trace[1].Expression != `on_router_request_status.wan_check not in {200}` {
		t.Fatalf("expected second skipped probe trace on infix NotNode span, got %+v", resShort.Trace[1])
	}
}

func TestStrictDNFValidationAndCanonicalInfixNegation(t *testing.T) {
	smsCtx := ParseContext{
		Kind:            KindTrigger,
		TriggerSource:   TriggerSourceInboundSMS,
		OutboundRuleIDs: map[string]struct{}{"wan_check": {}},
	}

	// 1. Canonical serialization emits native infix `not contains`, `not starts_with`, `not ends_with`
	inExpr := `sms.body not contains "spam" and sms.sender not starts_with "+1900" and lower(sms.body) not ends_with "promo"`
	ast, diag := ParseForContext(inExpr, smsCtx)
	if diag != nil {
		t.Fatal(diag)
	}
	model, isDNF := ToDNF(ast)
	if !isDNF || model == nil {
		t.Fatal("expected DNF")
	}
	outExpr, diag := FromDNFForContext(*model, smsCtx)
	if diag != nil {
		t.Fatalf("FromDNFForContext failed: %v", diag)
	}
	if outExpr != inExpr {
		t.Fatalf("canonical DNF mismatch: got %q, want %q", outExpr, inExpr)
	}

	// 2. Reject tampered or mistyped DNF payloads before formatting
	badModels := []struct {
		name  string
		model DNFModel
	}{
		{
			name: "match_all with non-empty groups",
			model: DNFModel{
				MatchAll: true,
				Groups:   []DNFGroup{{Leaves: []DNFLeaf{{Field: "sms.slot", Operator: "eq", Value: 1}}}},
			},
		},
		{
			name:  "disallowed operator ne on cellular.active_slot",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "cellular.active_slot", Operator: "ne", Value: 1}}}}},
		},
		{
			name:  "negated eq on cellular.active_slot",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Negated: true, Field: "cellular.active_slot", Operator: "eq", Value: 1}}}}},
		},
		{
			name:  "forbidden transform lower on cellular.rat",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "cellular.rat", Transform: "lower", Operator: "eq", Value: "lte"}}}}},
		},
		{
			name:  "fractional float 1.5 on sms.slot",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "sms.slot", Operator: "eq", Value: 1.5}}}}},
		},
		{
			name:  "imprecise json.Number 1.0000000000000001 on sms.slot",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "sms.slot", Operator: "eq", Value: json.Number("1.0000000000000001")}}}}},
		},
		{
			name:  "out-of-domain 3 on sms.slot",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "sms.slot", Operator: "eq", Value: 3}}}}},
		},
		{
			name:  "mistyped int 42 for String sms.body",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "sms.body", Operator: "contains", Value: 42}}}}},
		},
		{
			name:  "mistyped slice for scalar String sms.body",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "sms.body", Operator: "eq", Value: []string{"a"}}}}}},
		},
		{
			name:  "keyword field true",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "true", Operator: "eq", Value: "x"}}}}},
		},
		{
			name:  "whitespace-padded field",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: " cellular.active_slot ", Operator: "eq", Value: 1}}}}},
		},
		{
			name:  "expression injection in field",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "(cellular.active_slot==1)==false", Operator: "eq", Value: 1}}}}},
		},
		{
			name:  "unbalanced paren in field",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "(sms.body", Operator: "contains", Value: "x"}}}}},
		},
		{
			name:  "malformed operator string",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "sms.body", Operator: "eq \"x\" or true #", Value: "y"}}}}},
		},
		{
			name:  "non-nil value on bool field",
			model: DNFModel{Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "cellular.failover_enabled", Operator: "bool", Value: true}}}}},
		},
	}
	for _, tc := range badModels {
		if expr, d := FromDNFForContext(tc.model, smsCtx); d == nil {
			t.Fatalf("%s: expected rejection, got expr=%q", tc.name, expr)
		}
	}

	// Verify len() DNF validation diagnostic includes "len(sms.body)" for both operator and value checks (I-9, deepseek-N1).
	if _, d := FromDNFForContext(DNFModel{
		Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "sms.body", Transform: "len", Operator: "contains", Value: 5}}}},
	}, smsCtx); d == nil || !strings.Contains(d.Message, "len(sms.body)") {
		t.Fatalf("expected operator diagnostic mentioning len(sms.body), got %v", d)
	}
	if _, d := FromDNFForContext(DNFModel{
		Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "sms.body", Transform: "len", Operator: "eq", Value: int64(9007199254740993)}}}},
	}, smsCtx); d == nil || !strings.Contains(d.Message, "len(sms.body)") {
		t.Fatalf("expected value diagnostic mentioning len(sms.body), got %v", d)
	}

	// Verify JS-unsafe int64 is rejected in FromDNFForContext as well as staying non-DNF in ToDNF (I-4, astra-R2-B1).
	for _, tc := range []struct {
		name string
		val  any
	}{
		{name: "json.Number above MAX_SAFE_INTEGER", val: json.Number("9007199254740993")},
		{name: "int64 above MAX_SAFE_INTEGER", val: int64(9007199254740993)},
		{name: "json.Number below MIN_SAFE_INTEGER", val: json.Number("-9007199254740992")},
	} {
		if expr, d := FromDNFForContext(DNFModel{
			Groups: []DNFGroup{{Leaves: []DNFLeaf{{Field: "sms.length", Operator: "eq", Value: tc.val}}}},
		}, smsCtx); d == nil {
			t.Fatalf("%s: expected FromDNFForContext rejection, got expr=%q", tc.name, expr)
		}
	}
	largeIntExpr := `sms.length eq 9007199254740993`
	largeAST, err := ParseForContext(largeIntExpr, smsCtx)
	if err != nil {
		t.Fatalf("expected valid parse for large int64, got %v", err)
	}
	if _, ok := ToDNF(largeAST); ok {
		t.Fatalf("expected ToDNF to stay false for JS-unsafe int64 literal")
	}

	// Verify deeply nested ! unary prefix parses in linear time (I-5, claude-N3).
	deepNotExpr := strings.Repeat("!", 64000) + `(sms.body contains "x")`
	start := time.Now()
	if _, err := ParseForContext(deepNotExpr, smsCtx); err != nil {
		t.Fatalf("expected valid parse for deeply nested ! prefix, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected linear-time parse for 64000 nested ! prefixes (<2s), took %v", elapsed)
	}

	// Verify 4-byte UTF-8 unexpected character reports full byte span [Start, End) (I-11).
	_, lexDiag := Lex(`sms.body contains "ok" 😀`)
	if lexDiag == nil {
		t.Fatalf("expected lex diagnostic for unexpected emoji")
	}
	if lexDiag.End-lexDiag.Start != 4 {
		t.Fatalf("expected 4-byte UTF-8 span for emoji, got %+v", lexDiag)
	}
}

func TestFieldConstraintsParityWithFrontend(t *testing.T) {
	jsonPath := filepath.Join("..", "..", "..", "web", "src", "lib", "rule-field-constraints.json")
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("read frontend constraints json %s: %v", jsonPath, err)
	}
	var got ExportedConstraintsSchema
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("decode frontend constraints json: %v", err)
	}

	want := ExportFieldConstraints()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("frontend rule-field-constraints.json drifted from Go schema.go\ngot:  %+v\nwant: %+v", got, want)
	}

	for fieldName, valType := range FieldSchema {
		fc, ok := got.StaticFields[fieldName]
		if !ok {
			t.Fatalf("FieldSchema key %q missing from StaticFields", fieldName)
		}
		if fc.Type != valType.String() {
			t.Fatalf("field %q type mismatch: json=%q schema=%q", fieldName, fc.Type, valType.String())
		}
		if len(fc.AllowedOperators) == 0 {
			t.Fatalf("field %q has empty allowed_operators", fieldName)
		}
	}
	for _, fam := range []string{"webhook.header.*", "webhook.query.*", "probe_status", "probe_body"} {
		df, ok := got.DynamicFamilies[fam]
		if !ok || len(df.AllowedOperators) == 0 {
			t.Fatalf("dynamic family %q missing or empty in json: %+v", fam, df)
		}
	}
}

func TestNetworkMonitorDSLContextConstraintsEvalDNFAndLexicalFallback(t *testing.T) {
	monCtx := ParseContext{
		Kind:            KindTrigger,
		TriggerSource:   TriggerSourceNetworkMonitor,
		OutboundRuleIDs: map[string]struct{}{"secondary_check": {}},
	}

	// 1. Valid compound DNF expression + deferred active probe short-circuiting
	expr := `(monitor.rule_id eq "wan_health" and monitor.status eq "offline" and monitor.slot eq 1 and cellular.active_slot eq 1 and cellular.slot2.registered and on_router_request_status.secondary_check ne 204) or (monitor.status eq "degraded" and monitor.latency_ms gt 800)`
	ast, diag := ParseForContext(expr, monCtx)
	if diag != nil {
		t.Fatalf("unexpected diagnostic: %v", diag)
	}
	dnf, ok := ToDNF(ast)
	if !ok || len(dnf.Groups) != 2 {
		t.Fatalf("expected 2 DNF groups, got ok=%v dnf=%+v", ok, dnf)
	}
	canonical, diag := FromDNFForContext(*dnf, monCtx)
	if diag != nil {
		t.Fatalf("FromDNFForContext failed: %v", diag)
	}
	if _, diag := ParseForContext(canonical, monCtx); diag != nil {
		t.Fatalf("re-parse canonical failed: %v", diag)
	}

	probeCalls := 0
	// Case A: online event short-circuits passively with zero active probes
	resOnline := Eval(ast, EvalContext{
		MonitorRuleID:           "wan_health",
		MonitorStatus:           "online",
		MonitorSlot:             1,
		CellularActiveSlot:      1,
		CellularSlot2Registered: true,
		ProbeExec: func(string, string) ProbeResponse {
			probeCalls++
			return ProbeResponse{StatusCode: 503}
		},
	}, expr)
	if resOnline.Matched || probeCalls != 0 {
		t.Fatalf("expected online event not to match and invoke 0 probes, matched=%v calls=%d", resOnline.Matched, probeCalls)
	}

	// Case B: offline Slot 1 event evaluates secondary_check once
	resOffline := Eval(ast, EvalContext{
		MonitorRuleID:           "wan_health",
		MonitorStatus:           "offline",
		MonitorSlot:             1,
		CellularActiveSlot:      1,
		CellularSlot2Registered: true,
		ProbeExec: func(exec, rid string) ProbeResponse {
			probeCalls++
			return ProbeResponse{StatusCode: 503}
		},
	}, expr)
	if !resOffline.Matched || probeCalls != 1 {
		t.Fatalf("expected offline event to match and invoke 1 probe, matched=%v calls=%d", resOffline.Matched, probeCalls)
	}

	// Case C: monitor.slot == 0 (unavailable) never matches eq 1 or eq 2
	slotAST, _ := ParseForContext(`monitor.slot eq 1`, monCtx)
	if Eval(slotAST, EvalContext{MonitorSlot: 0}, `monitor.slot eq 1`).Matched {
		t.Fatal("monitor.slot=0 must never match eq 1")
	}

	// 2. Context scoping & negative constraints
	for _, tc := range []struct {
		expr string
		ctx  ParseContext
	}{
		{`monitor.status eq "down"`, monCtx},
		{`monitor.prev_status eq "bogus"`, monCtx},
		{`monitor.reason eq "bogus"`, monCtx},
		{`monitor.slot ne 1`, monCtx},
		{`monitor.slot eq 3`, monCtx},
		{`lower(monitor.status) eq "offline"`, monCtx},
		{`lower(monitor.rule_id) eq "wan_health"`, monCtx},
		{`sms.body contains "x"`, monCtx},
		{`webhook.method eq "POST"`, monCtx},
		{`monitor.status eq "offline"`, ParseContext{Kind: KindTrigger, TriggerSource: TriggerSourceInboundSMS, SkipOutboundIDLookup: true}},
		{`monitor.status eq "offline"`, ParseContext{Kind: KindTrigger, TriggerSource: TriggerSourceInboundWebhook, SkipOutboundIDLookup: true}},
		{`monitor.status eq "offline"`, ParseContext{Kind: KindSchedule, SkipOutboundIDLookup: true}},
	} {
		if _, d := ParseForContext(tc.expr, tc.ctx); d == nil {
			t.Fatalf("expected rejection for %q in ctx %+v", tc.expr, tc.ctx)
		}
	}

	// 3. AST + Lexical MonitorRuleID extraction (forward, reversed, parens, in/not in, broken suffix)
	complexExpr := `((monitor.rule_id) eq ("wan_a")) or ("wan_b" != (monitor.rule_id)) or (monitor.rule_id not in {"wan_c", "wan_d"})`
	astRef, d := ParseForContext(complexExpr, monCtx)
	if d != nil {
		t.Fatal(d)
	}
	gotAST := ReferencedMonitorRuleIDs(astRef)
	wantRefs := []string{"wan_a", "wan_b", "wan_c", "wan_d"}
	if !reflect.DeepEqual(gotAST, wantRefs) {
		t.Fatalf("ReferencedMonitorRuleIDs = %v, want %v", gotAST, wantRefs)
	}
	brokenExpr := complexExpr + ` and monitor.status eq "invalid_enum" @@@`
	gotLex := ExtractMonitorRuleIDLiteralsLexical(brokenExpr)
	if !reflect.DeepEqual(gotLex, wantRefs) {
		t.Fatalf("ExtractMonitorRuleIDLiteralsLexical = %v, want %v", gotLex, wantRefs)
	}
}
