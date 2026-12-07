package monitors

import (
	"errors"
	"strings"
	"testing"

	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/db"
)

type stubRefLookup struct {
	bindings map[string][]Reference
	exprs    map[string][]Reference
}

func (s stubRefLookup) MonitorReferences() (map[string][]Reference, map[string][]Reference, error) {
	return s.bindings, s.exprs, nil
}

func intPtr(v int) *int    { return &v }
func boolPtr(v bool) *bool { return &v }

func openTestDB(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	vault, err := crypto.InitVault(dir, "monitors-store-test")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	return NewStore(sqlDB)
}

func TestMonitorValidationBoundsAndTargetGrammar(t *testing.T) {
	// Valid defaults + explicit 0 for post_switch_grace_sec & max_loss_pct + IPv6 literal & query-string HTTP URL
	name, rid, enabled, cfg, err := NormalizeAndValidateSave(SaveRequest{
		Name:               "  WAN Health  ",
		RuleID:             "wan_health",
		PostSwitchGraceSec: intPtr(0),
		Probes: []ProbeInput{
			{
				Type:             "http",
				URL:              "https://[2606:4700:4700::1111]:8443/generate_204?src=mudi&k=1",
				ExpectedStatuses: []int{204},
			},
			{
				Type:       "dns",
				QueryName:  "cp.cloudflare.com",
				RecordType: "AAAA",
				Transport:  "tcp",
			},
			{
				Type:       "icmp",
				Target:     "1.1.1.1",
				MaxLossPct: intPtr(0),
			},
			{
				Type: "tcp",
				Host: "example.com",
				Port: intPtr(443),
			},
		},
	}, false)
	if err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
	if name != "WAN Health" || rid != "wan_health" || !enabled {
		t.Fatalf("unexpected metadata: %q %q %v", name, rid, enabled)
	}
	if cfg.Executor != ExecutorRouterCellular || cfg.Policy != PolicyAnyPass ||
		cfg.IntervalSec != 10 || cfg.FailThreshold != 3 || cfg.RecoverThreshold != 2 ||
		cfg.PostSwitchGraceSec != 0 || cfg.RepeatIntervalSec != 0 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.Probes[0].Method != "HEAD" || cfg.Probes[0].HTTPTimeoutSec != 5 ||
		cfg.Probes[1].Server != "carrier" || cfg.Probes[2].MaxLossPct != 0 ||
		cfg.Probes[3].TCPTimeoutSec != 3 {
		t.Fatalf("unexpected probe defaults: %+v", cfg.Probes)
	}

	badCases := []struct {
		name string
		req  SaveRequest
	}{
		{
			name: "interval_sec explicit 0",
			req: SaveRequest{
				Name:        "Bad",
				RuleID:      "bad",
				IntervalSec: intPtr(0),
				Probes:      []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204"}},
			},
		},
		{
			name: "interval_sec 301",
			req: SaveRequest{
				Name:        "Bad",
				RuleID:      "bad",
				IntervalSec: intPtr(301),
				Probes:      []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204"}},
			},
		},
		{
			name: "repeat_interval_sec below interval_sec",
			req: SaveRequest{
				Name:              "Bad",
				RuleID:            "bad",
				IntervalSec:       intPtr(20),
				RepeatIntervalSec: intPtr(10),
				Probes:            []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204"}},
			},
		},
		{
			name: "repeat_interval_sec above 86400",
			req: SaveRequest{
				Name:              "Bad",
				RuleID:            "bad",
				IntervalSec:       intPtr(10),
				RepeatIntervalSec: intPtr(86401),
				Probes:            []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204"}},
			},
		},
		{
			name: "post_switch_grace_sec > 180",
			req: SaveRequest{
				Name:               "Bad",
				RuleID:             "bad",
				PostSwitchGraceSec: intPtr(181),
				Probes:             []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204"}},
			},
		},
		{
			name: "fail_threshold 0",
			req: SaveRequest{
				Name:          "Bad",
				RuleID:        "bad",
				FailThreshold: intPtr(0),
				Probes:        []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204"}},
			},
		},
		{
			name: "carrier dns on router_default",
			req: SaveRequest{
				Name:     "Bad",
				RuleID:   "bad",
				Executor: ExecutorRouterDefault,
				Probes:   []ProbeInput{{Type: "dns", QueryName: "example.com", Server: "carrier"}},
			},
		},
		{
			name: "http userinfo rejected",
			req: SaveRequest{
				Name:   "Bad",
				RuleID: "bad",
				Probes: []ProbeInput{{Type: "http", URL: "https://user:pass@example.com/"}},
			},
		},
		{
			name: "http space rejected",
			req: SaveRequest{
				Name:   "Bad",
				RuleID: "bad",
				Probes: []ProbeInput{{Type: "http", URL: "https://example.com/a b"}},
			},
		},
		{
			name: "icmp shell metacharacter rejected",
			req: SaveRequest{
				Name:   "Bad",
				RuleID: "bad",
				Probes: []ProbeInput{{Type: "icmp", Target: "1.1.1.1;id"}},
			},
		},
		{
			name: "icmp max_loss_pct 100 rejected",
			req: SaveRequest{
				Name:   "Bad",
				RuleID: "bad",
				Probes: []ProbeInput{{Type: "icmp", Target: "1.1.1.1", MaxLossPct: intPtr(100)}},
			},
		},
		{
			name: "tcp missing port",
			req: SaveRequest{
				Name:   "Bad",
				RuleID: "bad",
				Probes: []ProbeInput{{Type: "tcp", Host: "1.1.1.1"}},
			},
		},
		{
			name: "too many probes (9)",
			req: SaveRequest{
				Name:   "Bad",
				RuleID: "bad",
				Probes: make([]ProbeInput, 9),
			},
		},
		{
			name: "invalid rule_id",
			req: SaveRequest{
				Name:   "Bad",
				RuleID: "_bad_",
				Probes: []ProbeInput{{Type: "http", URL: "https://example.com/"}},
			},
		},
	}

	for _, tc := range badCases {
		if _, _, _, _, err := NormalizeAndValidateSave(tc.req, false); !errors.Is(err, ErrValidation) {
			t.Fatalf("%s: expected ErrValidation, got %v", tc.name, err)
		}
	}
}

func TestStoreCRUDDuplicateAnd409ReferenceProtection(t *testing.T) {
	store := openTestDB(t)

	m, err := store.Create(SaveRequest{
		Name:              "WAN Health",
		RuleID:            "wan_health",
		RepeatIntervalSec: intPtr(60),
		Probes: []ProbeInput{
			{Type: "http", URL: "https://cp.cloudflare.com/generate_204", ExpectedStatuses: []int{204}},
		},
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if m.Config.RepeatIntervalSec != 60 || m.Config.Probes[0].TimeoutSec() != 5 {
		t.Fatalf("unexpected persisted monitor: %+v", m)
	}

	// Duplicate with unique name & rule_id succeeds
	dup, err := store.Duplicate(m.ID, DuplicateRequest{Name: "WAN Health Copy", RuleID: "wan_health_copy"})
	if err != nil {
		t.Fatalf("Duplicate failed: %v", err)
	}
	if dup.ID == m.ID || dup.RuleID != "wan_health_copy" || dup.Config.RepeatIntervalSec != 60 {
		t.Fatalf("unexpected duplicate: %+v", dup)
	}

	// Duplicate with colliding rule_id returns 409 Conflict
	if _, err := store.Duplicate(m.ID, DuplicateRequest{Name: "Another", RuleID: "wan_health"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate rule_id, got %v", err)
	}

	// Binding-only reference: Delete -> 409 Conflict, rule_id rename -> Allowed
	store.SetRefLookup(stubRefLookup{
		bindings: map[string][]Reference{
			m.ID: {{Kind: "automation_rule", Usage: "trigger", ID: "r1", Name: "Scoped Failover"}},
		},
	})
	if _, err := store.Delete(m.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected 409 Conflict deleting bound monitor, got %v", err)
	}
	renamed, err := store.Update(m.ID, SaveRequest{
		Name:   "WAN Health",
		RuleID: "wan_health_v2",
		Probes: []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204", ExpectedStatuses: []int{204}}},
	})
	if err != nil || renamed.RuleID != "wan_health_v2" {
		t.Fatalf("expected binding-only monitor to allow rule_id rename, got err=%v m=%+v", err, renamed)
	}

	// Expression reference: both rule_id rename AND Delete -> 409 Conflict
	store.SetRefLookup(stubRefLookup{
		exprs: map[string][]Reference{
			"wan_health_v2": {{Kind: "automation_rule", Usage: "expression", ID: "r2", Name: "Expr Rule"}},
		},
	})
	var cErr *ConflictError
	_, err = store.Update(m.ID, SaveRequest{
		Name:   "WAN Health",
		RuleID: "wan_health_v3",
		Probes: []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204", ExpectedStatuses: []int{204}}},
	})
	if !errors.As(err, &cErr) || len(cErr.UsedBy) != 1 || !strings.Contains(cErr.Error(), "wan_health_v2") {
		t.Fatalf("expected ConflictError listing used_by on expr-referenced rule_id rename, got %v", err)
	}
	if _, err := store.Delete(m.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected 409 Conflict deleting expr-referenced monitor, got %v", err)
	}

	// Clear references -> Delete succeeds
	store.SetRefLookup(stubRefLookup{})
	if _, err := store.Delete(m.ID); err != nil {
		t.Fatalf("Delete unreferenced monitor failed: %v", err)
	}
	if _, err := store.Get(m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}

	// Explicit ICMP max_loss_pct=0 MUST round-trip across Create -> Get -> Update (never revert to 99)
	mZero, err := store.Create(SaveRequest{
		Name:   "ICMP Zero Loss",
		RuleID: "icmp_zero_loss",
		Probes: []ProbeInput{{Type: "icmp", Target: "1.1.1.1", Count: intPtr(3), MaxLossPct: intPtr(0)}},
	})
	if err != nil || mZero.Config.Probes[0].MaxLossPct != 0 {
		t.Fatalf("expected explicit max_loss_pct=0 preserved on Create, got err=%v mon=%+v", err, mZero)
	}
	gotZero, err := store.Get(mZero.ID)
	if err != nil || gotZero.Config.Probes[0].MaxLossPct != 0 {
		t.Fatalf("expected explicit max_loss_pct=0 preserved on Get, got err=%v mon=%+v", err, gotZero)
	}

	// Explicit empty expected_statuses=[] MUST be rejected with ValidationError
	if _, err := store.Create(SaveRequest{
		Name:   "Empty HTTP Codes",
		RuleID: "empty_http_codes",
		Probes: []ProbeInput{{Type: "http", URL: "https://cp.cloudflare.com/generate_204", ExpectedStatuses: []int{}}},
	}); err == nil {
		t.Fatalf("expected ValidationError for explicit empty expected_statuses=[]")
	}
}
