package config

import "testing"

func TestLoadPasswordAndResetFlags(t *testing.T) {
	// Empty DASHBOARD_PASSWORD without RESET_DASHBOARD_PASSWORD is allowed in config.Load()
	// because fail-closed enforcement runs in auth.NewManager after inspecting persisted DB state.
	t.Setenv("DASHBOARD_PASSWORD", "")
	t.Setenv("AUTH_DISABLED", "")
	t.Setenv("RESET_DASHBOARD_PASSWORD", "")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load without password (deferred to auth.NewManager): %v", err)
	}
	if cfg.AuthDisabled || cfg.ResetDashboardPassword || cfg.DashboardPassword != "" {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	// RESET_DASHBOARD_PASSWORD=true without DASHBOARD_PASSWORD must fail fast even if AUTH_DISABLED=true.
	t.Setenv("DASHBOARD_PASSWORD", "")
	t.Setenv("AUTH_DISABLED", "true")
	t.Setenv("RESET_DASHBOARD_PASSWORD", "true")
	if _, err := Load(); err == nil {
		t.Fatal("expected Load to fail when RESET_DASHBOARD_PASSWORD=true and DASHBOARD_PASSWORD is empty")
	}

	// RESET_DASHBOARD_PASSWORD=true with non-empty DASHBOARD_PASSWORD succeeds.
	t.Setenv("DASHBOARD_PASSWORD", "new-recovery-pass")
	t.Setenv("AUTH_DISABLED", "false")
	t.Setenv("RESET_DASHBOARD_PASSWORD", "true")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load with reset flag + password: %v", err)
	}
	if !cfg.ResetDashboardPassword || cfg.DashboardPassword != "new-recovery-pass" {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	// AUTH_DISABLED=true without reset succeeds.
	t.Setenv("DASHBOARD_PASSWORD", "")
	t.Setenv("AUTH_DISABLED", "true")
	t.Setenv("RESET_DASHBOARD_PASSWORD", "false")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load with AUTH_DISABLED=true: %v", err)
	}
	if !cfg.AuthDisabled {
		t.Fatal("expected AuthDisabled=true")
	}
}
