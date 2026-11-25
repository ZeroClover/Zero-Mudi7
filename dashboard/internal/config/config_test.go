package config

import "testing"

func TestLoadFailClosed(t *testing.T) {
	t.Setenv("DASHBOARD_PASSWORD", "")
	t.Setenv("AUTH_DISABLED", "")
	if _, err := Load(); err == nil {
		t.Fatal("expected startup refusal when neither DASHBOARD_PASSWORD nor AUTH_DISABLED=true is set")
	}

	t.Setenv("DASHBOARD_PASSWORD", "hunter2")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load with password: %v", err)
	}
	if cfg.AuthDisabled || cfg.DashboardPassword != "hunter2" {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	t.Setenv("DASHBOARD_PASSWORD", "")
	t.Setenv("AUTH_DISABLED", "true")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load with AUTH_DISABLED=true: %v", err)
	}
	if !cfg.AuthDisabled {
		t.Fatal("expected AuthDisabled=true")
	}
}
