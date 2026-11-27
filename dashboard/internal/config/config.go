package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds validated runtime configuration loaded from environment variables.
type Config struct {
	Port                        string
	DataDir                     string
	AppSecretKey                string
	DashboardPassword           string
	ResetDashboardPassword      bool
	AuthDisabled                bool
	LogLevel                    string
	SwitchReconnectGraceSeconds int
	AutomationMaxSMSAge         time.Duration
	ShellMaxOutputBytes         int
}

// Load reads configuration from environment variables and enforces fail-closed invariants.
func Load() (Config, error) {
	cfg := Config{
		Port:                        envOrDefault("PORT", "8080"),
		DataDir:                     envOrDefault("DATA_DIR", "/data"),
		AppSecretKey:                os.Getenv("APP_SECRET_KEY"),
		DashboardPassword:           os.Getenv("DASHBOARD_PASSWORD"),
		ResetDashboardPassword:      strings.EqualFold(strings.TrimSpace(os.Getenv("RESET_DASHBOARD_PASSWORD")), "true"),
		AuthDisabled:                strings.EqualFold(strings.TrimSpace(os.Getenv("AUTH_DISABLED")), "true"),
		LogLevel:                    strings.ToLower(envOrDefault("LOG_LEVEL", "info")),
		SwitchReconnectGraceSeconds: 60,
		AutomationMaxSMSAge:         10 * time.Minute,
		ShellMaxOutputBytes:         64 * 1024,
	}

	if cfg.ResetDashboardPassword && cfg.DashboardPassword == "" {
		return Config{}, errors.New("RESET_DASHBOARD_PASSWORD=true requires non-empty DASHBOARD_PASSWORD")
	}

	if cfg.LogLevel != "info" && cfg.LogLevel != "debug" && cfg.LogLevel != "warn" && cfg.LogLevel != "error" {
		return Config{}, fmt.Errorf("invalid LOG_LEVEL %q: expected info, debug, warn, or error", cfg.LogLevel)
	}

	if raw := strings.TrimSpace(os.Getenv("SWITCH_RECONNECT_GRACE_SECONDS")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			return Config{}, fmt.Errorf("invalid SWITCH_RECONNECT_GRACE_SECONDS %q: must be positive integer", raw)
		}
		cfg.SwitchReconnectGraceSeconds = v
	}

	if raw := strings.TrimSpace(os.Getenv("AUTOMATION_MAX_SMS_AGE")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("invalid AUTOMATION_MAX_SMS_AGE %q: must be positive duration", raw)
		}
		cfg.AutomationMaxSMSAge = d
	}

	if raw := strings.TrimSpace(os.Getenv("SHELL_MAX_OUTPUT_BYTES")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			return Config{}, fmt.Errorf("invalid SHELL_MAX_OUTPUT_BYTES %q: must be positive integer", raw)
		}
		cfg.ShellMaxOutputBytes = v
	}

	return cfg, nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
