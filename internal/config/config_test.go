package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultConfigIsValidAndSafe(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected DefaultConfig to be valid, got: %v", err)
	}
	if !cfg.Privacy.LocalOnly {
		t.Fatalf("expected LocalOnly to default to true")
	}
	if cfg.Privacy.CollectCommandLineArgs {
		t.Fatalf("expected CollectCommandLineArgs to default to false")
	}
	if cfg.Approval.Mode != ModeReadOnly {
		t.Fatalf("expected Approval.Mode to default to read_only")
	}
	if cfg.Approval.AllowProcessTermination {
		t.Fatalf("expected AllowProcessTermination to default to false")
	}
}

func TestConfigValidationRejectsUnsafeStates(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name:   "telemetry enabled in local-only mode",
			mutate: func(c *Config) { c.Privacy.TelemetryEnabled = true },
		},
		{
			name:   "cloud AI enabled while local-only",
			mutate: func(c *Config) { c.Privacy.CloudAIEnabled = true; c.Privacy.CloudAIProvider = "openai" },
		},
		{
			name:   "sampling interval too fast",
			mutate: func(c *Config) { c.Agent.SamplingInterval = 100 * time.Millisecond },
		},
		{
			name:   "disable self exclusion",
			mutate: func(c *Config) { c.Agent.ExcludeSelf = false },
		},
		{
			name:   "single sample detection bypasses false-positive protection",
			mutate: func(c *Config) { c.Detection.ConsecutiveSamplesRequired = 1 },
		},
		{
			name:   "disable PID start time match",
			mutate: func(c *Config) { c.Approval.RequirePIDAndStartTimeMatch = false },
		},
		{
			name:   "non-loopback unauthenticated API",
			mutate: func(c *Config) { c.API.ListenAddress = "0.0.0.0:8787"; c.API.RequireAuthToken = false },
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestLoadFromFileRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"unknown_field": true}`), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	if _, err := LoadFromFile(badPath); err == nil {
		t.Fatalf("expected LoadFromFile to reject unknown fields")
	}
}
