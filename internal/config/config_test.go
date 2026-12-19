package config

import (
	"math"
	"os"
	"path/filepath"
	"strings"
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
		{
			name: "non-loopback plaintext HTTP cloud AI endpoint",
			mutate: func(c *Config) {
				c.Privacy.LocalOnly = false
				c.Privacy.CloudAIEnabled = true
				c.Privacy.CloudAIProvider = "openai"
				c.Privacy.CloudAIEndpoint = "http://api.example.com/v1/chat/completions"
			},
		},
		{
			name: "invalid scheme cloud AI endpoint",
			mutate: func(c *Config) {
				c.Privacy.LocalOnly = false
				c.Privacy.CloudAIEnabled = true
				c.Privacy.CloudAIProvider = "openai"
				c.Privacy.CloudAIEndpoint = "ftp://api.example.com/v1/chat/completions"
			},
		},
		{
			name: "excessive cloud AI timeout",
			mutate: func(c *Config) {
				c.Privacy.CloudAITimeout = 2 * time.Minute
			},
		},
		{
			name: "process termination enabled in read_only mode",
			mutate: func(c *Config) {
				c.Approval.Mode = ModeReadOnly
				c.Approval.AllowProcessTermination = true
			},
		},
		{
			name: "zero approval TTL",
			mutate: func(c *Config) {
				c.Approval.ApprovalTTL = 0
			},
		},
		{
			name: "excessive approval TTL",
			mutate: func(c *Config) {
				c.Approval.ApprovalTTL = 2 * time.Hour
			},
		},
		{
			name: "mutable API without auth token requirement",
			mutate: func(c *Config) {
				c.API.ReadOnly = false
				c.API.RequireAuthToken = false
			},
		},
		{
			name: "unsupported storage driver",
			mutate: func(c *Config) {
				c.Storage.Driver = "mysql"
			},
		},
		{
			name: "excessive self CPU budget",
			mutate: func(c *Config) {
				c.Observability.MaxSelfCPUPercent = 75
			},
		},
		{
			name: "NaN EWMA alpha",
			mutate: func(c *Config) {
				c.Detection.EWMAAlpha = math.NaN()
			},
		},
		{
			name: "Inf process spike z-score",
			mutate: func(c *Config) {
				c.Detection.ProcessSpikeZScore = math.Inf(1)
			},
		},
		{
			name: "zero sustained high duration",
			mutate: func(c *Config) {
				c.Detection.SustainedHighDuration = 0
			},
		},
		{
			name: "excessive retention days",
			mutate: func(c *Config) {
				c.Storage.RetentionDays = 3651
			},
		},
		{
			name: "excessive max database size",
			mutate: func(c *Config) {
				c.Storage.MaxDatabaseSizeMB = 1048577
			},
		},
		{
			name: "excessive max self memory",
			mutate: func(c *Config) {
				c.Observability.MaxSelfMemoryMB = 1048577
			},
		},
		{
			name: "sqlite file URI prefix rejected",
			mutate: func(c *Config) {
				c.Storage.DatabasePath = "file:memguard.db?mode=rwc"
			},
		},
		{
			name: "database path equals audit log path",
			mutate: func(c *Config) {
				c.Storage.DatabasePath = "./data/same.file"
				c.Approval.AuditLogPath = "./data/same.file"
			},
		},
		{
			name: "cloud AI enabled without endpoint",
			mutate: func(c *Config) {
				c.Privacy.LocalOnly = false
				c.Privacy.CloudAIEnabled = true
				c.Privacy.CloudAIProvider = "openai"
				c.Privacy.CloudAIEndpoint = ""
			},
		},
		{
			name: "cloud AI endpoint with userinfo credentials",
			mutate: func(c *Config) {
				c.Privacy.LocalOnly = false
				c.Privacy.CloudAIEnabled = true
				c.Privacy.CloudAIProvider = "openai"
				c.Privacy.CloudAIEndpoint = "https://user:pass@api.example.com/v1/chat"
			},
		},
		{
			name: "cloud AI endpoint with query string",
			mutate: func(c *Config) {
				c.Privacy.LocalOnly = false
				c.Privacy.CloudAIEnabled = true
				c.Privacy.CloudAIProvider = "openai"
				c.Privacy.CloudAIEndpoint = "https://api.example.com/v1/chat?key=leak"
			},
		},
		{
			name: "non-loopback API listen address rejected without TLS",
			mutate: func(c *Config) {
				c.API.ListenAddress = "0.0.0.0:8787"
				c.API.RequireAuthToken = true
			},
		},
		{
			name: "API port out of range",
			mutate: func(c *Config) {
				c.API.ListenAddress = "127.0.0.1:70000"
			},
		},
		{
			name: "short explicit API auth token",
			mutate: func(c *Config) {
				c.API.AuthToken = "too-short"
			},
		},
		{
			name: "invalid logging level",
			mutate: func(c *Config) {
				c.Logging.Level = "verbose"
			},
		},
		{
			name: "invalid logging format",
			mutate: func(c *Config) {
				c.Logging.Format = "yaml"
			},
		},
		{
			name: "baseline high confidence duration shorter than min observation",
			mutate: func(c *Config) {
				c.Baseline.HighConfidenceDuration = 30 * time.Minute
			},
		},
		{
			name: "baseline invalid percentile",
			mutate: func(c *Config) {
				c.Baseline.Percentiles = []int{50, 100}
			},
		},
		{
			name: "baseline invalid time bucket minutes",
			mutate: func(c *Config) {
				c.Baseline.TimeBucketMinutes = 0
			},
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

	trailingPath := filepath.Join(dir, "trailing.json")
	if err := os.WriteFile(trailingPath, []byte(`{"agent":{"exclude_self":true}} {"extra":1}`), 0o600); err != nil {
		t.Fatalf("write trailing config: %v", err)
	}
	if _, err := LoadFromFile(trailingPath); err == nil {
		t.Fatalf("expected LoadFromFile to reject trailing JSON data")
	}

	bigPath := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigPath, []byte(`{"agent":{"node_name":"`+strings.Repeat("a", maxConfigFileBytes)+`"}}`), 0o600); err != nil {
		t.Fatalf("write oversized config: %v", err)
	}
	if _, err := LoadFromFile(bigPath); err == nil {
		t.Fatalf("expected LoadFromFile to reject oversized config file")
	}
}

func TestConfigValidateAllowsHTTPSAndLoopbackHTTPCloudAIEndpoint(t *testing.T) {
	for _, endpoint := range []string{
		"https://api.openai.com/v1/chat/completions",
		"http://127.0.0.1:11434/v1/chat/completions",
		"http://localhost:8080/v1/chat/completions",
	} {
		cfg := DefaultConfig()
		cfg.Privacy.LocalOnly = false
		cfg.Privacy.CloudAIEnabled = true
		cfg.Privacy.CloudAIProvider = "openai"
		cfg.Privacy.CloudAIEndpoint = endpoint
		cfg.Privacy.CloudAITimeout = 10 * time.Second
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected endpoint %q to validate, got %v", endpoint, err)
		}
	}
}
