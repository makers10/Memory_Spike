// Package config defines and validates the configuration model for MemGuard.
// Defaults enforce local-only privacy, read-only monitoring, bounded resource usage,
// and strict approval safety controls.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// OperationMode defines the system's operational safety posture.
type OperationMode string

const (
	ModeReadOnly OperationMode = "read_only"
	ModeAssisted OperationMode = "assisted_approval"
)

// Config is the root configuration for MemGuard.
type Config struct {
	Agent         AgentConfig         `json:"agent"`
	Detection     DetectionConfig     `json:"detection"`
	Baseline      BaselineConfig      `json:"baseline"`
	Storage       StorageConfig       `json:"storage"`
	Privacy       PrivacyConfig       `json:"privacy"`
	Approval      ApprovalConfig      `json:"approval"`
	API           APIConfig           `json:"api"`
	Logging       LoggingConfig       `json:"logging"`
	Observability ObservabilityConfig `json:"observability"`
}

// AgentConfig controls collection cadence and bounded execution limits.
type AgentConfig struct {
	NodeName             string        `json:"node_name"`
	SamplingInterval     time.Duration `json:"sampling_interval"`
	SelfMonitorInterval  time.Duration `json:"self_monitor_interval"`
	MaxConcurrentWorkers int           `json:"max_concurrent_workers"`
	ShutdownTimeout      time.Duration `json:"shutdown_timeout"`
	ExcludeSelf          bool          `json:"exclude_self"`
}

// DetectionConfig controls statistical spike detection and noise suppression.
type DetectionConfig struct {
	MovingAverageWindow        int           `json:"moving_average_window"`
	EWMAAlpha                  float64       `json:"ewma_alpha"`
	ConsecutiveSamplesRequired int           `json:"consecutive_samples_required"`
	HysteresisPercent          float64       `json:"hysteresis_percent"`
	AlertCooldown              time.Duration `json:"alert_cooldown"`
	RecoverySamplesRequired    int           `json:"recovery_samples_required"`
	SustainedHighDuration      time.Duration `json:"sustained_high_duration"`
	SystemPressureThresholdPct float64       `json:"system_pressure_threshold_pct"`
	ProcessSpikeZScore         float64       `json:"process_spike_z_score"`
	MaxTrackedProcesses        int           `json:"max_tracked_processes"`
}

// BaselineConfig governs historical learning and baseline confidence thresholds.
type BaselineConfig struct {
	MinObservationDuration  time.Duration `json:"min_observation_duration"`
	MinSampleCount          int           `json:"min_sample_count"`
	HighConfidenceSamples   int           `json:"high_confidence_samples"`
	HighConfidenceDuration  time.Duration `json:"high_confidence_duration"`
	TimeBucketMinutes       int           `json:"time_bucket_minutes"`
	Percentiles             []int         `json:"percentiles"`
	ConfidenceThresholdLow  float64       `json:"confidence_threshold_low"`
	ConfidenceThresholdHigh float64       `json:"confidence_threshold_high"`
}

// StorageConfig governs local SQLite persistence and bounded history retention.
type StorageConfig struct {
	Driver            string        `json:"driver"`
	DatabasePath      string        `json:"database_path"`
	BatchSize         int           `json:"batch_size"`
	FlushInterval     time.Duration `json:"flush_interval"`
	RetentionDays     int           `json:"retention_days"`
	MaxDatabaseSizeMB int           `json:"max_database_size_mb"`
}

// PrivacyConfig enforces local-first, no-telemetry, minimal-collection defaults.
type PrivacyConfig struct {
	LocalOnly              bool          `json:"local_only"`
	TelemetryEnabled       bool          `json:"telemetry_enabled"`
	CollectCommandLineArgs bool          `json:"collect_command_line_args"`
	CollectSensitivePaths  bool          `json:"collect_sensitive_paths"`
	RedactUsernames        bool          `json:"redact_usernames"`
	CloudAIEnabled         bool          `json:"cloud_ai_enabled"`
	CloudAIProvider        string        `json:"cloud_ai_provider,omitempty"`
	CloudAIEndpoint        string        `json:"cloud_ai_endpoint,omitempty"`
	CloudAIModel           string        `json:"cloud_ai_model,omitempty"`
	CloudAIAPIKeyEnv       string        `json:"cloud_ai_api_key_env,omitempty"`
	CloudAITimeout         time.Duration `json:"cloud_ai_timeout,omitempty"`
}

// ApprovalConfig enforces explicit user approval and PID/stale-approval safeguards.
type ApprovalConfig struct {
	Mode                        OperationMode `json:"mode"`
	AllowProcessTermination     bool          `json:"allow_process_termination"`
	ApprovalTTL                 time.Duration `json:"approval_ttl"`
	RequirePIDAndStartTimeMatch bool          `json:"require_pid_and_start_time_match"`
	AuditLogPath                string        `json:"audit_log_path"`
}

// APIConfig governs the local API / dashboard surface.
type APIConfig struct {
	Enabled          bool   `json:"enabled"`
	ListenAddress    string `json:"listen_address"`
	RequireAuthToken bool   `json:"require_auth_token"`
	ReadOnly         bool   `json:"read_only"`
	AuthToken        string `json:"auth_token,omitempty"`
}

// LoggingConfig governs structured logging.
type LoggingConfig struct {
	Level  string `json:"level"`
	Format string `json:"format"`
}

// ObservabilityConfig tracks MemGuard's own resource budget.
type ObservabilityConfig struct {
	SelfMetricsEnabled bool    `json:"self_metrics_enabled"`
	MaxSelfMemoryMB    int     `json:"max_self_memory_mb"`
	MaxSelfCPUPercent  float64 `json:"max_self_cpu_percent"`
}

// DefaultConfig returns a safe, privacy-first, resource-bounded default configuration.
func DefaultConfig() Config {
	return Config{
		Agent: AgentConfig{
			NodeName:             "local-host",
			SamplingInterval:     10 * time.Second,
			SelfMonitorInterval:  30 * time.Second,
			MaxConcurrentWorkers: 4,
			ShutdownTimeout:      10 * time.Second,
			ExcludeSelf:          true,
		},
		Detection: DetectionConfig{
			MovingAverageWindow:        12,
			EWMAAlpha:                  0.25,
			ConsecutiveSamplesRequired: 3,
			HysteresisPercent:          10.0,
			AlertCooldown:              15 * time.Minute,
			RecoverySamplesRequired:    3,
			SustainedHighDuration:      10 * time.Minute,
			SystemPressureThresholdPct: 85.0,
			ProcessSpikeZScore:         2.5,
			MaxTrackedProcesses:        500,
		},
		Baseline: BaselineConfig{
			MinObservationDuration:  2 * time.Hour,
			MinSampleCount:          60,
			HighConfidenceSamples:   360,
			HighConfidenceDuration:  24 * time.Hour,
			TimeBucketMinutes:       60,
			Percentiles:             []int{50, 75, 90, 95, 99},
			ConfidenceThresholdLow:  0.40,
			ConfidenceThresholdHigh: 0.80,
		},
		Storage: StorageConfig{
			Driver:            "sqlite",
			DatabasePath:      "./data/memguard.db",
			BatchSize:         50,
			FlushInterval:     15 * time.Second,
			RetentionDays:     30,
			MaxDatabaseSizeMB: 512,
		},
		Privacy: PrivacyConfig{
			LocalOnly:              true,
			TelemetryEnabled:       false,
			CollectCommandLineArgs: false,
			CollectSensitivePaths:  false,
			RedactUsernames:        true,
			CloudAIEnabled:         false,
		},
		Approval: ApprovalConfig{
			Mode:                        ModeReadOnly,
			AllowProcessTermination:     false,
			ApprovalTTL:                 5 * time.Minute,
			RequirePIDAndStartTimeMatch: true,
			AuditLogPath:                "./data/memguard-audit.jsonl",
		},
		API: APIConfig{
			Enabled:          true,
			ListenAddress:    "127.0.0.1:8787",
			RequireAuthToken: true,
			ReadOnly:         true,
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
		Observability: ObservabilityConfig{
			SelfMetricsEnabled: true,
			MaxSelfMemoryMB:    128,
			MaxSelfCPUPercent:  5.0,
		},
	}
}

// LoadFromFile reads a JSON configuration file on top of safe defaults and validates it.
func LoadFromFile(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("validate config %q: %w", path, err)
	}
	return cfg, nil
}

// Validate verifies all bounds, invariants, privacy rules, and safety constraints.
func (c Config) Validate() error {
	if c.Agent.SamplingInterval < time.Second || c.Agent.SamplingInterval > 5*time.Minute {
		return errors.New("agent.sampling_interval must be between 1s and 5m")
	}
	if c.Agent.SelfMonitorInterval < time.Second {
		return errors.New("agent.self_monitor_interval must be >= 1s")
	}
	if c.Agent.MaxConcurrentWorkers < 1 || c.Agent.MaxConcurrentWorkers > 32 {
		return errors.New("agent.max_concurrent_workers must be between 1 and 32")
	}
	if c.Agent.ShutdownTimeout <= 0 {
		return errors.New("agent.shutdown_timeout must be > 0")
	}
	if !c.Agent.ExcludeSelf {
		return errors.New("agent.exclude_self must remain true to prevent recursive self-incidents")
	}

	if c.Detection.MovingAverageWindow < 2 {
		return errors.New("detection.moving_average_window must be >= 2")
	}
	if c.Detection.EWMAAlpha <= 0 || c.Detection.EWMAAlpha >= 1 {
		return errors.New("detection.ewma_alpha must be in (0, 1)")
	}
	if c.Detection.ConsecutiveSamplesRequired < 2 {
		return errors.New("detection.consecutive_samples_required must be >= 2 for false-positive protection")
	}
	if c.Detection.HysteresisPercent < 0 || c.Detection.HysteresisPercent >= 100 {
		return errors.New("detection.hysteresis_percent must be in [0, 100)")
	}
	if c.Detection.AlertCooldown <= 0 {
		return errors.New("detection.alert_cooldown must be > 0")
	}
	if c.Detection.RecoverySamplesRequired < 1 {
		return errors.New("detection.recovery_samples_required must be >= 1")
	}
	if c.Detection.SystemPressureThresholdPct <= 0 || c.Detection.SystemPressureThresholdPct > 100 {
		return errors.New("detection.system_pressure_threshold_pct must be in (0, 100]")
	}
	if c.Detection.MaxTrackedProcesses < 10 {
		return errors.New("detection.max_tracked_processes must be >= 10")
	}

	if c.Baseline.MinSampleCount < 10 {
		return errors.New("baseline.min_sample_count must be >= 10")
	}
	if c.Baseline.MinObservationDuration <= 0 {
		return errors.New("baseline.min_observation_duration must be > 0")
	}
	if c.Baseline.HighConfidenceSamples < c.Baseline.MinSampleCount {
		return errors.New("baseline.high_confidence_samples must be >= min_sample_count")
	}
	if c.Baseline.ConfidenceThresholdLow <= 0 || c.Baseline.ConfidenceThresholdLow >= c.Baseline.ConfidenceThresholdHigh || c.Baseline.ConfidenceThresholdHigh > 1 {
		return errors.New("baseline confidence thresholds must satisfy 0 < low < high <= 1")
	}

	if c.Storage.Driver != "sqlite" {
		return fmt.Errorf("storage.driver %q unsupported; must be sqlite", c.Storage.Driver)
	}
	if c.Storage.DatabasePath == "" {
		return errors.New("storage.database_path must be non-empty")
	}
	if c.Storage.BatchSize < 1 || c.Storage.BatchSize > 10000 {
		return errors.New("storage.batch_size must be between 1 and 10000")
	}
	if c.Storage.FlushInterval <= 0 {
		return errors.New("storage.flush_interval must be > 0")
	}
	if c.Storage.RetentionDays < 1 {
		return errors.New("storage.retention_days must be >= 1")
	}
	if c.Storage.MaxDatabaseSizeMB < 16 {
		return errors.New("storage.max_database_size_mb must be >= 16")
	}

	if c.Privacy.LocalOnly && c.Privacy.TelemetryEnabled {
		return errors.New("privacy.telemetry_enabled cannot be true when privacy.local_only is true")
	}
	if c.Privacy.LocalOnly && c.Privacy.CloudAIEnabled {
		return errors.New("privacy.cloud_ai_enabled requires privacy.local_only=false explicit opt-in")
	}
	if c.Privacy.CloudAIEnabled && c.Privacy.CloudAIProvider == "" {
		return errors.New("privacy.cloud_ai_provider must be set when cloud_ai_enabled is true")
	}
	if c.Privacy.CloudAITimeout < 0 || c.Privacy.CloudAITimeout > 60*time.Second {
		return errors.New("privacy.cloud_ai_timeout must be between 0s and 60s")
	}
	if c.Privacy.CloudAIEnabled && c.Privacy.CloudAIEndpoint != "" {
		u, err := url.Parse(strings.TrimSpace(c.Privacy.CloudAIEndpoint))
		if err != nil || u.Scheme == "" || u.Hostname() == "" {
			return errors.New("privacy.cloud_ai_endpoint must be a valid URL")
		}
		switch strings.ToLower(u.Scheme) {
		case "https":
			// Allowed for remote and local encrypted endpoints.
		case "http":
			if !isLoopbackHost(u.Hostname()) {
				return errors.New("privacy.cloud_ai_endpoint requires https for non-loopback hosts")
			}
		default:
			return errors.New("privacy.cloud_ai_endpoint must use https or loopback http")
		}
	}

	if c.Approval.Mode != ModeReadOnly && c.Approval.Mode != ModeAssisted {
		return fmt.Errorf("approval.mode %q must be %q or %q", c.Approval.Mode, ModeReadOnly, ModeAssisted)
	}
	if c.Approval.Mode == ModeReadOnly && c.Approval.AllowProcessTermination {
		return errors.New("approval.allow_process_termination cannot be true in read_only mode")
	}
	if c.Approval.ApprovalTTL <= 0 || c.Approval.ApprovalTTL > time.Hour {
		return errors.New("approval.approval_ttl must be in (0, 1h]")
	}
	if !c.Approval.RequirePIDAndStartTimeMatch {
		return errors.New("approval.require_pid_and_start_time_match must be true to prevent PID reuse")
	}
	if c.Approval.AuditLogPath == "" {
		return errors.New("approval.audit_log_path must be non-empty")
	}

	if c.API.Enabled {
		host, _, err := net.SplitHostPort(c.API.ListenAddress)
		if err != nil {
			return fmt.Errorf("api.listen_address invalid: %w", err)
		}
		if !c.API.RequireAuthToken && !isLoopbackHost(host) {
			return errors.New("api.require_auth_token must be true for non-loopback listen addresses")
		}
		if !c.API.ReadOnly && !c.API.RequireAuthToken {
			return errors.New("api.require_auth_token must be true when api.read_only is false")
		}
	}

	if c.Observability.MaxSelfMemoryMB < 32 {
		return errors.New("observability.max_self_memory_mb must be >= 32")
	}
	if c.Observability.MaxSelfCPUPercent <= 0 || c.Observability.MaxSelfCPUPercent > 50 {
		return errors.New("observability.max_self_cpu_percent must be in (0, 50]")
	}

	return nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
