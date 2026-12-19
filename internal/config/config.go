// Package config defines and validates the configuration model for MemGuard.
// Defaults enforce local-only privacy, read-only monitoring, bounded resource usage,
// and strict approval safety controls.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const maxConfigFileBytes = 1 << 20 // 1 MiB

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
	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	if len(data) > maxConfigFileBytes {
		return Config{}, fmt.Errorf("config %q exceeds max size of %d bytes", path, maxConfigFileBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Config{}, fmt.Errorf("parse config %q: trailing data after JSON object", path)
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
	if c.Agent.SelfMonitorInterval < time.Second || c.Agent.SelfMonitorInterval > time.Hour {
		return errors.New("agent.self_monitor_interval must be between 1s and 1h")
	}
	if c.Agent.MaxConcurrentWorkers < 1 || c.Agent.MaxConcurrentWorkers > 32 {
		return errors.New("agent.max_concurrent_workers must be between 1 and 32")
	}
	if c.Agent.ShutdownTimeout <= 0 || c.Agent.ShutdownTimeout > 5*time.Minute {
		return errors.New("agent.shutdown_timeout must be in (0, 5m]")
	}
	if !c.Agent.ExcludeSelf {
		return errors.New("agent.exclude_self must remain true to prevent recursive self-incidents")
	}

	if c.Detection.MovingAverageWindow < 2 || c.Detection.MovingAverageWindow > 10000 {
		return errors.New("detection.moving_average_window must be between 2 and 10000")
	}
	if !isFinite(c.Detection.EWMAAlpha) || c.Detection.EWMAAlpha <= 0 || c.Detection.EWMAAlpha >= 1 {
		return errors.New("detection.ewma_alpha must be finite and in (0, 1)")
	}
	if c.Detection.ConsecutiveSamplesRequired < 2 || c.Detection.ConsecutiveSamplesRequired > 1000 {
		return errors.New("detection.consecutive_samples_required must be between 2 and 1000 for false-positive protection")
	}
	if !isFinite(c.Detection.HysteresisPercent) || c.Detection.HysteresisPercent < 0 || c.Detection.HysteresisPercent >= 100 {
		return errors.New("detection.hysteresis_percent must be finite and in [0, 100)")
	}
	if c.Detection.AlertCooldown <= 0 {
		return errors.New("detection.alert_cooldown must be > 0")
	}
	if c.Detection.RecoverySamplesRequired < 1 || c.Detection.RecoverySamplesRequired > 1000 {
		return errors.New("detection.recovery_samples_required must be between 1 and 1000")
	}
	if c.Detection.SustainedHighDuration <= 0 {
		return errors.New("detection.sustained_high_duration must be > 0")
	}
	if !isFinite(c.Detection.SystemPressureThresholdPct) || c.Detection.SystemPressureThresholdPct <= 0 || c.Detection.SystemPressureThresholdPct > 100 {
		return errors.New("detection.system_pressure_threshold_pct must be finite and in (0, 100]")
	}
	if !isFinite(c.Detection.ProcessSpikeZScore) || c.Detection.ProcessSpikeZScore <= 0 || c.Detection.ProcessSpikeZScore > 50 {
		return errors.New("detection.process_spike_z_score must be finite and in (0, 50]")
	}
	if c.Detection.MaxTrackedProcesses < 10 || c.Detection.MaxTrackedProcesses > 100000 {
		return errors.New("detection.max_tracked_processes must be between 10 and 100000")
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
	if c.Baseline.HighConfidenceDuration < c.Baseline.MinObservationDuration {
		return errors.New("baseline.high_confidence_duration must be >= min_observation_duration")
	}
	if c.Baseline.TimeBucketMinutes < 1 || c.Baseline.TimeBucketMinutes > 1440 {
		return errors.New("baseline.time_bucket_minutes must be between 1 and 1440")
	}
	if len(c.Baseline.Percentiles) == 0 {
		return errors.New("baseline.percentiles must be non-empty")
	}
	for _, p := range c.Baseline.Percentiles {
		if p < 1 || p > 99 {
			return fmt.Errorf("baseline.percentiles value %d must be between 1 and 99", p)
		}
	}
	if !isFinite(c.Baseline.ConfidenceThresholdLow) || !isFinite(c.Baseline.ConfidenceThresholdHigh) ||
		c.Baseline.ConfidenceThresholdLow <= 0 || c.Baseline.ConfidenceThresholdLow >= c.Baseline.ConfidenceThresholdHigh || c.Baseline.ConfidenceThresholdHigh > 1 {
		return errors.New("baseline confidence thresholds must be finite and satisfy 0 < low < high <= 1")
	}

	if c.Storage.Driver != "sqlite" {
		return fmt.Errorf("storage.driver %q unsupported; must be sqlite", c.Storage.Driver)
	}
	dbPath := strings.TrimSpace(c.Storage.DatabasePath)
	if dbPath == "" {
		return errors.New("storage.database_path must be non-empty")
	}
	if strings.HasPrefix(strings.ToLower(dbPath), "file:") && dbPath != "file::memory:" {
		return errors.New("storage.database_path must not use file: URI prefixes")
	}
	if c.Storage.BatchSize < 1 || c.Storage.BatchSize > 10000 {
		return errors.New("storage.batch_size must be between 1 and 10000")
	}
	if c.Storage.FlushInterval <= 0 || c.Storage.FlushInterval > 10*time.Minute {
		return errors.New("storage.flush_interval must be in (0, 10m]")
	}
	if c.Storage.RetentionDays < 1 || c.Storage.RetentionDays > 3650 {
		return errors.New("storage.retention_days must be between 1 and 3650")
	}
	if c.Storage.MaxDatabaseSizeMB < 16 || c.Storage.MaxDatabaseSizeMB > 1048576 {
		return errors.New("storage.max_database_size_mb must be between 16 and 1048576")
	}

	if c.Privacy.LocalOnly && c.Privacy.TelemetryEnabled {
		return errors.New("privacy.telemetry_enabled cannot be true when privacy.local_only is true")
	}
	if c.Privacy.LocalOnly && c.Privacy.CloudAIEnabled {
		return errors.New("privacy.cloud_ai_enabled requires privacy.local_only=false explicit opt-in")
	}
	if c.Privacy.CloudAIEnabled && strings.TrimSpace(c.Privacy.CloudAIProvider) == "" {
		return errors.New("privacy.cloud_ai_provider must be set when cloud_ai_enabled is true")
	}
	if c.Privacy.CloudAIEnabled && strings.TrimSpace(c.Privacy.CloudAIEndpoint) == "" {
		return errors.New("privacy.cloud_ai_endpoint must be set when cloud_ai_enabled is true")
	}
	if c.Privacy.CloudAITimeout < 0 || c.Privacy.CloudAITimeout > 60*time.Second {
		return errors.New("privacy.cloud_ai_timeout must be between 0s and 60s")
	}
	if c.Privacy.CloudAIEnabled {
		u, err := url.Parse(strings.TrimSpace(c.Privacy.CloudAIEndpoint))
		if err != nil || u.Scheme == "" || u.Hostname() == "" {
			return errors.New("privacy.cloud_ai_endpoint must be a valid URL")
		}
		if u.User != nil {
			return errors.New("privacy.cloud_ai_endpoint must not contain embedded credentials")
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return errors.New("privacy.cloud_ai_endpoint must not contain query parameters or fragments")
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
	auditPath := strings.TrimSpace(c.Approval.AuditLogPath)
	if auditPath == "" {
		return errors.New("approval.audit_log_path must be non-empty")
	}
	if dbPath != ":memory:" && dbPath != "file::memory:" && strings.EqualFold(filepath.Clean(dbPath), filepath.Clean(auditPath)) {
		return errors.New("approval.audit_log_path must not equal storage.database_path")
	}

	if c.API.Enabled {
		host, portStr, err := net.SplitHostPort(c.API.ListenAddress)
		if err != nil {
			return fmt.Errorf("api.listen_address invalid: %w", err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 0 || port > 65535 {
			return fmt.Errorf("api.listen_address port %q must be between 0 and 65535", portStr)
		}
		if !c.API.RequireAuthToken && !isLoopbackHost(host) {
			return errors.New("api.require_auth_token must be true for non-loopback listen addresses")
		}
		if !isLoopbackHost(host) {
			return errors.New("api.listen_address must be a loopback host while TLS is not configured")
		}
		if !c.API.ReadOnly && !c.API.RequireAuthToken {
			return errors.New("api.require_auth_token must be true when api.read_only is false")
		}
		if c.API.AuthToken != "" && len(strings.TrimSpace(c.API.AuthToken)) < 16 {
			return errors.New("api.auth_token must be at least 16 characters when explicitly set")
		}
	}

	switch strings.ToLower(strings.TrimSpace(c.Logging.Level)) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("logging.level %q must be one of debug, info, warn, error", c.Logging.Level)
	}
	switch strings.ToLower(strings.TrimSpace(c.Logging.Format)) {
	case "json", "text":
	default:
		return fmt.Errorf("logging.format %q must be json or text", c.Logging.Format)
	}

	if c.Observability.MaxSelfMemoryMB < 32 || c.Observability.MaxSelfMemoryMB > 1048576 {
		return errors.New("observability.max_self_memory_mb must be between 32 and 1048576")
	}
	if !isFinite(c.Observability.MaxSelfCPUPercent) || c.Observability.MaxSelfCPUPercent <= 0 || c.Observability.MaxSelfCPUPercent > 50 {
		return errors.New("observability.max_self_cpu_percent must be finite and in (0, 50]")
	}

	return nil
}

func isFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}
