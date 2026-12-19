// Package metrics defines canonical, platform-aware system and process metric data models.
// Platform-specific memory representations (RSS, VMS, Working Set, Private Bytes) are kept
// distinct and never conflated into a single ambiguous field.
package metrics

import (
	"errors"
	"fmt"
	"time"
)

// PlatformKind identifies the host operating system family.
type PlatformKind string

const (
	PlatformWindows PlatformKind = "windows"
	PlatformLinux   PlatformKind = "linux"
	PlatformDarwin  PlatformKind = "darwin"
	PlatformUnknown PlatformKind = "unknown"
)

// MemoryMetricKind identifies the exact OS-level memory accounting concept in use.
type MemoryMetricKind string

const (
	MetricRSS          MemoryMetricKind = "rss_bytes"
	MetricVMS          MemoryMetricKind = "vms_bytes"
	MetricWorkingSet   MemoryMetricKind = "working_set_bytes"
	MetricPrivateBytes MemoryMetricKind = "private_bytes"
)

// ProcessIdentity uniquely identifies a process instance to prevent PID-reuse mistakes.
type ProcessIdentity struct {
	PID       int32     `json:"pid"`
	PPID      int32     `json:"ppid"`
	Name      string    `json:"name"`
	StartTime time.Time `json:"start_time"`
	// AppKey is a normalized, privacy-safe application identifier (never raw CLI args by default).
	AppKey string `json:"app_key"`
}

// Validate checks that the minimum process identity fields are present.
func (p ProcessIdentity) Validate() error {
	if p.PID <= 0 {
		return errors.New("process identity requires positive PID")
	}
	if p.Name == "" {
		return errors.New("process identity requires non-empty name")
	}
	if p.StartTime.IsZero() {
		return errors.New("process identity requires non-zero start time for PID-reuse protection")
	}
	return nil
}

// Matches returns true only when PID, Name, and StartTime (within 1s tolerance for OS clock rounding)
// refer to the same process instance, protecting against PID reuse.
func (p ProcessIdentity) Matches(other ProcessIdentity) bool {
	if p.PID <= 0 || p.Name == "" || p.PID != other.PID || p.Name != other.Name {
		return false
	}
	if p.StartTime.IsZero() || other.StartTime.IsZero() {
		return false
	}
	if p.StartTime.After(other.StartTime) {
		return p.StartTime.Sub(other.StartTime) <= time.Second
	}
	return other.StartTime.Sub(p.StartTime) <= time.Second
}

// SystemMemoryMetrics captures host-level physical, cached, and swap memory measurements.
type SystemMemoryMetrics struct {
	TotalRAMBytes         uint64  `json:"total_ram_bytes"`
	UsedRAMBytes          uint64  `json:"used_ram_bytes"`
	AvailableRAMBytes     uint64  `json:"available_ram_bytes"`
	CachedBytes           uint64  `json:"cached_bytes"`
	SwapTotalBytes        uint64  `json:"swap_total_bytes"`
	SwapUsedBytes         uint64  `json:"swap_used_bytes"`
	SwapFreeBytes         uint64  `json:"swap_free_bytes"`
	MemoryPressurePercent float64 `json:"memory_pressure_percent"`
}

// SystemResourceMetrics captures host-wide system metrics at a point in time.
type SystemResourceMetrics struct {
	Timestamp        time.Time           `json:"timestamp"`
	Platform         PlatformKind        `json:"platform"`
	Memory           SystemMemoryMetrics `json:"memory"`
	CPUUsagePercent  float64             `json:"cpu_usage_percent"`
	DiskTotalBytes   uint64              `json:"disk_total_bytes"`
	DiskUsedBytes    uint64              `json:"disk_used_bytes"`
	DiskUsagePercent float64             `json:"disk_usage_percent"`
}

// ProcessMemoryMetrics preserves distinct OS memory concepts without conflation.
// Fields that are not meaningful or unavailable on a platform remain nil.
type ProcessMemoryMetrics struct {
	// RSSBytes is Resident Set Size (primarily POSIX/Linux).
	RSSBytes *uint64 `json:"rss_bytes,omitempty"`
	// VMSBytes is Virtual Memory Size / committed address space.
	VMSBytes *uint64 `json:"vms_bytes,omitempty"`
	// WorkingSetBytes is Windows Working Set size (physical pages currently mapped).
	WorkingSetBytes *uint64 `json:"working_set_bytes,omitempty"`
	// PrivateBytes is process-exclusive committed/anonymous memory (Windows Private Bytes / Linux private anon).
	PrivateBytes *uint64 `json:"private_bytes,omitempty"`
	// SharedBytes is shared resident memory where reported by the OS.
	SharedBytes *uint64 `json:"shared_bytes,omitempty"`
	// SwapBytes is process-level swapped memory where supported (e.g., Linux VmSwap).
	SwapBytes *uint64 `json:"swap_bytes,omitempty"`
	// PrimaryKind records which distinct metric is tracked for trend/baseline comparisons on this OS.
	PrimaryKind MemoryMetricKind `json:"primary_kind"`
}

// PrimaryValue returns the byte value corresponding to PrimaryKind, if populated.
func (m ProcessMemoryMetrics) PrimaryValue() (uint64, bool) {
	switch m.PrimaryKind {
	case MetricRSS:
		if m.RSSBytes != nil {
			return *m.RSSBytes, true
		}
	case MetricVMS:
		if m.VMSBytes != nil {
			return *m.VMSBytes, true
		}
	case MetricWorkingSet:
		if m.WorkingSetBytes != nil {
			return *m.WorkingSetBytes, true
		}
	case MetricPrivateBytes:
		if m.PrivateBytes != nil {
			return *m.PrivateBytes, true
		}
	}
	return 0, false
}

// Validate ensures PrimaryKind is specified and has a populated value.
func (m ProcessMemoryMetrics) Validate() error {
	if m.PrimaryKind == "" {
		return errors.New("process memory metrics require primary_kind")
	}
	if _, ok := m.PrimaryValue(); !ok {
		return fmt.Errorf("primary_kind %q has no populated value", m.PrimaryKind)
	}
	return nil
}

// ProcessMetrics represents a single point-in-time observation of a running process.
type ProcessMetrics struct {
	Identity   ProcessIdentity      `json:"identity"`
	Memory     ProcessMemoryMetrics `json:"memory"`
	CPUPercent float64              `json:"cpu_percent"`
	SampledAt  time.Time            `json:"sampled_at"`
	// IsSelf marks MemGuard's own process so it is excluded from incident generation.
	IsSelf bool `json:"is_self"`
}

// SelfMetrics tracks MemGuard's own resource overhead and operational latencies.
type SelfMetrics struct {
	PID                 int32         `json:"pid"`
	Timestamp           time.Time     `json:"timestamp"`
	MemoryBytes         uint64        `json:"memory_bytes"`
	HeapAllocBytes      uint64        `json:"heap_alloc_bytes"`
	CPUPercent          float64       `json:"cpu_percent"`
	Goroutines          int           `json:"goroutines"`
	SamplingLatency     time.Duration `json:"sampling_latency"`
	DetectionLatency    time.Duration `json:"detection_latency"`
	DBWriteLatency      time.Duration `json:"db_write_latency"`
	CollectorErrorCount uint64        `json:"collector_error_count"`
	StorageErrorCount   uint64        `json:"storage_error_count"`
}

// MetricSnapshot bundles one complete collection cycle across system, processes, and self.
type MetricSnapshot struct {
	CollectedAt     time.Time             `json:"collected_at"`
	CollectDuration time.Duration         `json:"collect_duration"`
	System          SystemResourceMetrics `json:"system"`
	Processes       []ProcessMetrics      `json:"processes"`
	Self            SelfMetrics           `json:"self"`
	Warnings        []string              `json:"warnings,omitempty"`
}

// Uint64Ptr returns a pointer copy of v for optional platform metric fields.
func Uint64Ptr(v uint64) *uint64 {
	return &v
}
