// Package collector defines platform-independent interfaces for gathering
// system-wide and process-level resource metrics, along with collector health reporting.
package collector

import (
	"context"
	"time"

	"github.com/memory-spike/memguard/internal/metrics"
)

// HealthStatus summarizes the operational state of a metric collector.
type HealthStatus struct {
	Healthy          bool                 `json:"healthy"`
	Platform         metrics.PlatformKind `json:"platform"`
	LastCollectAt    time.Time            `json:"last_collect_at"`
	LastDuration     time.Duration        `json:"last_duration"`
	ConsecutiveFails int                  `json:"consecutive_fails"`
	LastError        string               `json:"last_error,omitempty"`
}

// SystemCollector gathers host-level RAM, swap, CPU, and disk metrics.
type SystemCollector interface {
	CollectSystem(ctx context.Context) (metrics.SystemResourceMetrics, error)
}

// ProcessCollector gathers per-process resource metrics without conflating OS memory types.
type ProcessCollector interface {
	CollectProcesses(ctx context.Context) ([]metrics.ProcessMetrics, error)
	// CollectProcessByPID refreshes a single process identity and metrics for revalidation.
	CollectProcessByPID(ctx context.Context, pid int32) (metrics.ProcessMetrics, error)
}

// SelfCollector measures MemGuard's own resource overhead.
type SelfCollector interface {
	CollectSelf(ctx context.Context) (metrics.SelfMetrics, error)
}

// PlatformCollector is implemented by OS-specific adapters under platform/<os>.
type PlatformCollector interface {
	SystemCollector
	ProcessCollector
	Platform() metrics.PlatformKind
	Health() HealthStatus
}

// SnapshotCollector coordinates full bounded sampling cycles across system, processes, and self.
type SnapshotCollector interface {
	CollectSnapshot(ctx context.Context) (metrics.MetricSnapshot, error)
	Health() HealthStatus
}
