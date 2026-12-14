// Package storage defines local SQLite persistence, batched write buffering,
// and privacy-aware data retention/deletion contracts.
package storage

import (
	"context"
	"time"

	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/investigation"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/recommendation"
)

// MetricStore persists and queries bounded metric history.
type MetricStore interface {
	WriteSnapshotBatch(ctx context.Context, snapshots []metrics.MetricSnapshot) error
	QueryProcessHistory(ctx context.Context, appKey string, since time.Time, limit int) ([]metrics.ProcessMetrics, error)
	QuerySystemHistory(ctx context.Context, since time.Time, limit int) ([]metrics.SystemResourceMetrics, error)
}

// BaselineStore persists learned application baselines.
type BaselineStore interface {
	UpsertBaseline(ctx context.Context, b baseline.Baseline) error
	GetBaseline(ctx context.Context, appKey string, kind metrics.MemoryMetricKind, bucketHour *int) (baseline.Baseline, error)
}

// IncidentStore persists investigations, recommendations, and dismissal states.
type IncidentStore interface {
	SaveInvestigation(ctx context.Context, report investigation.Report) error
	SaveRecommendation(ctx context.Context, rec recommendation.Recommendation) error
	MarkDismissed(ctx context.Context, incidentID string, reason string, at time.Time) error
	ListIncidents(ctx context.Context, includeDismissed bool, limit int) ([]investigation.Report, error)
}

// RetentionManager enforces bounded storage growth and explicit user-triggered history deletion.
type RetentionManager interface {
	PruneOlderThan(ctx context.Context, cutoff time.Time) (int64, error)
	DeleteAllHistory(ctx context.Context) error
	DatabaseSizeBytes(ctx context.Context) (int64, error)
}

// Store aggregates local persistence capabilities.
type Store interface {
	MetricStore
	BaselineStore
	IncidentStore
	RetentionManager
	Close() error
}
