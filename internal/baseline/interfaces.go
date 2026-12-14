// Package baseline defines contracts for historical application memory baseline learning,
// percentile tracking, and confidence scoring.
package baseline

import (
	"context"
	"time"

	"github.com/memory-spike/memguard/internal/metrics"
)

// ConfidenceLevel communicates whether enough historical data exists to trust a baseline.
type ConfidenceLevel string

const (
	ConfidenceInsufficient ConfidenceLevel = "insufficient"
	ConfidenceLow          ConfidenceLevel = "low"
	ConfidenceMedium       ConfidenceLevel = "medium"
	ConfidenceHigh         ConfidenceLevel = "high"
)

// Baseline captures historical memory distribution for an application/metric pair.
type Baseline struct {
	AppKey              string                   `json:"app_key"`
	MetricKind          metrics.MemoryMetricKind `json:"metric_kind"`
	SampleCount         int                      `json:"sample_count"`
	ObservationDuration time.Duration            `json:"observation_duration"`
	MedianBytes         uint64                   `json:"median_bytes"`
	P75Bytes            uint64                   `json:"p75_bytes"`
	P90Bytes            uint64                   `json:"p90_bytes"`
	P95Bytes            uint64                   `json:"p95_bytes"`
	P99Bytes            uint64                   `json:"p99_bytes"`
	MeanBytes           float64                  `json:"mean_bytes"`
	StdDevBytes         float64                  `json:"std_dev_bytes"`
	ConfidenceScore     float64                  `json:"confidence_score"`
	Confidence          ConfidenceLevel          `json:"confidence"`
	TimeBucketHour      *int                     `json:"time_bucket_hour,omitempty"`
	UpdatedAt           time.Time                `json:"updated_at"`
}

// Learner updates and queries historical baselines without creating confident baselines
// from insufficient observation windows.
type Learner interface {
	Observe(ctx context.Context, sample metrics.ProcessMetrics) error
	GetBaseline(ctx context.Context, appKey string, kind metrics.MemoryMetricKind, at time.Time) (Baseline, error)
}
