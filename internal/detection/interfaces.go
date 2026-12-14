// Package detection defines memory spike detection contracts, workload classifications,
// hysteresis, cooldown, and recovery validation.
package detection

import (
	"context"
	"time"

	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/metrics"
)

// Classification differentiates normal behavior, transient spikes, sustained usage, and growth.
type Classification string

const (
	ClassNormalWorkload     Classification = "normal_workload"
	ClassTemporarySpike     Classification = "temporary_spike"
	ClassSustainedHighUsage Classification = "sustained_high_usage"
	ClassContinuousGrowth   Classification = "continuous_growth"
	ClassPotentialLeak      Classification = "potential_memory_leak"
)

// Signal summarizes statistical features computed over recent process samples.
type Signal struct {
	Process           metrics.ProcessIdentity  `json:"process"`
	MetricKind        metrics.MemoryMetricKind `json:"metric_kind"`
	CurrentBytes      uint64                   `json:"current_bytes"`
	MovingAvgBytes    float64                  `json:"moving_avg_bytes"`
	EWMABytes         float64                  `json:"ewma_bytes"`
	GrowthBytesPerMin float64                  `json:"growth_bytes_per_min"`
	ConsecutiveHits   int                      `json:"consecutive_hits"`
	Baseline          *baseline.Baseline       `json:"baseline,omitempty"`
	Confidence        float64                  `json:"confidence"`
	Classification    Classification           `json:"classification"`
	Recovered         bool                     `json:"recovered"`
	DetectedAt        time.Time                `json:"detected_at"`
}

// Detector evaluates snapshots against rolling windows, EWMA, thresholds, and baselines.
type Detector interface {
	Evaluate(ctx context.Context, snapshot metrics.MetricSnapshot) ([]Signal, error)
	ResetProcess(identity metrics.ProcessIdentity)
}
