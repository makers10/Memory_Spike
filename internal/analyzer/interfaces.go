// Package analyzer defines memory leak analysis contracts that evaluate sustained growth
// trends without overclaiming definitive leaks from OS metrics alone.
package analyzer

import (
	"context"
	"time"

	"github.com/memory-spike/memguard/internal/investigation"
	"github.com/memory-spike/memguard/internal/metrics"
)

// LeakVerdict enumerates the four permitted memory leak assessment classifications.
type LeakVerdict string

const (
	VerdictNoEvidence            LeakVerdict = "no_evidence_detected"
	VerdictInsufficientEvidence  LeakVerdict = "insufficient_evidence"
	VerdictPossibleLeak          LeakVerdict = "possible_memory_leak"
	VerdictStrongSustainedGrowth LeakVerdict = "strong_evidence_of_sustained_memory_growth"
)

// LeakAssessment captures trend analysis results and explicit evidence limits.
type LeakAssessment struct {
	Process            metrics.ProcessIdentity `json:"process"`
	Verdict            LeakVerdict             `json:"verdict"`
	Confidence         float64                 `json:"confidence"`
	ObservationSpan    time.Duration           `json:"observation_span"`
	SampleCount        int                     `json:"sample_count"`
	SlopeBytesPerMin   float64                 `json:"slope_bytes_per_min"`
	MonotonicRatio     float64                 `json:"monotonic_ratio"`
	BaselineDeviationZ float64                 `json:"baseline_deviation_z"`
	EvidenceSummary    []string                `json:"evidence_summary"`
	Limitations        []string                `json:"limitations"`
	AssessedAt         time.Time               `json:"assessed_at"`
}

// LeakAnalyzer evaluates historical process samples and investigation evidence for sustained growth.
type LeakAnalyzer interface {
	Analyze(ctx context.Context, report investigation.Report, history []metrics.ProcessMetrics) (LeakAssessment, error)
}
