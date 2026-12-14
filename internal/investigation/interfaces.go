// Package investigation defines evidence gathering and uncertainty-aware hypothesis
// generation for detected memory anomalies.
package investigation

import (
	"context"
	"time"

	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/process"
)

// EvidenceItem represents an observed, verifiable fact collected during investigation.
type EvidenceItem struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Source string `json:"source"`
}

// Hypothesis represents a candidate explanation with explicit confidence and uncertainty.
type Hypothesis struct {
	Summary       string   `json:"summary"`
	Confidence    float64  `json:"confidence"`
	SupportingIDs []string `json:"supporting_evidence"`
	Uncertainties []string `json:"uncertainties"`
}

// Report bundles all collected facts, lineage, pressure context, and bounded hypotheses.
type Report struct {
	IncidentID         string              `json:"incident_id"`
	CreatedAt          time.Time           `json:"created_at"`
	Signal             detection.Signal    `json:"signal"`
	PreviousBytes      uint64              `json:"previous_bytes"`
	CurrentBytes       uint64              `json:"current_bytes"`
	GrowthRatePerMin   float64             `json:"growth_rate_per_min"`
	ProcessAge         time.Duration       `json:"process_age"`
	ProcessCPUPercent  float64             `json:"process_cpu_percent"`
	Lineage            process.LineageNode `json:"lineage"`
	SystemPressurePct  float64             `json:"system_pressure_pct"`
	SwapUsedBytes      uint64              `json:"swap_used_bytes"`
	Baseline           *baseline.Baseline  `json:"baseline,omitempty"`
	Facts              []EvidenceItem      `json:"facts"`
	Hypotheses         []Hypothesis        `json:"hypotheses"`
	InsufficientData   bool                `json:"insufficient_data"`
	UncertaintyReasons []string            `json:"uncertainty_reasons,omitempty"`
}

// Investigator gathers corroborating OS/process facts before any recommendation is formed.
type Investigator interface {
	Investigate(ctx context.Context, signal detection.Signal, snapshot metrics.MetricSnapshot) (Report, error)
}
