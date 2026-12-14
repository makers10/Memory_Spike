// Package prediction defines historical trend-based short-term memory prediction,
// pressure risk estimation, confidence scoring, and prediction error tracking.
package prediction

import (
	"context"
	"time"

	"github.com/memory-spike/memguard/internal/metrics"
)

// PressureRisk classifies projected near-term system memory pressure.
type PressureRisk string

const (
	RiskLow       PressureRisk = "low"
	RiskModerate  PressureRisk = "moderate"
	RiskHigh      PressureRisk = "high"
	RiskUncertain PressureRisk = "uncertain"
)

// MemoryPrediction represents a bounded forecast with explicit uncertainty intervals.
type MemoryPrediction struct {
	TargetAppKey        string                   `json:"target_app_key"`
	MetricKind          metrics.MemoryMetricKind `json:"metric_kind"`
	Horizon             time.Duration            `json:"horizon"`
	PredictedBytes      uint64                   `json:"predicted_bytes"`
	LowerBoundBytes     uint64                   `json:"lower_bound_bytes"`
	UpperBoundBytes     uint64                   `json:"upper_bound_bytes"`
	Confidence          float64                  `json:"confidence"`
	PressureRisk        PressureRisk             `json:"pressure_risk"`
	InsufficientHistory bool                     `json:"insufficient_history"`
	GeneratedAt         time.Time                `json:"generated_at"`
}

// ErrorRecord tracks realized prediction error against actual observed memory.
type ErrorRecord struct {
	PredictionID   string    `json:"prediction_id"`
	PredictedBytes uint64    `json:"predicted_bytes"`
	ActualBytes    uint64    `json:"actual_bytes"`
	AbsErrorBytes  uint64    `json:"abs_error_bytes"`
	RelativeError  float64   `json:"relative_error"`
	EvaluatedAt    time.Time `json:"evaluated_at"`
}

// Predictor produces uncertainty-aware short-term forecasts and evaluates historical accuracy.
type Predictor interface {
	PredictProcess(ctx context.Context, identity metrics.ProcessIdentity, horizon time.Duration) (MemoryPrediction, error)
	PredictSystemPressure(ctx context.Context, horizon time.Duration) (PressureRisk, float64, error)
	RecordOutcome(ctx context.Context, pred MemoryPrediction, actualBytes uint64) (ErrorRecord, error)
}
