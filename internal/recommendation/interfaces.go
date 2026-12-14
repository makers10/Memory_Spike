// Package recommendation defines contracts for generating structured, explainable
// findings and safe user-action recommendations.
package recommendation

import (
	"context"
	"time"

	"github.com/memory-spike/memguard/internal/analyzer"
	"github.com/memory-spike/memguard/internal/investigation"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/prediction"
)

// SuggestedAction describes a safe, non-autonomous action a user may review and approve.
type SuggestedAction struct {
	ActionID         string `json:"action_id"`
	Kind             string `json:"kind"` // e.g., "inspect_process", "collect_diagnostics", "restart_service"
	Title            string `json:"title"`
	Description      string `json:"description"`
	ExpectedImpact   string `json:"expected_impact"`
	Risks            string `json:"risks"`
	RequiresApproval bool   `json:"requires_approval"`
	ReadOnlySafe     bool   `json:"read_only_safe"`
}

// Recommendation explicitly answers every mandatory explainability question.
type Recommendation struct {
	ID                    string                       `json:"id"`
	IncidentID            string                       `json:"incident_id"`
	CreatedAt             time.Time                    `json:"created_at"`
	WhatHappened          string                       `json:"what_happened"`
	ProcessInvolved       metrics.ProcessIdentity      `json:"process_involved"`
	MemoryConsumed        string                       `json:"memory_consumed"`
	BaselineComparison    string                       `json:"baseline_comparison"`
	WhyConsideredUnusual  string                       `json:"why_considered_unusual"`
	SupportingEvidence    []string                     `json:"supporting_evidence"`
	WhatIsUncertain       []string                     `json:"what_is_uncertain"`
	SuggestedActions      []SuggestedAction            `json:"suggested_actions"`
	ExpectedImpactAndRisk string                       `json:"expected_impact_and_risk"`
	LeakVerdict           analyzer.LeakVerdict         `json:"leak_verdict"`
	Prediction            *prediction.MemoryPrediction `json:"prediction,omitempty"`
}

// Recommender converts verified investigation and leak analysis data into explainable guidance.
type Recommender interface {
	Build(ctx context.Context, inv investigation.Report, leak analyzer.LeakAssessment, pred *prediction.MemoryPrediction) (Recommendation, error)
}
