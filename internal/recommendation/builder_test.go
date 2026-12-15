package recommendation_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/analyzer"
	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/investigation"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/recommendation"
)

const mib = uint64(1024 * 1024)

func TestRecommendationBuilderAnswersAll9QuestionsAndSeparatesFactsFromHypotheses(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)
	id := metrics.ProcessIdentity{PID: 401, PPID: 1, Name: "cache-svc", StartTime: t0.Add(-2 * time.Hour), AppKey: "cache-svc"}

	inv := investigation.Report{
		IncidentID:        "inc-401-1",
		CreatedAt:         t0,
		PreviousBytes:     200 * mib,
		CurrentBytes:      420 * mib,
		GrowthRatePerMin:  float64(12 * mib),
		SystemPressurePct: 88.0,
		Signal: detection.Signal{
			Process:           id,
			MetricKind:        metrics.MetricPrivateBytes,
			CurrentBytes:      420 * mib,
			GrowthBytesPerMin: float64(12 * mib),
			ConsecutiveHits:   6,
			Confidence:        0.85,
			Classification:    detection.ClassPotentialLeak,
		},
		Baseline: &baseline.Baseline{
			AppKey:      "cache-svc",
			MetricKind:  metrics.MetricPrivateBytes,
			SampleCount: 240,
			MedianBytes: 180 * mib,
			P95Bytes:    220 * mib,
			Confidence:  baseline.ConfidenceHigh,
		},
		Facts: []investigation.EvidenceItem{
			{Name: "current_memory", Value: "440401920 bytes (private_bytes)", Source: "detection.signal"},
		},
		Hypotheses: []investigation.Hypothesis{
			{Summary: "Sustained upward memory trend may indicate retained heap allocations.", Confidence: 0.75},
		},
		UncertaintyReasons: []string{"OS metrics cannot pinpoint heap call sites."},
	}
	leak := analyzer.LeakAssessment{
		Process:         id,
		Verdict:         analyzer.VerdictStrongSustainedGrowth,
		ObservationSpan: 20 * time.Minute,
		Confidence:      0.88,
		EvidenceSummary: []string{"samples=20 span=20m0s"},
		Limitations:     []string{"Requires heap profiling to confirm code leak."},
	}

	b := recommendation.NewBuilder(config.ModeReadOnly, 85.0)
	rec, err := b.Build(context.Background(), inv, leak, nil)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if err := rec.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}

	if !strings.Contains(rec.WhatHappened, "cache-svc") || !strings.Contains(rec.MemoryConsumed, "private_bytes") {
		t.Fatalf("missing core explanation details: what=%q mem=%q", rec.WhatHappened, rec.MemoryConsumed)
	}
	if !strings.Contains(rec.BaselineComparison, "historical median") {
		t.Fatalf("expected baseline comparison, got %q", rec.BaselineComparison)
	}

	var sawFact, sawHypothesis bool
	for _, ev := range rec.SupportingEvidence {
		if strings.HasPrefix(ev, "[Fact/") {
			sawFact = true
		}
		if strings.HasPrefix(ev, "[Hypothesis ") {
			sawHypothesis = true
		}
	}
	if !sawFact || !sawHypothesis {
		t.Fatalf("expected explicit [Fact/...] and [Hypothesis ...] separation: %v", rec.SupportingEvidence)
	}

	// Read-only actions must come first; restart advisory must require approval.
	if !rec.SuggestedActions[0].ReadOnlySafe || rec.SuggestedActions[0].RequiresApproval {
		t.Fatalf("expected first suggested action to be read-only safe, got %+v", rec.SuggestedActions[0])
	}
	var foundApprovalAction bool
	for _, a := range rec.SuggestedActions {
		if a.RequiresApproval {
			foundApprovalAction = true
			if a.ReadOnlySafe {
				t.Fatalf("approval-required action cannot be marked ReadOnlySafe: %+v", a)
			}
		}
	}
	if !foundApprovalAction {
		t.Fatalf("expected restart advisory requiring approval on strong sustained growth")
	}
}

func TestRecommendationBuilderInsufficientBaselineOmitsRestart(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	id := metrics.ProcessIdentity{PID: 402, Name: "batch", StartTime: t0.Add(-5 * time.Minute), AppKey: "batch"}

	inv := investigation.Report{
		IncidentID:       "inc-402-1",
		CreatedAt:        t0,
		CurrentBytes:     120 * mib,
		InsufficientData: true,
		Signal: detection.Signal{
			Process:         id,
			MetricKind:      metrics.MetricRSS,
			CurrentBytes:    120 * mib,
			ConsecutiveHits: 3,
			Confidence:      0.5,
			Classification:  detection.ClassTemporarySpike,
		},
	}
	leak := analyzer.LeakAssessment{
		Process: id,
		Verdict: analyzer.VerdictInsufficientEvidence,
	}

	b := recommendation.NewBuilder(config.ModeReadOnly, 85.0)
	rec, err := b.Build(context.Background(), inv, leak, nil)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if !strings.Contains(rec.BaselineComparison, "insufficient") {
		t.Fatalf("expected explicit insufficient baseline note, got %q", rec.BaselineComparison)
	}
	for _, a := range rec.SuggestedActions {
		if !a.ReadOnlySafe {
			t.Fatalf("expected only read-only actions when evidence is insufficient, got %+v", a)
		}
	}
}
