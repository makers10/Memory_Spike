package analyzer_test

import (
	"context"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/analyzer"
	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/investigation"
	"github.com/memory-spike/memguard/internal/metrics"
)

const mib = uint64(1024 * 1024)

func makeHistory(id metrics.ProcessIdentity, t0 time.Time, step time.Duration, values []uint64) []metrics.ProcessMetrics {
	out := make([]metrics.ProcessMetrics, 0, len(values))
	for i, v := range values {
		out = append(out, metrics.ProcessMetrics{
			Identity:  id,
			Memory:    metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(v), PrimaryKind: metrics.MetricRSS},
			SampledAt: t0.Add(time.Duration(i) * step),
		})
	}
	return out
}

func TestTrendLeakAnalyzerVerdicts(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	id := metrics.ProcessIdentity{PID: 901, Name: "svc", StartTime: t0.Add(-time.Hour), AppKey: "svc"}
	la := analyzer.NewTrendLeakAnalyzer(analyzer.DefaultConfig())

	// 1. Insufficient evidence (< 6 samples or < 5m).
	repShort := investigation.Report{
		CreatedAt:    t0.Add(2 * time.Minute),
		CurrentBytes: 120 * mib,
		Signal:       detection.Signal{Process: id, MetricKind: metrics.MetricRSS, CurrentBytes: 120 * mib},
	}
	resShort, err := la.Analyze(ctx, repShort, makeHistory(id, t0, 30*time.Second, []uint64{100 * mib, 110 * mib, 115 * mib}))
	if err != nil || resShort.Verdict != analyzer.VerdictInsufficientEvidence {
		t.Fatalf("expected insufficient_evidence, got %+v err=%v", resShort, err)
	}

	// 2. High flat plateau -> no_evidence_detected (NOT a leak!).
	flatVals := []uint64{200 * mib, 201 * mib, 199 * mib, 200 * mib, 200 * mib, 201 * mib, 199 * mib, 200 * mib}
	repFlat := investigation.Report{
		CreatedAt:    t0.Add(7 * time.Minute),
		CurrentBytes: 200 * mib,
		Signal:       detection.Signal{Process: id, MetricKind: metrics.MetricRSS, CurrentBytes: 200 * mib},
	}
	resFlat, err := la.Analyze(ctx, repFlat, makeHistory(id, t0, time.Minute, flatVals))
	if err != nil || resFlat.Verdict != analyzer.VerdictNoEvidence {
		t.Fatalf("expected no_evidence_detected on flat plateau, got %+v err=%v", resFlat, err)
	}

	// 3. Moderate growth over 7m (< 15m strong span) -> possible_memory_leak.
	modVals := []uint64{100 * mib, 103 * mib, 105 * mib, 108 * mib, 107 * mib, 112 * mib, 115 * mib, 118 * mib}
	repMod := investigation.Report{
		CreatedAt:    t0.Add(7 * time.Minute),
		CurrentBytes: 118 * mib,
		Signal:       detection.Signal{Process: id, MetricKind: metrics.MetricRSS, CurrentBytes: 118 * mib},
	}
	resMod, err := la.Analyze(ctx, repMod, makeHistory(id, t0, time.Minute, modVals))
	if err != nil || resMod.Verdict != analyzer.VerdictPossibleLeak {
		t.Fatalf("expected possible_memory_leak, got %+v err=%v", resMod, err)
	}

	// 4. Strong sustained monotonic growth over 20m exceeding high-confidence baseline -> strong_evidence_of_sustained_memory_growth.
	strongVals := make([]uint64, 20)
	for i := range strongVals {
		strongVals[i] = (100 + uint64(i)*3) * mib
	}
	repStrong := investigation.Report{
		CreatedAt:    t0.Add(19 * time.Minute),
		CurrentBytes: strongVals[len(strongVals)-1],
		Signal:       detection.Signal{Process: id, MetricKind: metrics.MetricRSS, CurrentBytes: strongVals[len(strongVals)-1]},
		Baseline: &baseline.Baseline{
			AppKey:      "svc",
			MetricKind:  metrics.MetricRSS,
			SampleCount: 300,
			MedianBytes: 100 * mib,
			P95Bytes:    115 * mib,
			MeanBytes:   100 * float64(mib),
			StdDevBytes: 5 * float64(mib),
			Confidence:  baseline.ConfidenceHigh,
		},
	}
	resStrong, err := la.Analyze(ctx, repStrong, makeHistory(id, t0, time.Minute, strongVals))
	if err != nil || resStrong.Verdict != analyzer.VerdictStrongSustainedGrowth {
		t.Fatalf("expected strong_evidence_of_sustained_memory_growth, got %+v err=%v", resStrong, err)
	}
	if len(resStrong.Limitations) == 0 {
		t.Fatalf("expected explicit OS-metric limitation notice")
	}
}
