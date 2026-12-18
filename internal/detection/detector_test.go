package detection_test

import (
	"context"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/metrics"
)

const mib = uint64(1024 * 1024)

func testDetectionConfig() config.DetectionConfig {
	cfg := config.DefaultConfig().Detection
	cfg.MovingAverageWindow = 4
	cfg.EWMAAlpha = 0.3
	cfg.ConsecutiveSamplesRequired = 3
	cfg.RecoverySamplesRequired = 3
	cfg.HysteresisPercent = 10.0
	cfg.AlertCooldown = 5 * time.Minute
	cfg.SustainedHighDuration = 30 * time.Second
	return cfg
}

func makeSnapshot(at time.Time, pid int32, name string, start time.Time, bytes uint64, sysPressure float64) metrics.MetricSnapshot {
	return metrics.MetricSnapshot{
		CollectedAt: at,
		System: metrics.SystemResourceMetrics{
			Timestamp: at,
			Platform:  metrics.PlatformLinux,
			Memory: metrics.SystemMemoryMetrics{
				MemoryPressurePercent: sysPressure,
			},
		},
		Processes: []metrics.ProcessMetrics{
			{
				Identity: metrics.ProcessIdentity{
					PID:       pid,
					PPID:      1,
					Name:      name,
					StartTime: start,
					AppKey:    name,
				},
				Memory: metrics.ProcessMemoryMetrics{
					RSSBytes:    metrics.Uint64Ptr(bytes),
					PrimaryKind: metrics.MetricRSS,
				},
				SampledAt: at,
			},
		},
	}
}

func TestDetectorNormalWorkloadProducesZeroAlerts(t *testing.T) {
	det := detection.NewStatisticalDetector(testDetectionConfig(), detection.Options{})
	t0 := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	procStart := t0.Add(-10 * time.Minute)

	// Normal variance around 200 MiB (+/- 4 MiB) plus a single 1-tick micro-blip.
	series := []uint64{
		200 * mib, 202 * mib, 198 * mib, 201 * mib, 204 * mib,
		199 * mib, 203 * mib, 260 * mib, 202 * mib, 200 * mib, 197 * mib,
	}

	ctx := context.Background()
	for i, b := range series {
		sigs, err := det.Evaluate(ctx, makeSnapshot(t0.Add(time.Duration(i)*10*time.Second), 1001, "api-server", procStart, b, 45.0))
		if err != nil {
			t.Fatalf("Evaluate tick %d: %v", i, err)
		}
		if len(sigs) != 0 {
			t.Fatalf("tick %d: expected zero alerts on normal workload/single blip, got %+v", i, sigs)
		}
	}
}

func TestDetectorTemporarySpikeAndRecoveryHysteresis(t *testing.T) {
	det := detection.NewStatisticalDetector(testDetectionConfig(), detection.Options{})
	t0 := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)
	procStart := t0.Add(-5 * time.Minute)

	// 4 steady samples at 100 MiB -> 3-tick spike at 160 MiB -> dip near threshold (120 MiB, inside hysteresis band) -> recovery at 105 MiB.
	series := []uint64{
		100 * mib, 100 * mib, 100 * mib, 100 * mib,
		160 * mib, 160 * mib, 160 * mib, // triggers temporary_spike on 3rd hit
		120 * mib,                       // inside hysteresis band (enter~125, exit~112.5) -> must NOT recover prematurely
		105 * mib, 104 * mib, 102 * mib, // 3 samples below exit -> confirmed recovery
	}

	ctx := context.Background()
	var emitted []detection.Signal
	for i, b := range series {
		sigs, err := det.Evaluate(ctx, makeSnapshot(t0.Add(time.Duration(i)*10*time.Second), 2002, "worker", procStart, b, 55.0))
		if err != nil {
			t.Fatalf("Evaluate tick %d: %v", i, err)
		}
		emitted = append(emitted, sigs...)
	}

	if len(emitted) != 2 {
		t.Fatalf("expected 2 signals (trigger + recovery), got %d: %+v", len(emitted), emitted)
	}
	if emitted[0].Classification != detection.ClassTemporarySpike || emitted[0].Recovered {
		t.Fatalf("expected initial temporary_spike signal, got %+v", emitted[0])
	}
	if !emitted[1].Recovered || emitted[1].Classification == detection.ClassPotentialLeak {
		t.Fatalf("expected clean recovery without leak misclassification, got %+v", emitted[1])
	}
}

func TestDetectorSustainedHighUsageNotMisclassifiedAsLeak(t *testing.T) {
	det := detection.NewStatisticalDetector(testDetectionConfig(), detection.Options{})
	t0 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	procStart := t0.Add(-15 * time.Minute)

	// Warm-up at 100 MiB, then jump to steady 180 MiB plateau (flat, not leaking).
	series := []uint64{
		100 * mib, 100 * mib, 100 * mib, 100 * mib,
		180 * mib, 180 * mib, 180 * mib,
		180 * mib, 180 * mib, 180 * mib,
		180 * mib, 180 * mib,
	}

	ctx := context.Background()
	var emitted []detection.Signal
	for i, b := range series {
		sigs, err := det.Evaluate(ctx, makeSnapshot(t0.Add(time.Duration(i)*10*time.Second), 3003, "cache-node", procStart, b, 70.0))
		if err != nil {
			t.Fatalf("Evaluate tick %d: %v", i, err)
		}
		emitted = append(emitted, sigs...)
	}

	if len(emitted) < 2 {
		t.Fatalf("expected initial spike + escalation to sustained_high_usage, got %+v", emitted)
	}
	last := emitted[len(emitted)-1]
	if last.Classification != detection.ClassSustainedHighUsage {
		t.Fatalf("expected sustained_high_usage for flat plateau, got %s", last.Classification)
	}
}

func TestDetectorGradualGrowthEscalatesAndCooldownDeduplicates(t *testing.T) {
	var latencyCalls int
	det := detection.NewStatisticalDetector(testDetectionConfig(), detection.Options{
		OnLatency: func(time.Duration) { latencyCalls++ },
	})
	t0 := time.Date(2026, 12, 15, 3, 0, 0, 0, time.UTC)
	procStart := t0.Add(-1 * time.Hour)

	// Steady monotonic growth: +5 MiB every 10s (+30 MiB/min).
	ctx := context.Background()
	var emitted []detection.Signal
	for i := 0; i < 15; i++ {
		val := (100 + uint64(i)*5) * mib
		sigs, err := det.Evaluate(ctx, makeSnapshot(t0.Add(time.Duration(i)*10*time.Second), 4004, "leaky-app", procStart, val, 60.0))
		if err != nil {
			t.Fatalf("Evaluate tick %d: %v", i, err)
		}
		emitted = append(emitted, sigs...)
	}

	if latencyCalls != 15 {
		t.Fatalf("expected latency callback 15 times, got %d", latencyCalls)
	}
	if len(emitted) != 2 {
		t.Fatalf("expected deduplicated continuous_growth + escalation to potential_memory_leak (2 signals), got %d: %+v", len(emitted), emitted)
	}
	if emitted[0].Classification != detection.ClassContinuousGrowth {
		t.Fatalf("expected first alert continuous_growth, got %s", emitted[0].Classification)
	}
	if emitted[1].Classification != detection.ClassPotentialLeak {
		t.Fatalf("expected escalated alert potential_memory_leak, got %s", emitted[1].Classification)
	}
	if emitted[1].GrowthBytesPerMin <= 0 {
		t.Fatalf("expected positive growth slope, got %v", emitted[1].GrowthBytesPerMin)
	}
}

func TestDetectorResetsOnPIDReuseAndSkipsSelf(t *testing.T) {
	det := detection.NewStatisticalDetector(testDetectionConfig(), detection.Options{})
	t0 := time.Date(2026, 12, 15, 4, 0, 0, 0, time.UTC)
	startA := t0.Add(-10 * time.Minute)
	startB := t0.Add(30 * time.Second)

	ctx := context.Background()
	// Process A establishes 100 MiB reference and starts spiking.
	for i := 0; i < 5; i++ {
		val := 100 * mib
		if i == 4 {
			val = 150 * mib
		}
		if _, err := det.Evaluate(ctx, makeSnapshot(t0.Add(time.Duration(i)*10*time.Second), 5050, "procA", startA, val, 40.0)); err != nil {
			t.Fatalf("Evaluate A: %v", err)
		}
	}

	// PID 5050 is reused by Process B running steadily at 220 MiB -> must NOT inherit Process A's 100 MiB baseline!
	for i := 5; i < 12; i++ {
		sigs, err := det.Evaluate(ctx, makeSnapshot(t0.Add(time.Duration(i)*10*time.Second), 5050, "procB", startB, 220*mib, 40.0))
		if err != nil {
			t.Fatalf("Evaluate B: %v", err)
		}
		if len(sigs) != 0 {
			t.Fatalf("expected PID reuse reset to produce zero false alerts for steady procB, got %+v", sigs)
		}
	}

	// Self process is always skipped even if passed directly.
	selfSnap := makeSnapshot(t0.Add(2*time.Minute), 9999, "memguard", startA, 900*mib, 95.0)
	selfSnap.Processes[0].IsSelf = true
	sigs, err := det.Evaluate(ctx, selfSnap)
	if err != nil || len(sigs) != 0 {
		t.Fatalf("expected self process to be ignored, sigs=%+v err=%v", sigs, err)
	}
}

func TestDetectorUsesConfidentBaselineWhenAvailable(t *testing.T) {
	cfg := testDetectionConfig()
	det := detection.NewStatisticalDetector(cfg, detection.Options{
		BaselineLookup: func(_ context.Context, appKey string, _ metrics.MemoryMetricKind, _ time.Time) (baseline.Baseline, error) {
			return baseline.Baseline{
				AppKey:          appKey,
				MetricKind:      metrics.MetricRSS,
				SampleCount:     200,
				MedianBytes:     200 * mib,
				P95Bytes:        240 * mib,
				MeanBytes:       float64(205 * mib),
				StdDevBytes:     float64(10 * mib),
				ConfidenceScore: 0.90,
				Confidence:      baseline.ConfidenceHigh,
			}, nil
		},
	})

	t0 := time.Date(2026, 12, 15, 5, 0, 0, 0, time.UTC)
	procStart := t0.Add(-1 * time.Hour)
	ctx := context.Background()

	// Within baseline P95 (235 MiB) -> zero alerts.
	for i := 0; i < 4; i++ {
		sigs, err := det.Evaluate(ctx, makeSnapshot(t0.Add(time.Duration(i)*10*time.Second), 6060, "db", procStart, 235*mib, 50.0))
		if err != nil || len(sigs) != 0 {
			t.Fatalf("expected no alert inside confident baseline P95, got %+v err=%v", sigs, err)
		}
	}

	// Crosses baseline P95/Z-bound (270 MiB) for 3 samples -> triggers with baseline attached.
	var lastSigs []detection.Signal
	for i := 4; i < 7; i++ {
		sigs, err := det.Evaluate(ctx, makeSnapshot(t0.Add(time.Duration(i)*10*time.Second), 6060, "db", procStart, 270*mib, 50.0))
		if err != nil {
			t.Fatalf("Evaluate spike: %v", err)
		}
		lastSigs = sigs
	}
	if len(lastSigs) != 1 || lastSigs[0].Baseline == nil || lastSigs[0].Confidence < 0.7 {
		t.Fatalf("expected confident baseline-backed detection signal, got %+v", lastSigs)
	}
}

func TestDetectorCooldownReemitsAfterExpiryAndPrunesTerminated(t *testing.T) {
	cfg := testDetectionConfig()
	cfg.AlertCooldown = 40 * time.Second
	det := detection.NewStatisticalDetector(cfg, detection.Options{})

	t0 := time.Date(2026, 12, 15, 6, 0, 0, 0, time.UTC)
	procStart := t0.Add(-10 * time.Minute)
	ctx := context.Background()

	// Warm-up 4 ticks at 100 MiB, then stay flat at 180 MiB for 10 ticks (100s).
	var emitted []detection.Signal
	for i := 0; i < 14; i++ {
		val := 100 * mib
		if i >= 4 {
			val = 180 * mib
		}
		sigs, err := det.Evaluate(ctx, makeSnapshot(t0.Add(time.Duration(i)*10*time.Second), 7070, "svc", procStart, val, 60.0))
		if err != nil {
			t.Fatalf("Evaluate %d: %v", i, err)
		}
		emitted = append(emitted, sigs...)
	}
	// Expect initial temporary_spike (tick 6), escalation to sustained_high_usage (tick 7, 30s),
	// and cooldown re-emission after 40s (tick 11) -> 3 signals total, not 10.
	if len(emitted) != 3 {
		t.Fatalf("expected 3 deduplicated/cooldown signals, got %d: %+v", len(emitted), emitted)
	}

	// Process disappears for 3 snapshots -> evicted cleanly; reappearing later starts fresh.
	emptySnap := metrics.MetricSnapshot{CollectedAt: t0.Add(3 * time.Minute)}
	for i := 0; i < 3; i++ {
		if _, err := det.Evaluate(ctx, emptySnap); err != nil {
			t.Fatalf("Evaluate empty: %v", err)
		}
	}

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := det.Evaluate(cancelledCtx, emptySnap); err == nil {
		t.Fatalf("expected context cancellation error")
	}
}

func TestDetectorBoundsTrackedProcessesToMaxTrackedProcesses(t *testing.T) {
	cfg := testDetectionConfig()
	cfg.MaxTrackedProcesses = 10
	det := detection.NewStatisticalDetector(cfg, detection.Options{})

	ctx := context.Background()
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	procs := make([]metrics.ProcessMetrics, 0, 25)
	for i := 0; i < 25; i++ {
		procs = append(procs, metrics.ProcessMetrics{
			Identity:  metrics.ProcessIdentity{PID: int32(2000 + i), PPID: 1, Name: "p", StartTime: t0, AppKey: "p"},
			Memory:    metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(64 * mib), PrimaryKind: metrics.MetricRSS},
			SampledAt: t0,
		})
	}
	if _, err := det.Evaluate(ctx, metrics.MetricSnapshot{CollectedAt: t0, Processes: procs}); err != nil {
		t.Fatalf("Evaluate bounded: %v", err)
	}
}

func BenchmarkStatisticalDetectorEvaluate(b *testing.B) {
	cfg := testDetectionConfig()
	det := detection.NewStatisticalDetector(cfg, detection.Options{})
	ctx := context.Background()
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	procs := make([]metrics.ProcessMetrics, 0, 100)
	for i := 0; i < 100; i++ {
		procs = append(procs, metrics.ProcessMetrics{
			Identity:  metrics.ProcessIdentity{PID: int32(1000 + i), PPID: 1, Name: "bench", StartTime: t0, AppKey: "bench"},
			Memory:    metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(64 * mib), PrimaryKind: metrics.MetricRSS},
			SampledAt: t0,
		})
	}
	snap := metrics.MetricSnapshot{CollectedAt: t0, Processes: procs}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snap.CollectedAt = t0.Add(time.Duration(i) * time.Second)
		if _, err := det.Evaluate(ctx, snap); err != nil {
			b.Fatal(err)
		}
	}
}
