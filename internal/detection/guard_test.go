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

type stubDetector struct {
	signals []detection.Signal
}

func (s *stubDetector) Evaluate(_ context.Context, _ metrics.MetricSnapshot) ([]detection.Signal, error) {
	out := make([]detection.Signal, len(s.signals))
	copy(out, s.signals)
	return out, nil
}

func (s *stubDetector) ResetProcess(_ metrics.ProcessIdentity) {}

func TestFalsePositiveGuardStartupGraceAndOrphanRecovery(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	procStart := t0.Add(-30 * time.Second) // Younger than 2m StartupGraceDuration

	detCfg := testDetectionConfig()
	inner := detection.NewStatisticalDetector(detCfg, detection.Options{})
	guardCfg := detection.DefaultGuardConfig(detCfg)
	guardCfg.StartupGraceDuration = 2 * time.Minute
	guard := detection.NewFalsePositiveGuard(inner, guardCfg)

	ctx := context.Background()
	// Startup ramp: 40 -> 40 -> 40 -> 40 -> 140 -> 140 -> 140 -> 40 -> 40 -> 40
	series := []uint64{
		40 * mib, 40 * mib, 40 * mib, 40 * mib,
		140 * mib, 140 * mib, 140 * mib,
		40 * mib, 40 * mib, 40 * mib,
	}
	for i, b := range series {
		sigs, err := guard.Evaluate(ctx, makeSnapshot(t0.Add(time.Duration(i)*5*time.Second), 8001, "java-app", procStart, b, 50.0))
		if err != nil {
			t.Fatalf("Evaluate %d: %v", i, err)
		}
		if len(sigs) != 0 {
			t.Fatalf("expected startup ramp & orphan recovery to be suppressed, got %+v", sigs)
		}
	}

	stats := guard.Stats()
	if stats.StartupGraceSuppressed == 0 || stats.OrphanRecoverySuppressed == 0 {
		t.Fatalf("expected both startup suppression and orphan recovery suppression counters > 0, got %+v", stats)
	}
}

func TestFalsePositiveGuardAllowsCriticalPressureOverrideDuringStartup(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC)
	procStart := t0.Add(-20 * time.Second)

	detCfg := testDetectionConfig()
	inner := detection.NewStatisticalDetector(detCfg, detection.Options{})
	guard := detection.NewFalsePositiveGuard(inner, detection.DefaultGuardConfig(detCfg))

	ctx := context.Background()
	series := []uint64{40 * mib, 40 * mib, 40 * mib, 40 * mib, 200 * mib, 200 * mib, 200 * mib}
	var emitted []detection.Signal
	for i, b := range series {
		// System memory pressure is critical (92% >= 85% threshold) -> must NOT silence real pressure!
		sigs, err := guard.Evaluate(ctx, makeSnapshot(t0.Add(time.Duration(i)*10*time.Second), 8002, "runaway", procStart, b, 92.0))
		if err != nil {
			t.Fatalf("Evaluate %d: %v", i, err)
		}
		emitted = append(emitted, sigs...)
	}
	if len(emitted) == 0 {
		t.Fatalf("expected critical system pressure override to catch young runaway process")
	}
}

func TestFalsePositiveGuardSawtoothAndHighStaticBaselineSuppression(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	procStart := t0.Add(-time.Hour)
	ctx := context.Background()

	// 1. Confident baseline tolerates high static usage within P99.
	stub := &stubDetector{
		signals: []detection.Signal{
			{
				Process:        metrics.ProcessIdentity{PID: 8003, Name: "postgres", StartTime: procStart, AppKey: "postgres"},
				MetricKind:     metrics.MetricRSS,
				CurrentBytes:   2000 * mib,
				Confidence:     0.8,
				Classification: detection.ClassSustainedHighUsage,
				Baseline: &baseline.Baseline{
					AppKey:     "postgres",
					P99Bytes:   2048 * mib,
					Confidence: baseline.ConfidenceHigh,
				},
			},
		},
	}
	guard := detection.NewFalsePositiveGuard(stub, detection.DefaultGuardConfig(config.DefaultConfig().Detection))
	sigs, err := guard.Evaluate(ctx, makeSnapshot(t0, 8003, "postgres", procStart, 2000*mib, 50.0))
	if err != nil || len(sigs) != 0 {
		t.Fatalf("expected high static memory within confident P99 to be suppressed, got %+v err=%v", sigs, err)
	}

	// 2. GC sawtooth cycles (drop >=15% twice) must suppress leak/growth claims.
	sawtoothStub := &stubDetector{}
	guard2 := detection.NewFalsePositiveGuard(sawtoothStub, detection.DefaultGuardConfig(config.DefaultConfig().Detection))
	vals := []uint64{200 * mib, 150 * mib, 220 * mib, 160 * mib, 240 * mib}
	for i, v := range vals {
		if i == len(vals)-1 {
			sawtoothStub.signals = []detection.Signal{
				{
					Process:        metrics.ProcessIdentity{PID: 8004, Name: "gc-worker", StartTime: procStart, AppKey: "gc-worker"},
					MetricKind:     metrics.MetricRSS,
					CurrentBytes:   v,
					Confidence:     0.8,
					Classification: detection.ClassContinuousGrowth,
				},
			}
		}
		out, err := guard2.Evaluate(ctx, makeSnapshot(t0.Add(time.Duration(i)*time.Minute), 8004, "gc-worker", procStart, v, 50.0))
		if err != nil {
			t.Fatalf("Evaluate sawtooth %d: %v", i, err)
		}
		if len(out) != 0 {
			t.Fatalf("expected sawtooth GC cycle to suppress growth claim, got %+v", out)
		}
	}
	if guard2.Stats().SawtoothDampened != 1 {
		t.Fatalf("expected SawtoothDampened=1, got %+v", guard2.Stats())
	}
}

func TestFalsePositiveGuardDemotesPrematureLeakButCatchesSustainedLeak(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	procStart := t0.Add(-2 * time.Hour)
	ctx := context.Background()

	detCfg := testDetectionConfig()
	guardCfg := detection.DefaultGuardConfig(detCfg)
	guardCfg.MinObservationDurationForLeak = 5 * time.Minute
	inner := detection.NewStatisticalDetector(detCfg, detection.Options{
		MinLeakObservation: guardCfg.MinObservationDurationForLeak,
		BaselineLookup: func(_ context.Context, appKey string, _ metrics.MemoryMetricKind, _ time.Time) (baseline.Baseline, error) {
			return baseline.Baseline{
				AppKey:          appKey,
				MetricKind:      metrics.MetricRSS,
				SampleCount:     300,
				MedianBytes:     100 * mib,
				P95Bytes:        115 * mib,
				P99Bytes:        120 * mib,
				MeanBytes:       float64(102 * mib),
				StdDevBytes:     float64(5 * mib),
				ConfidenceScore: 0.90,
				Confidence:      baseline.ConfidenceHigh,
			}, nil
		},
	})
	guard := detection.NewFalsePositiveGuard(inner, guardCfg)

	// Feed monotonic growth over 8 minutes (30s intervals = 16 ticks, +4 MiB/tick).
	var sawContinuous, sawLeak bool
	for i := 0; i < 16; i++ {
		ts := t0.Add(time.Duration(i) * 30 * time.Second)
		val := (100 + uint64(i)*4) * mib
		sigs, err := guard.Evaluate(ctx, makeSnapshot(ts, 8005, "leaky-daemon", procStart, val, 55.0))
		if err != nil {
			t.Fatalf("Evaluate %d: %v", i, err)
		}
		for _, s := range sigs {
			if s.Classification == detection.ClassContinuousGrowth {
				sawContinuous = true
			}
			if s.Classification == detection.ClassPotentialLeak {
				if ts.Sub(t0) < 5*time.Minute {
					t.Fatalf("leak emitted before MinObservationDurationForLeak at %v", ts.Sub(t0))
				}
				sawLeak = true
			}
		}
	}
	if !sawContinuous || !sawLeak {
		t.Fatalf("expected early demotion/continuous_growth and eventual potential_memory_leak after 5m (continuous=%v leak=%v)", sawContinuous, sawLeak)
	}

	// Verify defense-in-depth demotion inside FalsePositiveGuard itself when inner emits premature leak.
	prematureStub := &stubDetector{
		signals: []detection.Signal{
			{
				Process:        metrics.ProcessIdentity{PID: 8006, Name: "fast-ramp", StartTime: procStart, AppKey: "fast-ramp"},
				MetricKind:     metrics.MetricRSS,
				CurrentBytes:   300 * mib,
				Confidence:     0.85,
				Classification: detection.ClassPotentialLeak,
			},
		},
	}
	guardDirect := detection.NewFalsePositiveGuard(prematureStub, guardCfg)
	out, err := guardDirect.Evaluate(ctx, makeSnapshot(t0, 8006, "fast-ramp", procStart, 300*mib, 50.0))
	if err != nil || len(out) != 1 {
		t.Fatalf("expected demoted continuous_growth signal, got %+v err=%v", out, err)
	}
	if out[0].Classification != detection.ClassContinuousGrowth || guardDirect.Stats().LeakDemotedInsufficient != 1 {
		t.Fatalf("expected premature leak demotion, sig=%+v stats=%+v", out[0], guardDirect.Stats())
	}
}
