package prediction_test

import (
	"context"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/prediction"
)

const mib = uint64(1024 * 1024)

func TestTrendPredictorInsufficientHistoryReturnsUncertain(t *testing.T) {
	ctx := context.Background()
	p := prediction.NewTrendPredictor(prediction.DefaultConfig())
	t0 := time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC)
	id := metrics.ProcessIdentity{PID: 301, Name: "app", StartTime: t0.Add(-time.Hour), AppKey: "app"}

	// Only 2 samples -> insufficient history, must report RiskUncertain.
	for i := 0; i < 2; i++ {
		_ = p.ObserveSnapshot(ctx, metrics.MetricSnapshot{
			CollectedAt: t0.Add(time.Duration(i) * 30 * time.Second),
			System: metrics.SystemResourceMetrics{
				Memory: metrics.SystemMemoryMetrics{TotalRAMBytes: 1024 * mib, MemoryPressurePercent: 50.0},
			},
			Processes: []metrics.ProcessMetrics{
				{Identity: id, Memory: metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(100 * mib), PrimaryKind: metrics.MetricRSS}, SampledAt: t0.Add(time.Duration(i) * 30 * time.Second)},
			},
		})
	}

	pred, err := p.PredictProcess(ctx, id, 10*time.Minute)
	if err != nil {
		t.Fatalf("PredictProcess: %v", err)
	}
	if !pred.InsufficientHistory || pred.PressureRisk != prediction.RiskUncertain {
		t.Fatalf("expected InsufficientHistory & RiskUncertain, got %+v", pred)
	}

	sysRisk, _, err := p.PredictSystemPressure(ctx, 10*time.Minute)
	if err != nil || sysRisk != prediction.RiskUncertain {
		t.Fatalf("expected system RiskUncertain, got %s err=%v", sysRisk, err)
	}
}

func TestTrendPredictorForecastsGrowthRiskAndTracksError(t *testing.T) {
	ctx := context.Background()
	p := prediction.NewTrendPredictor(prediction.DefaultConfig())
	t0 := time.Date(2026, 12, 15, 19, 0, 0, 0, time.UTC)
	id := metrics.ProcessIdentity{PID: 302, Name: "leaky", StartTime: t0.Add(-time.Hour), AppKey: "leaky"}

	// Feed 10 steady rising samples (+20 MiB/min) on a 1024 MiB host -> projected > 50% RAM -> RiskHigh!
	for i := 0; i < 10; i++ {
		ts := t0.Add(time.Duration(i) * 30 * time.Second)
		procBytes := (100 + uint64(i)*10) * mib
		pressure := 45.0 + float64(i)*3.5
		if err := p.ObserveSnapshot(ctx, metrics.MetricSnapshot{
			CollectedAt: ts,
			System: metrics.SystemResourceMetrics{
				Memory: metrics.SystemMemoryMetrics{TotalRAMBytes: 1024 * mib, MemoryPressurePercent: pressure},
			},
			Processes: []metrics.ProcessMetrics{
				{Identity: id, Memory: metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(procBytes), PrimaryKind: metrics.MetricRSS}, SampledAt: ts},
			},
		}); err != nil {
			t.Fatalf("ObserveSnapshot %d: %v", i, err)
		}
	}

	predMod, err := p.PredictProcess(ctx, id, 15*time.Minute)
	if err != nil {
		t.Fatalf("PredictProcess 15m: %v", err)
	}
	if predMod.InsufficientHistory || predMod.PressureRisk != prediction.RiskModerate {
		t.Fatalf("expected moderate-risk forecast at 15m (~490/1024 MiB), got %+v", predMod)
	}

	pred, err := p.PredictProcess(ctx, id, 20*time.Minute)
	if err != nil {
		t.Fatalf("PredictProcess 20m: %v", err)
	}
	if pred.InsufficientHistory || pred.PressureRisk != prediction.RiskHigh {
		t.Fatalf("expected confident high-risk forecast at 20m, got %+v", pred)
	}
	if pred.LowerBoundBytes > pred.PredictedBytes || pred.UpperBoundBytes < pred.PredictedBytes {
		t.Fatalf("invalid prediction bounds: %+v", pred)
	}

	sysRisk, conf, err := p.PredictSystemPressure(ctx, 10*time.Minute)
	if err != nil || sysRisk != prediction.RiskHigh || conf < 0.6 {
		t.Fatalf("expected high system pressure risk, got risk=%s conf=%v err=%v", sysRisk, conf, err)
	}

	errRec, err := p.RecordOutcome(ctx, pred, pred.PredictedBytes+10*mib)
	if err != nil || errRec.AbsErrorBytes != 10*mib {
		t.Fatalf("unexpected ErrorRecord: %+v err=%v", errRec, err)
	}
	if stats := p.Stats(); stats.EvaluatedCount != 1 || stats.MeanAbsErrorBytes != 10*mib {
		t.Fatalf("unexpected ErrorStats: %+v", stats)
	}
}
