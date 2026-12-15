package investigation_test

import (
	"context"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/investigation"
	"github.com/memory-spike/memguard/internal/metrics"
)

const mib = uint64(1024 * 1024)

func TestEvidenceInvestigatorCollectsFactsLineageAndBoundedHypotheses(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	procStart := t0.Add(-45 * time.Minute)
	targetID := metrics.ProcessIdentity{
		PID:       501,
		PPID:      100,
		Name:      "worker.exe",
		StartTime: procStart,
		AppKey:    "worker.exe",
	}

	inv := investigation.NewEvidenceInvestigator(investigation.Options{
		HistoryLookup: func(_ context.Context, _ string, _ time.Time, _ int) ([]metrics.ProcessMetrics, error) {
			return []metrics.ProcessMetrics{
				{
					Identity:  targetID,
					Memory:    metrics.ProcessMemoryMetrics{PrivateBytes: metrics.Uint64Ptr(180 * mib), PrimaryKind: metrics.MetricPrivateBytes},
					SampledAt: t0.Add(-1 * time.Minute),
				},
				// Reused/different StartTime on same PID must be ignored!
				{
					Identity:  metrics.ProcessIdentity{PID: 501, PPID: 1, Name: "other.exe", StartTime: t0, AppKey: "worker.exe"},
					Memory:    metrics.ProcessMemoryMetrics{PrivateBytes: metrics.Uint64Ptr(10 * mib), PrimaryKind: metrics.MetricPrivateBytes},
					SampledAt: t0.Add(-30 * time.Second),
				},
			}, nil
		},
	})

	sig := detection.Signal{
		Process:           targetID,
		MetricKind:        metrics.MetricPrivateBytes,
		CurrentBytes:      260 * mib,
		GrowthBytesPerMin: float64(20 * mib),
		ConsecutiveHits:   5,
		Confidence:        0.82,
		Classification:    detection.ClassContinuousGrowth,
		DetectedAt:        t0,
		Baseline: &baseline.Baseline{
			AppKey:      "worker.exe",
			MetricKind:  metrics.MetricPrivateBytes,
			SampleCount: 150,
			MedianBytes: 120 * mib,
			P95Bytes:    150 * mib,
			Confidence:  baseline.ConfidenceHigh,
		},
	}

	snap := metrics.MetricSnapshot{
		CollectedAt: t0,
		System: metrics.SystemResourceMetrics{
			Platform: metrics.PlatformWindows,
			Memory: metrics.SystemMemoryMetrics{
				TotalRAMBytes:         8192 * mib,
				AvailableRAMBytes:     1024 * mib,
				SwapTotalBytes:        4096 * mib,
				SwapUsedBytes:         512 * mib,
				MemoryPressurePercent: 87.5,
			},
		},
		Processes: []metrics.ProcessMetrics{
			{
				Identity: metrics.ProcessIdentity{PID: 100, Name: "supervisor.exe", StartTime: procStart.Add(-time.Hour)},
				Memory:   metrics.ProcessMemoryMetrics{PrivateBytes: metrics.Uint64Ptr(30 * mib), PrimaryKind: metrics.MetricPrivateBytes},
			},
			{
				Identity:   targetID,
				CPUPercent: 42.0,
				Memory: metrics.ProcessMemoryMetrics{
					WorkingSetBytes: metrics.Uint64Ptr(300 * mib),
					PrivateBytes:    metrics.Uint64Ptr(260 * mib),
					PrimaryKind:     metrics.MetricPrivateBytes,
				},
			},
			{
				Identity: metrics.ProcessIdentity{PID: 502, PPID: 501, Name: "subtask.exe", StartTime: t0.Add(-5 * time.Minute)},
				Memory:   metrics.ProcessMemoryMetrics{PrivateBytes: metrics.Uint64Ptr(40 * mib), PrimaryKind: metrics.MetricPrivateBytes},
			},
		},
	}

	rep, err := inv.Investigate(context.Background(), sig, snap)
	if err != nil {
		t.Fatalf("Investigate failed: %v", err)
	}
	if rep.InsufficientData {
		t.Fatalf("expected sufficient data when history & baseline exist")
	}
	if rep.PreviousBytes != 180*mib {
		t.Fatalf("expected previous bytes 180 MiB (ignoring mismatched PID-reuse sample), got %d", rep.PreviousBytes)
	}
	if len(rep.Lineage.Children) != 1 || rep.Lineage.Children[0].PID != 502 {
		t.Fatalf("expected child process 502 in lineage, got %+v", rep.Lineage.Children)
	}
	if rep.ProcessCPUPercent != 42.0 || rep.SwapUsedBytes != 512*mib {
		t.Fatalf("unexpected CPU/swap evidence: cpu=%v swap=%d", rep.ProcessCPUPercent, rep.SwapUsedBytes)
	}
	if len(rep.Hypotheses) < 2 {
		t.Fatalf("expected multiple bounded hypotheses (growth + CPU/pressure), got %+v", rep.Hypotheses)
	}
}

func TestEvidenceInvestigatorMarksInsufficientDataWithoutInventingCauses(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	inv := investigation.NewEvidenceInvestigator(investigation.Options{})

	sig := detection.Signal{
		Process:         metrics.ProcessIdentity{PID: 777, Name: "new-proc", StartTime: t0.Add(-10 * time.Second)},
		MetricKind:      metrics.MetricRSS,
		CurrentBytes:    90 * mib,
		ConsecutiveHits: 2,
		Confidence:      0.50,
		Classification:  detection.ClassTemporarySpike,
		DetectedAt:      t0,
	}

	rep, err := inv.Investigate(context.Background(), sig, metrics.MetricSnapshot{CollectedAt: t0})
	if err != nil {
		t.Fatalf("Investigate failed: %v", err)
	}
	if !rep.InsufficientData {
		t.Fatalf("expected InsufficientData=true when no prior sample and no baseline")
	}
	if len(rep.Hypotheses) != 1 || rep.Hypotheses[0].Confidence > 0.35 {
		t.Fatalf("expected single low-confidence uncertainty hypothesis, got %+v", rep.Hypotheses)
	}
}
