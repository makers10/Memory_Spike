package collector_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/metrics"
)

type fakePlatformCollector struct {
	mu          sync.Mutex
	platform    metrics.PlatformKind
	sysErr      error
	procErr     error
	sysMetrics  metrics.SystemResourceMetrics
	procMetrics []metrics.ProcessMetrics
}

func (f *fakePlatformCollector) Platform() metrics.PlatformKind { return f.platform }
func (f *fakePlatformCollector) Health() collector.HealthStatus {
	return collector.HealthStatus{Platform: f.platform}
}

func (f *fakePlatformCollector) CollectSystem(ctx context.Context) (metrics.SystemResourceMetrics, error) {
	if err := ctx.Err(); err != nil {
		return metrics.SystemResourceMetrics{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sysErr != nil {
		return metrics.SystemResourceMetrics{}, f.sysErr
	}
	return f.sysMetrics, nil
}

func (f *fakePlatformCollector) CollectProcesses(ctx context.Context) ([]metrics.ProcessMetrics, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.procErr != nil {
		return nil, f.procErr
	}
	return f.procMetrics, nil
}

func (f *fakePlatformCollector) CollectProcessByPID(_ context.Context, _ int32) (metrics.ProcessMetrics, error) {
	return metrics.ProcessMetrics{}, collector.ErrNotImplemented
}

func TestDefaultSnapshotCollectorRecoveryAndSelfMetrics(t *testing.T) {
	plat := &fakePlatformCollector{
		platform: metrics.PlatformLinux,
		sysErr:   errors.New("transient sysfs failure"),
		procErr:  collector.ErrNotImplemented,
	}
	self := collector.NewRuntimeSelfCollector(func(_ context.Context, pid int32) (uint64, float64, error) {
		if pid <= 0 {
			return 0, 0, errors.New("invalid pid")
		}
		return 12 * 1024 * 1024, 0.4, nil
	})

	sc, err := collector.NewDefaultSnapshotCollector(plat, self, nil)
	if err != nil {
		t.Fatalf("NewDefaultSnapshotCollector: %v", err)
	}

	ctx := context.Background()
	if _, err := sc.CollectSnapshot(ctx); err == nil {
		t.Fatalf("expected failure when CollectSystem errors")
	}
	h := sc.Health()
	if h.Healthy || h.ConsecutiveFails != 1 {
		t.Fatalf("expected degraded health with 1 fail, got %+v", h)
	}

	// Recover on next tick while process collection returns Phase 1 ErrNotImplemented.
	plat.mu.Lock()
	plat.sysErr = nil
	plat.sysMetrics = metrics.SystemResourceMetrics{
		Timestamp: time.Now().UTC(),
		Platform:  metrics.PlatformLinux,
		Memory: metrics.SystemMemoryMetrics{
			TotalRAMBytes:     16 * 1024 * 1024 * 1024,
			AvailableRAMBytes: 8 * 1024 * 1024 * 1024,
		},
	}
	plat.mu.Unlock()

	snap, err := sc.CollectSnapshot(ctx)
	if err != nil {
		t.Fatalf("expected recovered snapshot, got err: %v", err)
	}
	h = sc.Health()
	if !h.Healthy || h.ConsecutiveFails != 0 || h.LastError != "" {
		t.Fatalf("expected recovered health, got %+v", h)
	}
	if len(snap.Warnings) != 1 {
		t.Fatalf("expected Phase 1 warning for ErrNotImplemented process collection, got %v", snap.Warnings)
	}
	if snap.Self.MemoryBytes != 12*1024*1024 || snap.Self.Goroutines < 1 || snap.Self.CollectorErrorCount != 1 {
		t.Fatalf("unexpected self metrics: %+v", snap.Self)
	}
}

func TestSnapshotCollectorSelfExclusionAndBoundedTopProcesses(t *testing.T) {
	now := time.Now().UTC()
	plat := &fakePlatformCollector{
		platform: metrics.PlatformWindows,
		sysMetrics: metrics.SystemResourceMetrics{
			Timestamp: now,
			Platform:  metrics.PlatformWindows,
		},
		procMetrics: []metrics.ProcessMetrics{
			{
				Identity: metrics.ProcessIdentity{PID: 10, Name: `C:\Apps\Small.exe`, StartTime: now},
				Memory:   metrics.ProcessMemoryMetrics{PrivateBytes: metrics.Uint64Ptr(10 * 1024 * 1024), PrimaryKind: metrics.MetricPrivateBytes},
			},
			{
				Identity: metrics.ProcessIdentity{PID: 999, Name: "memguard.exe", StartTime: now},
				Memory:   metrics.ProcessMemoryMetrics{PrivateBytes: metrics.Uint64Ptr(500 * 1024 * 1024), PrimaryKind: metrics.MetricPrivateBytes},
			},
			{
				Identity: metrics.ProcessIdentity{PID: 20, Name: "BigWorker.exe", StartTime: now},
				Memory:   metrics.ProcessMemoryMetrics{PrivateBytes: metrics.Uint64Ptr(200 * 1024 * 1024), PrimaryKind: metrics.MetricPrivateBytes},
			},
		},
	}

	sc, err := collector.NewSnapshotCollector(plat, nil, nil, collector.SnapshotOptions{
		ExcludeSelf:         true,
		MaxTrackedProcesses: 1,
		IsSelf:              func(id metrics.ProcessIdentity) bool { return id.PID == 999 },
		ResolveAppKey:       func(id metrics.ProcessIdentity) string { return id.Name + "-norm" },
	})
	if err != nil {
		t.Fatalf("NewSnapshotCollector: %v", err)
	}

	snap, err := sc.CollectSnapshot(context.Background())
	if err != nil {
		t.Fatalf("CollectSnapshot: %v", err)
	}
	if len(snap.Processes) != 1 {
		t.Fatalf("expected 1 bounded non-self process, got %d", len(snap.Processes))
	}
	if snap.Processes[0].Identity.PID != 20 {
		t.Fatalf("expected highest non-self memory consumer PID 20, got %d", snap.Processes[0].Identity.PID)
	}
	if snap.Processes[0].Identity.AppKey != "BigWorker.exe-norm" {
		t.Fatalf("expected resolved AppKey, got %q", snap.Processes[0].Identity.AppKey)
	}
}
