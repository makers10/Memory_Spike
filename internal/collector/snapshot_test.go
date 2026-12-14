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
