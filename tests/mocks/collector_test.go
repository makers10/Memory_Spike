package mocks

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/metrics"
)

var _ collector.PlatformCollector = (*MockCollector)(nil)

func TestMockCollectorReplayAndFailureRecovery(t *testing.T) {
	start := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	steps := []Step{
		{
			System: metrics.SystemResourceMetrics{Platform: metrics.PlatformLinux},
			Processes: []metrics.ProcessMetrics{
				{
					Identity: metrics.ProcessIdentity{PID: 101, PPID: 1, Name: "app", StartTime: start, AppKey: "app"},
					Memory: metrics.ProcessMemoryMetrics{
						RSSBytes:    metrics.Uint64Ptr(64 * 1024 * 1024),
						PrimaryKind: metrics.MetricRSS,
					},
				},
			},
		},
		{Err: errors.New("transient procfs read error")},
		{
			System: metrics.SystemResourceMetrics{Platform: metrics.PlatformLinux},
			Processes: []metrics.ProcessMetrics{
				{
					Identity: metrics.ProcessIdentity{PID: 101, PPID: 1, Name: "app", StartTime: start, AppKey: "app"},
					Memory: metrics.ProcessMemoryMetrics{
						RSSBytes:    metrics.Uint64Ptr(66 * 1024 * 1024),
						PrimaryKind: metrics.MetricRSS,
					},
				},
			},
		},
	}

	mc := NewMockCollector(metrics.PlatformLinux, steps)
	ctx := context.Background()

	procs, err := mc.CollectProcesses(ctx)
	if err != nil || len(procs) != 1 {
		t.Fatalf("step 0 failed: len=%d err=%v", len(procs), err)
	}
	if _, err := mc.CollectProcesses(ctx); err == nil {
		t.Fatalf("expected transient error on step 1")
	}
	if mc.Health().Healthy || mc.Health().ConsecutiveFails != 1 {
		t.Fatalf("expected unhealthy status after failure: %+v", mc.Health())
	}
	procs, err = mc.CollectProcesses(ctx)
	if err != nil || len(procs) != 1 {
		t.Fatalf("expected graceful recovery on step 2, got err=%v", err)
	}
	if !mc.Health().Healthy || mc.Health().ConsecutiveFails != 0 {
		t.Fatalf("expected healthy status after recovery: %+v", mc.Health())
	}
}
