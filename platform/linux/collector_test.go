//go:build linux

package linux_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/platform"
	"github.com/memory-spike/memguard/platform/linux"
)

func TestLinuxSystemCollectorIntegration(t *testing.T) {
	col := linux.NewCollector()
	if col.Platform() != metrics.PlatformLinux {
		t.Fatalf("expected linux platform, got %s", col.Platform())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sys, err := col.CollectSystem(ctx)
	if err != nil {
		t.Fatalf("CollectSystem failed: %v", err)
	}
	if sys.Memory.TotalRAMBytes == 0 {
		t.Fatalf("expected non-zero TotalRAMBytes")
	}
	if sys.Memory.AvailableRAMBytes > sys.Memory.TotalRAMBytes {
		t.Fatalf("AvailableRAMBytes (%d) > TotalRAMBytes (%d)", sys.Memory.AvailableRAMBytes, sys.Memory.TotalRAMBytes)
	}
	if sys.CPUUsagePercent < 0 || sys.CPUUsagePercent > 100 {
		t.Fatalf("unexpected CPUUsagePercent: %v", sys.CPUUsagePercent)
	}
	if sys.DiskTotalBytes == 0 {
		t.Fatalf("expected non-zero DiskTotalBytes")
	}
	if h := col.Health(); !h.Healthy || h.ConsecutiveFails != 0 {
		t.Fatalf("expected healthy collector status, got %+v", h)
	}

	probe := platform.NewSelfProcessProbe()
	if probe == nil {
		t.Fatalf("expected non-nil self probe on linux")
	}
	rss, cpuPct, err := probe(ctx, int32(os.Getpid()))
	if err != nil {
		t.Fatalf("SelfProcessProbe failed: %v", err)
	}
	if rss == 0 || cpuPct < 0 {
		t.Fatalf("unexpected self probe values: rss=%d cpu=%v", rss, cpuPct)
	}

	cancelledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := col.CollectSystem(cancelledCtx); err == nil {
		t.Fatalf("expected error on cancelled context")
	}
	if _, err := col.CollectProcesses(ctx); err != collector.ErrNotImplemented {
		t.Fatalf("expected ErrNotImplemented for Phase 1 process collection, got %v", err)
	}
}
