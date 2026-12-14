//go:build windows

package windows_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/platform"
	"github.com/memory-spike/memguard/platform/windows"
)

func TestWindowsSystemCollectorIntegration(t *testing.T) {
	col := windows.NewCollector()
	if col.Platform() != metrics.PlatformWindows {
		t.Fatalf("expected windows platform, got %s", col.Platform())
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

	// Verify self probe on Windows works without elevated privileges.
	probe := platform.NewSelfProcessProbe()
	if probe == nil {
		t.Fatalf("expected non-nil self probe on windows")
	}
	rss, cpuPct, err := probe(ctx, int32(os.Getpid()))
	if err != nil {
		t.Fatalf("SelfProcessProbe failed: %v", err)
	}
	if rss == 0 || cpuPct < 0 {
		t.Fatalf("unexpected self probe values: rss=%d cpu=%v", rss, cpuPct)
	}

	// Verify cancelled context returns error cleanly.
	cancelledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := col.CollectSystem(cancelledCtx); err == nil {
		t.Fatalf("expected error on cancelled context")
	}

	// Phase 2: live process collection & distinct Windows WorkingSet vs PrivateBytes metrics.
	procs, err := col.CollectProcesses(ctx)
	if err != nil {
		t.Fatalf("CollectProcesses failed: %v", err)
	}
	if len(procs) == 0 {
		t.Fatalf("expected at least 1 accessible process on Windows")
	}

	selfPID := int32(os.Getpid())
	selfProc, err := col.CollectProcessByPID(ctx, selfPID)
	if err != nil {
		t.Fatalf("CollectProcessByPID(%d) failed: %v", selfPID, err)
	}
	if selfProc.Identity.PID != selfPID || selfProc.Identity.Name == "" || selfProc.Identity.StartTime.IsZero() {
		t.Fatalf("incomplete self process identity: %+v", selfProc.Identity)
	}
	if selfProc.Memory.WorkingSetBytes == nil || *selfProc.Memory.WorkingSetBytes == 0 {
		t.Fatalf("expected non-zero WorkingSetBytes on Windows")
	}
	if selfProc.Memory.PrivateBytes == nil || *selfProc.Memory.PrivateBytes == 0 {
		t.Fatalf("expected non-zero PrivateBytes on Windows")
	}
	if selfProc.Memory.RSSBytes != nil || selfProc.Memory.VMSBytes != nil {
		t.Fatalf("expected POSIX RSSBytes and VMSBytes to remain nil on Windows")
	}
	if selfProc.Memory.PrimaryKind != metrics.MetricPrivateBytes {
		t.Fatalf("expected PrimaryKind=%s, got %s", metrics.MetricPrivateBytes, selfProc.Memory.PrimaryKind)
	}

	// Second sample exercises CPU delta tracking cleanly.
	time.Sleep(15 * time.Millisecond)
	if _, err := col.CollectProcessByPID(ctx, selfPID); err != nil {
		t.Fatalf("second CollectProcessByPID(%d) failed: %v", selfPID, err)
	}

	if _, err := col.CollectProcessByPID(ctx, 9999999); err == nil {
		t.Fatalf("expected error for non-existent PID")
	}
}
