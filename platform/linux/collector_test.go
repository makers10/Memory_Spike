//go:build linux

package linux_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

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

	// Phase 2: live process collection & distinct Linux RSS/VMS metrics.
	procs, err := col.CollectProcesses(ctx)
	if err != nil {
		t.Fatalf("CollectProcesses failed: %v", err)
	}
	if len(procs) == 0 {
		t.Fatalf("expected at least 1 accessible process on Linux")
	}

	selfPID := int32(os.Getpid())
	selfProc, err := col.CollectProcessByPID(ctx, selfPID)
	if err != nil {
		t.Fatalf("CollectProcessByPID(%d) failed: %v", selfPID, err)
	}
	if selfProc.Identity.PID != selfPID || selfProc.Identity.Name == "" || selfProc.Identity.StartTime.IsZero() {
		t.Fatalf("incomplete self process identity: %+v", selfProc.Identity)
	}
	if selfProc.Memory.RSSBytes == nil || *selfProc.Memory.RSSBytes == 0 {
		t.Fatalf("expected non-zero RSSBytes on Linux")
	}
	if selfProc.Memory.VMSBytes == nil || *selfProc.Memory.VMSBytes == 0 {
		t.Fatalf("expected non-zero VMSBytes on Linux")
	}
	if selfProc.Memory.WorkingSetBytes != nil {
		t.Fatalf("expected WorkingSetBytes to remain nil on Linux")
	}
	if selfProc.Memory.PrimaryKind != metrics.MetricRSS {
		t.Fatalf("expected PrimaryKind=%s, got %s", metrics.MetricRSS, selfProc.Memory.PrimaryKind)
	}
	if commRaw, commErr := os.ReadFile(fmt.Sprintf("/proc/%d/comm", selfPID)); commErr == nil {
		expectedComm := strings.TrimSpace(string(commRaw))
		if selfProc.Identity.Name != expectedComm {
			t.Fatalf("expected /proc/%d/comm name %q, got %q", selfPID, expectedComm, selfProc.Identity.Name)
		}
	}

	// Second sample exercises CPU delta tracking on Linux cleanly.
	time.Sleep(15 * time.Millisecond)
	if _, err := col.CollectProcessByPID(ctx, selfPID); err != nil {
		t.Fatalf("second CollectProcessByPID(%d) failed: %v", selfPID, err)
	}

	if _, err := col.CollectProcessByPID(ctx, 9999999); err == nil {
		t.Fatalf("expected error for non-existent PID")
	}
}
