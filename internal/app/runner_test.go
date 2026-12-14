package app_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/app"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/tests/mocks"
)

func TestRunOnceWithMockCollector(t *testing.T) {
	mc := mocks.NewMockCollector(metrics.PlatformLinux, []mocks.Step{
		{
			System: metrics.SystemResourceMetrics{
				Timestamp:        time.Now().UTC(),
				Platform:         metrics.PlatformLinux,
				CPUUsagePercent:  12.5,
				DiskUsagePercent: 41.0,
				Memory: metrics.SystemMemoryMetrics{
					TotalRAMBytes:         16 * 1024 * 1024 * 1024,
					UsedRAMBytes:          6 * 1024 * 1024 * 1024,
					AvailableRAMBytes:     10 * 1024 * 1024 * 1024,
					MemoryPressurePercent: 37.5,
				},
			},
		},
	})

	var out, errBuf bytes.Buffer
	err := app.Run(context.Background(), []string{"-once"}, mc, nil, &out, &errBuf, "memguard")
	if err != nil {
		t.Fatalf("app.Run -once failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), "snapshot collected") {
		t.Fatalf("expected snapshot log output, got %q", out.String())
	}
}

func TestRunGracefulCancel(t *testing.T) {
	mc := mocks.NewMockCollector(metrics.PlatformWindows, []mocks.Step{
		{
			System: metrics.SystemResourceMetrics{
				Platform: metrics.PlatformWindows,
			},
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	var out, errBuf bytes.Buffer
	if err := app.Run(ctx, nil, mc, nil, &out, &errBuf, "memguard-agent"); err != nil {
		t.Fatalf("expected clean cancellation exit, got %v", err)
	}
	if !strings.Contains(out.String(), "monitoring stopped cleanly") {
		t.Fatalf("expected clean shutdown log, got %q", out.String())
	}
}
