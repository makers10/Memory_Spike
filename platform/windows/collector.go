//go:build windows

// Package windows provides the Windows-specific metric collector adapter.
package windows

import (
	"context"
	"os"
	"path/filepath"

	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/platform/internal/sysprobe"
)

// Collector implements collector.PlatformCollector on Windows.
type Collector struct {
	sys *sysprobe.SystemProbe
}

// NewCollector creates a Windows platform collector targeting the system drive.
func NewCollector() *Collector {
	return &Collector{
		sys: sysprobe.NewSystemProbe(sysprobe.Options{
			Platform:       metrics.PlatformWindows,
			DiskPath:       defaultWindowsDiskPath(),
			IncludeBuffers: false,
		}),
	}
}

func defaultWindowsDiskPath() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		if vol := filepath.VolumeName(root); vol != "" {
			return vol + `\`
		}
	}
	return `C:\`
}

func (c *Collector) Platform() metrics.PlatformKind {
	return c.sys.Platform()
}

func (c *Collector) Health() collector.HealthStatus {
	return c.sys.Health()
}

func (c *Collector) CollectSystem(ctx context.Context) (metrics.SystemResourceMetrics, error) {
	return c.sys.CollectSystem(ctx)
}

func (c *Collector) CollectProcesses(_ context.Context) ([]metrics.ProcessMetrics, error) {
	return nil, collector.ErrNotImplemented
}

func (c *Collector) CollectProcessByPID(_ context.Context, _ int32) (metrics.ProcessMetrics, error) {
	return metrics.ProcessMetrics{}, collector.ErrNotImplemented
}
