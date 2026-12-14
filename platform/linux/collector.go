//go:build linux

// Package linux provides the Linux-specific metric collector adapter.
package linux

import (
	"context"

	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/platform/internal/sysprobe"
)

// Collector implements collector.PlatformCollector on Linux.
type Collector struct {
	sys *sysprobe.SystemProbe
}

// NewCollector creates a Linux platform collector targeting the root filesystem.
func NewCollector() *Collector {
	return &Collector{
		sys: sysprobe.NewSystemProbe(sysprobe.Options{
			Platform:       metrics.PlatformLinux,
			DiskPath:       "/",
			IncludeBuffers: true,
		}),
	}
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
