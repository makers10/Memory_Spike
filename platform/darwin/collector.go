//go:build darwin

// Package darwin reserves the future macOS platform collector adapter.
package darwin

import (
	"context"

	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/metrics"
)

// Collector implements collector.PlatformCollector on macOS.
type Collector struct{}

// NewCollector creates a macOS platform collector stub.
func NewCollector() *Collector {
	return &Collector{}
}

func (c *Collector) Platform() metrics.PlatformKind {
	return metrics.PlatformDarwin
}

func (c *Collector) Health() collector.HealthStatus {
	return collector.HealthStatus{
		Healthy:  false,
		Platform: metrics.PlatformDarwin,
	}
}

func (c *Collector) CollectSystem(_ context.Context) (metrics.SystemResourceMetrics, error) {
	return metrics.SystemResourceMetrics{Platform: metrics.PlatformDarwin}, collector.ErrNotImplemented
}

func (c *Collector) CollectProcesses(_ context.Context) ([]metrics.ProcessMetrics, error) {
	return nil, collector.ErrNotImplemented
}

func (c *Collector) CollectProcessByPID(_ context.Context, _ int32) (metrics.ProcessMetrics, error) {
	return metrics.ProcessMetrics{}, collector.ErrNotImplemented
}
