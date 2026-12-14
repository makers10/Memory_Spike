//go:build windows

// Package windows provides the Windows-specific metric collector adapter.
package windows

import (
	"context"
	"os"
	"path/filepath"

	gproc "github.com/shirou/gopsutil/v4/process"

	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/platform/internal/sysprobe"
)

// Collector implements collector.PlatformCollector on Windows.
type Collector struct {
	sys   *sysprobe.SystemProbe
	procs *sysprobe.ProcessProbe
}

// NewCollector creates a Windows platform collector targeting the system drive.
func NewCollector() *Collector {
	return &Collector{
		sys: sysprobe.NewSystemProbe(sysprobe.Options{
			Platform:       metrics.PlatformWindows,
			DiskPath:       defaultWindowsDiskPath(),
			IncludeBuffers: false,
		}),
		procs: sysprobe.NewProcessProbe(sysprobe.ProcessMappers{
			NameMapper: func(ctx context.Context, p *gproc.Process) (string, error) {
				return p.NameWithContext(ctx)
			},
			MemoryMapper: mapWindowsProcessMemory,
		}),
	}
}

func mapWindowsProcessMemory(ctx context.Context, p *gproc.Process) (metrics.ProcessMemoryMetrics, error) {
	mi, err := p.MemoryInfoWithContext(ctx)
	if err != nil {
		return metrics.ProcessMemoryMetrics{}, err
	}
	// On Windows, gopsutil's MemoryInfoStat.RSS is WorkingSetSize and MemoryInfoStat.VMS
	// is PagefileUsage (Private Bytes). Keep POSIX RSSBytes and VMSBytes nil so they are never conflated.
	return metrics.ProcessMemoryMetrics{
		WorkingSetBytes: metrics.Uint64Ptr(mi.RSS),
		PrivateBytes:    metrics.Uint64Ptr(mi.VMS),
		PrimaryKind:     metrics.MetricPrivateBytes,
	}, nil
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

func (c *Collector) CollectProcesses(ctx context.Context) ([]metrics.ProcessMetrics, error) {
	return c.procs.CollectProcesses(ctx)
}

func (c *Collector) CollectProcessByPID(ctx context.Context, pid int32) (metrics.ProcessMetrics, error) {
	return c.procs.CollectProcessByPID(ctx, pid)
}
