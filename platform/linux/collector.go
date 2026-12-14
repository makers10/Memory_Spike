//go:build linux

// Package linux provides the Linux-specific metric collector adapter.
package linux

import (
	"context"
	"fmt"
	"os"
	"strings"

	gproc "github.com/shirou/gopsutil/v4/process"

	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/platform/internal/sysprobe"
)

// Collector implements collector.PlatformCollector on Linux.
type Collector struct {
	sys   *sysprobe.SystemProbe
	procs *sysprobe.ProcessProbe
}

// NewCollector creates a Linux platform collector targeting the root filesystem.
func NewCollector() *Collector {
	return &Collector{
		sys: sysprobe.NewSystemProbe(sysprobe.Options{
			Platform:       metrics.PlatformLinux,
			DiskPath:       "/",
			IncludeBuffers: true,
		}),
		procs: sysprobe.NewProcessProbe(sysprobe.ProcessMappers{
			NameMapper:   readLinuxProcessComm,
			MemoryMapper: mapLinuxProcessMemory,
		}),
	}
}

// readLinuxProcessComm reads /proc/<pid>/comm directly so /proc/<pid>/cmdline is never
// accessed in default Privacy Mode.
func readLinuxProcessComm(ctx context.Context, p *gproc.Process) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", p.Pid))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func mapLinuxProcessMemory(ctx context.Context, p *gproc.Process) (metrics.ProcessMemoryMetrics, error) {
	mi, err := p.MemoryInfoWithContext(ctx)
	if err != nil {
		return metrics.ProcessMemoryMetrics{}, err
	}
	mem := metrics.ProcessMemoryMetrics{
		RSSBytes:    metrics.Uint64Ptr(mi.RSS),
		VMSBytes:    metrics.Uint64Ptr(mi.VMS),
		SwapBytes:   metrics.Uint64Ptr(mi.Swap),
		PrimaryKind: metrics.MetricRSS,
	}
	if memEx, exErr := p.MemoryInfoExWithContext(ctx); exErr == nil && memEx != nil {
		mem.SharedBytes = metrics.Uint64Ptr(memEx.Shared)
	}
	return mem, nil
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
