// Package sysprobe implements shared gopsutil-backed system and self-process metric probing
// for platform-specific collector packages under platform/.
package sysprobe

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	gproc "github.com/shirou/gopsutil/v4/process"

	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/metrics"
)

// Options parameterizes OS-specific differences cleanly without duplicating collection logic.
type Options struct {
	Platform        metrics.PlatformKind
	DiskPath        string
	IncludeBuffers  bool
	CPUSampleWindow time.Duration
}

// SystemProbe collects host RAM, cached memory, swap, CPU, and disk metrics via gopsutil.
type SystemProbe struct {
	opts Options

	mu        sync.Mutex
	cpuPrimed bool
	health    collector.HealthStatus
}

// NewSystemProbe creates a SystemProbe for a target platform.
func NewSystemProbe(opts Options) *SystemProbe {
	if opts.CPUSampleWindow <= 0 {
		opts.CPUSampleWindow = 100 * time.Millisecond
	}
	return &SystemProbe{
		opts: opts,
		health: collector.HealthStatus{
			Healthy:  true,
			Platform: opts.Platform,
		},
	}
}

// Platform returns the configured OS kind.
func (p *SystemProbe) Platform() metrics.PlatformKind {
	return p.opts.Platform
}

// Health returns a thread-safe copy of the probe's operational health.
func (p *SystemProbe) Health() collector.HealthStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.health
}

// CollectSystem gathers RAM, swap, CPU, and disk metrics while respecting ctx cancellation.
func (p *SystemProbe) CollectSystem(ctx context.Context) (metrics.SystemResourceMetrics, error) {
	if err := ctx.Err(); err != nil {
		return metrics.SystemResourceMetrics{}, err
	}

	start := time.Now()
	vm, err := mem.VirtualMemoryWithContext(ctx)
	if err != nil {
		p.recordFailure(start, err)
		return metrics.SystemResourceMetrics{}, fmt.Errorf("virtual memory: %w", err)
	}

	swapTotal, swapUsed, swapFree, err := p.sampleSwap(ctx)
	if err != nil {
		p.recordFailure(start, err)
		return metrics.SystemResourceMetrics{}, fmt.Errorf("swap memory: %w", err)
	}

	cpuPct, err := p.sampleCPU(ctx)
	if err != nil {
		p.recordFailure(start, err)
		return metrics.SystemResourceMetrics{}, fmt.Errorf("cpu percent: %w", err)
	}

	du, err := disk.UsageWithContext(ctx, p.opts.DiskPath)
	if err != nil {
		p.recordFailure(start, err)
		return metrics.SystemResourceMetrics{}, fmt.Errorf("disk usage (%s): %w", p.opts.DiskPath, err)
	}

	cached := vm.Cached
	if p.opts.IncludeBuffers {
		cached += vm.Buffers
	}

	pressurePct := sanitizePercent(vm.UsedPercent)
	if pressurePct == 0 && vm.Total > 0 && vm.Available <= vm.Total {
		pressurePct = sanitizePercent(float64(vm.Total-vm.Available) / float64(vm.Total) * 100.0)
	}
	cpuPct = sanitizePercent(cpuPct)
	diskPct := sanitizePercent(du.UsedPercent)

	p.recordSuccess(start)
	return metrics.SystemResourceMetrics{
		Timestamp: start.UTC(),
		Platform:  p.opts.Platform,
		Memory: metrics.SystemMemoryMetrics{
			TotalRAMBytes:         vm.Total,
			UsedRAMBytes:          vm.Used,
			AvailableRAMBytes:     vm.Available,
			CachedBytes:           cached,
			SwapTotalBytes:        swapTotal,
			SwapUsedBytes:         swapUsed,
			SwapFreeBytes:         swapFree,
			MemoryPressurePercent: pressurePct,
		},
		CPUUsagePercent:  cpuPct,
		DiskTotalBytes:   du.Total,
		DiskUsedBytes:    du.Used,
		DiskUsagePercent: diskPct,
	}, nil
}

func (p *SystemProbe) sampleSwap(ctx context.Context) (total, used, free uint64, err error) {
	sw, swapErr := mem.SwapMemoryWithContext(ctx)
	if swapErr == nil {
		return sw.Total, sw.Used, sw.Free, nil
	}

	// Fallback for environments where Windows PDH swap counters are restricted.
	devs, devErr := mem.SwapDevicesWithContext(ctx)
	if devErr != nil {
		return 0, 0, 0, swapErr
	}
	for _, d := range devs {
		if math.MaxUint64-used < d.UsedBytes {
			used = math.MaxUint64
		} else {
			used += d.UsedBytes
		}
		if math.MaxUint64-free < d.FreeBytes {
			free = math.MaxUint64
		} else {
			free += d.FreeBytes
		}
	}
	if math.MaxUint64-used < free {
		total = math.MaxUint64
	} else {
		total = used + free
	}
	return total, used, free, nil
}

func (p *SystemProbe) sampleCPU(ctx context.Context) (float64, error) {
	p.mu.Lock()
	primed := p.cpuPrimed
	p.mu.Unlock()

	window := time.Duration(0)
	if !primed {
		window = p.opts.CPUSampleWindow
	}

	vals, err := cpu.PercentWithContext(ctx, window, false)
	if err != nil {
		return 0, err
	}
	p.mu.Lock()
	p.cpuPrimed = true
	p.mu.Unlock()

	if len(vals) == 0 {
		return 0, nil
	}
	return vals[0], nil
}

func (p *SystemProbe) recordSuccess(at time.Time) {
	p.mu.Lock()
	p.health.Healthy = true
	p.health.LastCollectAt = at.UTC()
	p.health.LastDuration = time.Since(at)
	p.health.ConsecutiveFails = 0
	p.health.LastError = ""
	p.mu.Unlock()
}

func (p *SystemProbe) recordFailure(at time.Time, err error) {
	p.mu.Lock()
	p.health.Healthy = false
	p.health.LastCollectAt = at.UTC()
	p.health.LastDuration = time.Since(at)
	p.health.ConsecutiveFails++
	p.health.LastError = err.Error()
	p.mu.Unlock()
}

var (
	selfProbeMu   sync.Mutex
	selfProbePID  int32
	selfProbeProc *gproc.Process
)

func sanitizePercent(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

// SelfProcessProbe reads OS RSS/WorkingSet and CPU% for MemGuard's own PID.
// The process handle is cached across calls so PercentWithContext(ctx, 0)
// reports an actual interval CPU% delta instead of always returning 0.
func SelfProcessProbe(ctx context.Context, pid int32) (uint64, float64, error) {
	selfProbeMu.Lock()
	defer selfProbeMu.Unlock()

	if selfProbeProc == nil || selfProbePID != pid {
		proc, err := gproc.NewProcessWithContext(ctx, pid)
		if err != nil {
			return 0, 0, err
		}
		selfProbeProc = proc
		selfProbePID = pid
	}
	mi, err := selfProbeProc.MemoryInfoWithContext(ctx)
	if err != nil {
		selfProbeProc = nil
		return 0, 0, err
	}
	cpuPct, err := selfProbeProc.PercentWithContext(ctx, 0)
	if err != nil {
		return mi.RSS, 0, nil
	}
	return mi.RSS, sanitizePercent(cpuPct), nil
}
