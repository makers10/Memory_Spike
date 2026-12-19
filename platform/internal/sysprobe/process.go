package sysprobe

import (
	"context"
	"fmt"
	"math"
	"runtime"
	"sync"
	"time"

	gproc "github.com/shirou/gopsutil/v4/process"

	"github.com/memory-spike/memguard/internal/metrics"
)

// ProcessMappers abstracts OS-specific process naming and memory accounting
// while sharing enumeration, identity construction, CPU delta tracking, and error tolerance.
type ProcessMappers struct {
	NameMapper   func(ctx context.Context, p *gproc.Process) (string, error)
	MemoryMapper func(ctx context.Context, p *gproc.Process) (metrics.ProcessMemoryMetrics, error)
}

type cpuSample struct {
	startTime    time.Time
	totalSeconds float64
	sampledAt    time.Time
}

// ProcessProbe enumerates OS processes and tracks per-process CPU deltas safely.
type ProcessProbe struct {
	mappers ProcessMappers

	mu         sync.Mutex
	cpuHistory map[int32]cpuSample
}

// NewProcessProbe creates a ProcessProbe with OS-specific mappers.
func NewProcessProbe(mappers ProcessMappers) *ProcessProbe {
	return &ProcessProbe{
		mappers:    mappers,
		cpuHistory: make(map[int32]cpuSample),
	}
}

// CollectProcesses enumerates live processes, skipping inaccessible or transient-exited PIDs gracefully.
func (p *ProcessProbe) CollectProcesses(ctx context.Context) ([]metrics.ProcessMetrics, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	rawProcs, err := gproc.ProcessesWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}

	now := time.Now().UTC()
	out := make([]metrics.ProcessMetrics, 0, len(rawProcs))
	seen := make(map[int32]struct{}, len(rawProcs))

	for _, proc := range rawProcs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if proc.Pid <= 0 {
			continue
		}
		pm, ok, readErr := p.readProcess(ctx, proc, now, true)
		if readErr != nil || !ok {
			// Single-process access denial or mid-scan exit must not abort the entire snapshot.
			continue
		}
		seen[proc.Pid] = struct{}{}
		out = append(out, pm)
	}

	// Prune exited PIDs from the CPU delta cache to keep memory bounded.
	p.mu.Lock()
	for pid := range p.cpuHistory {
		if _, alive := seen[pid]; !alive {
			delete(p.cpuHistory, pid)
		}
	}
	p.mu.Unlock()

	return out, nil
}

// CollectProcessByPID gathers current identity and memory metrics for a single PID.
func (p *ProcessProbe) CollectProcessByPID(ctx context.Context, pid int32) (metrics.ProcessMetrics, error) {
	if err := ctx.Err(); err != nil {
		return metrics.ProcessMetrics{}, err
	}
	if pid <= 0 {
		return metrics.ProcessMetrics{}, fmt.Errorf("invalid pid %d", pid)
	}

	proc, err := gproc.NewProcessWithContext(ctx, pid)
	if err != nil {
		return metrics.ProcessMetrics{}, fmt.Errorf("open process %d: %w", pid, err)
	}
	pm, ok, err := p.readProcess(ctx, proc, time.Now().UTC(), false)
	if err != nil {
		return metrics.ProcessMetrics{}, err
	}
	if !ok {
		return metrics.ProcessMetrics{}, fmt.Errorf("process %d missing required identity/memory fields", pid)
	}
	return pm, nil
}

func (p *ProcessProbe) readProcess(ctx context.Context, proc *gproc.Process, now time.Time, recordHistory bool) (metrics.ProcessMetrics, bool, error) {
	name, err := p.mappers.NameMapper(ctx, proc)
	if err != nil || name == "" {
		return metrics.ProcessMetrics{}, false, err
	}

	createMs, err := proc.CreateTimeWithContext(ctx)
	if err != nil || createMs <= 0 {
		return metrics.ProcessMetrics{}, false, err
	}
	startTime := time.UnixMilli(createMs).UTC()

	ppid, err := proc.PpidWithContext(ctx)
	if err != nil {
		ppid = 0
	}

	memMetrics, err := p.mappers.MemoryMapper(ctx, proc)
	if err != nil {
		return metrics.ProcessMetrics{}, false, err
	}
	if err := memMetrics.Validate(); err != nil {
		return metrics.ProcessMetrics{}, false, err
	}

	var cpuPct float64
	if recordHistory {
		cpuPct = p.computeCPUPercent(ctx, proc, startTime, now)
	}

	id := metrics.ProcessIdentity{
		PID:       proc.Pid,
		PPID:      ppid,
		Name:      name,
		StartTime: startTime,
	}
	return metrics.ProcessMetrics{
		Identity:   id,
		Memory:     memMetrics,
		CPUPercent: cpuPct,
		SampledAt:  now,
	}, true, nil
}

func (p *ProcessProbe) computeCPUPercent(ctx context.Context, proc *gproc.Process, startTime, now time.Time) float64 {
	times, err := proc.TimesWithContext(ctx)
	if err != nil || times == nil {
		return 0
	}
	totalSec := times.User + times.System
	if math.IsNaN(totalSec) || math.IsInf(totalSec, 0) || totalSec < 0 {
		return 0
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	prev, exists := p.cpuHistory[proc.Pid]
	p.cpuHistory[proc.Pid] = cpuSample{
		startTime:    startTime,
		totalSeconds: totalSec,
		sampledAt:    now,
	}

	if !exists {
		return 0
	}
	diff := startTime.Sub(prev.startTime)
	if diff < -time.Second || diff > time.Second {
		return 0
	}
	wallSec := now.Sub(prev.sampledAt).Seconds()
	if wallSec <= 0 || totalSec < prev.totalSeconds {
		return 0
	}
	numCPU := float64(runtime.NumCPU())
	if numCPU < 1 {
		numCPU = 1
	}
	return sanitizePercent(((totalSec - prev.totalSeconds) / (wallSec * numCPU)) * 100.0)
}
