package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/memory-spike/memguard/internal/metrics"
)

// SnapshotOptions configures self-exclusion, privacy-safe app-key normalization, and bounds.
type SnapshotOptions struct {
	ExcludeSelf         bool
	MaxTrackedProcesses int
	IsSelf              func(metrics.ProcessIdentity) bool
	ResolveAppKey       func(metrics.ProcessIdentity) string
}

// DefaultSnapshotCollector orchestrates system, process, and self metric collection.
type DefaultSnapshotCollector struct {
	platform PlatformCollector
	self     *RuntimeSelfCollector
	logger   *slog.Logger
	opts     SnapshotOptions

	mu     sync.Mutex
	health HealthStatus
}

// NewDefaultSnapshotCollector creates a SnapshotCollector with safe default self-exclusion.
func NewDefaultSnapshotCollector(platform PlatformCollector, self *RuntimeSelfCollector, logger *slog.Logger) (*DefaultSnapshotCollector, error) {
	selfPID := int32(os.Getpid())
	return NewSnapshotCollector(platform, self, logger, SnapshotOptions{
		ExcludeSelf: true,
		IsSelf: func(id metrics.ProcessIdentity) bool {
			return id.PID == selfPID
		},
	})
}

// NewSnapshotCollector creates a configured SnapshotCollector.
func NewSnapshotCollector(platform PlatformCollector, self *RuntimeSelfCollector, logger *slog.Logger, opts SnapshotOptions) (*DefaultSnapshotCollector, error) {
	if platform == nil {
		return nil, errors.New("platform collector must be non-nil")
	}
	if self == nil {
		self = NewRuntimeSelfCollector(nil)
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if opts.IsSelf == nil {
		selfPID := int32(os.Getpid())
		opts.IsSelf = func(id metrics.ProcessIdentity) bool {
			return id.PID == selfPID
		}
	}
	return &DefaultSnapshotCollector{
		platform: platform,
		self:     self,
		logger:   logger,
		opts:     opts,
		health: HealthStatus{
			Healthy:  true,
			Platform: platform.Platform(),
		},
	}, nil
}

// CollectSnapshot performs a bounded collection pass and updates collector health metrics.
func (c *DefaultSnapshotCollector) CollectSnapshot(ctx context.Context) (metrics.MetricSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return metrics.MetricSnapshot{}, err
	}

	start := time.Now()
	sysMetrics, err := c.platform.CollectSystem(ctx)
	if err != nil {
		c.recordFailure(start, err)
		return metrics.MetricSnapshot{}, fmt.Errorf("collect system metrics: %w", err)
	}

	var warnings []string
	rawProcs, procErr := c.platform.CollectProcesses(ctx)
	if procErr != nil {
		if errors.Is(procErr, ErrNotImplemented) {
			warnings = append(warnings, "process collection not yet implemented for this phase")
		} else {
			// Process collection degradation does not discard valid system metrics.
			c.self.IncCollectorErrors()
			warnings = append(warnings, fmt.Sprintf("process collection partial failure: %v", procErr))
			c.logger.Warn("process collection failed during snapshot", "error", procErr)
		}
	}

	procs := c.normalizeAndFilter(rawProcs)

	dur := time.Since(start)
	c.self.RecordSamplingLatency(dur)

	selfMetrics, selfErr := c.self.CollectSelf(ctx)
	if selfErr != nil {
		warnings = append(warnings, fmt.Sprintf("self metric collection warning: %v", selfErr))
	}

	if procErr != nil && !errors.Is(procErr, ErrNotImplemented) {
		c.recordDegraded(start, dur, procErr)
	} else {
		c.recordSuccess(start, dur)
	}
	return metrics.MetricSnapshot{
		CollectedAt:     start.UTC(),
		CollectDuration: dur,
		System:          sysMetrics,
		Processes:       procs,
		Self:            selfMetrics,
		Warnings:        warnings,
	}, nil
}

func (c *DefaultSnapshotCollector) normalizeAndFilter(raw []metrics.ProcessMetrics) []metrics.ProcessMetrics {
	if len(raw) == 0 {
		return nil
	}
	filtered := make([]metrics.ProcessMetrics, 0, len(raw))
	for _, p := range raw {
		if c.opts.ResolveAppKey != nil {
			p.Identity.AppKey = c.opts.ResolveAppKey(p.Identity)
		}
		if c.opts.IsSelf != nil && c.opts.IsSelf(p.Identity) {
			p.IsSelf = true
			if c.opts.ExcludeSelf {
				continue
			}
		}
		filtered = append(filtered, p)
	}

	if c.opts.MaxTrackedProcesses > 0 && len(filtered) > c.opts.MaxTrackedProcesses {
		sort.Slice(filtered, func(i, j int) bool {
			vi, _ := filtered[i].Memory.PrimaryValue()
			vj, _ := filtered[j].Memory.PrimaryValue()
			if vi != vj {
				return vi > vj
			}
			return filtered[i].Identity.PID < filtered[j].Identity.PID
		})
		filtered = filtered[:c.opts.MaxTrackedProcesses]
	}
	return filtered
}

// Health returns the current operational state of the snapshot collector.
func (c *DefaultSnapshotCollector) Health() HealthStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.health
}

func (c *DefaultSnapshotCollector) recordSuccess(at time.Time, dur time.Duration) {
	c.mu.Lock()
	c.health.Healthy = true
	c.health.LastCollectAt = at.UTC()
	c.health.LastDuration = dur
	c.health.ConsecutiveFails = 0
	c.health.LastError = ""
	c.mu.Unlock()
}

func (c *DefaultSnapshotCollector) recordDegraded(at time.Time, dur time.Duration, err error) {
	c.mu.Lock()
	c.health.Healthy = false
	c.health.LastCollectAt = at.UTC()
	c.health.LastDuration = dur
	c.health.ConsecutiveFails++
	c.health.LastError = err.Error()
	c.mu.Unlock()
}

func (c *DefaultSnapshotCollector) recordFailure(at time.Time, err error) {
	c.self.IncCollectorErrors()
	c.mu.Lock()
	c.health.Healthy = false
	c.health.LastCollectAt = at.UTC()
	c.health.LastDuration = time.Since(at)
	c.health.ConsecutiveFails++
	c.health.LastError = err.Error()
	c.mu.Unlock()
}
