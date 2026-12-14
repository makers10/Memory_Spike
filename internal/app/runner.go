// Package app wires Phase 1 configuration, structured logging, bounded scheduling,
// and snapshot collection for the memguard and memguard-agent entrypoints.
package app

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/logging"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/process"
	"github.com/memory-spike/memguard/internal/scheduler"
)

// Run executes the MemGuard monitoring lifecycle until ctx is cancelled or -once completes.
func Run(
	ctx context.Context,
	args []string,
	plat collector.PlatformCollector,
	selfProbe collector.SelfProcessProbe,
	stdout io.Writer,
	stderr io.Writer,
	serviceName string,
) error {
	fs := flag.NewFlagSet(serviceName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to JSON configuration file")
	once := fs.Bool("once", false, "collect a single system snapshot and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := config.DefaultConfig()
	if *configPath != "" {
		loaded, err := config.LoadFromFile(*configPath)
		if err != nil {
			return err
		}
		cfg = loaded
	} else if err := cfg.Validate(); err != nil {
		return fmt.Errorf("default config invalid: %w", err)
	}

	logger := logging.NewLogger(cfg.Logging, stdout)
	selfCol := collector.NewRuntimeSelfCollector(selfProbe)
	selfFilter := process.NewSelfProcessFilter(0)
	appGrouper := process.NewPrivacySafeAppGrouper()
	snapCol, err := collector.NewSnapshotCollector(plat, selfCol, logger, collector.SnapshotOptions{
		ExcludeSelf:         cfg.Agent.ExcludeSelf,
		MaxTrackedProcesses: cfg.Detection.MaxTrackedProcesses,
		IsSelf:              selfFilter.IsSelf,
		ResolveAppKey:       appGrouper.ResolveAppKey,
	})
	if err != nil {
		return err
	}
	detector := detection.NewStatisticalDetector(cfg.Detection, detection.Options{
		OnLatency: selfCol.RecordDetectionLatency,
	})

	if *once {
		snap, err := snapCol.CollectSnapshot(ctx)
		if err != nil {
			return err
		}
		if sigs, detErr := detector.Evaluate(ctx, snap); detErr != nil {
			logger.Warn("detection evaluation warning", "error", detErr)
		} else {
			logDetectionSignals(logger, serviceName, sigs)
		}
		logSnapshot(logger, cfg, serviceName, snap)
		return nil
	}

	sched, err := scheduler.NewBoundedScheduler(cfg.Agent.MaxConcurrentWorkers, logger)
	if err != nil {
		return err
	}
	if err := sched.Register("system_snapshot", cfg.Agent.SamplingInterval, func(jobCtx context.Context) error {
		snap, err := snapCol.CollectSnapshot(jobCtx)
		if err != nil {
			return err
		}
		if sigs, detErr := detector.Evaluate(jobCtx, snap); detErr != nil {
			logger.Warn("detection evaluation warning", "error", detErr)
		} else {
			logDetectionSignals(logger, serviceName, sigs)
		}
		logSnapshot(logger, cfg, serviceName, snap)
		return nil
	}); err != nil {
		return err
	}

	if cfg.Observability.SelfMetricsEnabled {
		if err := sched.Register("self_monitor", cfg.Agent.SelfMonitorInterval, func(jobCtx context.Context) error {
			sm, err := selfCol.CollectSelf(jobCtx)
			if err != nil {
				return err
			}
			checkSelfBudget(logger, cfg.Observability, sm)
			return nil
		}); err != nil {
			return err
		}
	}

	logger.Info("starting monitoring loop",
		"service", serviceName,
		"platform", plat.Platform(),
		"mode", cfg.Approval.Mode,
		"local_only", cfg.Privacy.LocalOnly,
		"sampling_interval", cfg.Agent.SamplingInterval.String(),
	)

	if err := sched.Start(ctx); err != nil {
		return err
	}

	<-ctx.Done()
	stopCtx, cancel := context.WithTimeout(context.Background(), cfg.Agent.ShutdownTimeout)
	defer cancel()
	if err := sched.Stop(stopCtx); err != nil {
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	logger.Info("monitoring stopped cleanly", "service", serviceName)
	return nil
}

func logDetectionSignals(logger *slog.Logger, serviceName string, sigs []detection.Signal) {
	for _, sig := range sigs {
		logger.Warn("memory detection signal",
			"service", serviceName,
			"pid", sig.Process.PID,
			"app_key", sig.Process.AppKey,
			"metric_kind", sig.MetricKind,
			"classification", sig.Classification,
			"recovered", sig.Recovered,
			"current_bytes", sig.CurrentBytes,
			"moving_avg_bytes", sig.MovingAvgBytes,
			"ewma_bytes", sig.EWMABytes,
			"growth_bytes_per_min", sig.GrowthBytesPerMin,
			"consecutive_hits", sig.ConsecutiveHits,
			"confidence", sig.Confidence,
		)
	}
}

func logSnapshot(logger *slog.Logger, cfg config.Config, serviceName string, snap metrics.MetricSnapshot) {
	logger.Info("snapshot collected",
		"service", serviceName,
		"platform", snap.System.Platform,
		"total_ram_bytes", snap.System.Memory.TotalRAMBytes,
		"used_ram_bytes", snap.System.Memory.UsedRAMBytes,
		"available_ram_bytes", snap.System.Memory.AvailableRAMBytes,
		"swap_used_bytes", snap.System.Memory.SwapUsedBytes,
		"cpu_percent", snap.System.CPUUsagePercent,
		"disk_used_percent", snap.System.DiskUsagePercent,
		"collect_duration_ms", snap.CollectDuration.Milliseconds(),
		"process_count", len(snap.Processes),
		"self_mem_bytes", snap.Self.MemoryBytes,
		"goroutines", snap.Self.Goroutines,
	)
	checkSelfBudget(logger, cfg.Observability, snap.Self)
}

func checkSelfBudget(logger *slog.Logger, obs config.ObservabilityConfig, sm metrics.SelfMetrics) {
	if !obs.SelfMetricsEnabled {
		return
	}
	maxBytes := uint64(obs.MaxSelfMemoryMB) * 1024 * 1024
	if maxBytes > 0 && sm.MemoryBytes > maxBytes {
		logger.Warn("memguard memory overhead exceeds configured budget",
			"memory_bytes", sm.MemoryBytes,
			"budget_bytes", maxBytes,
		)
	}
	if obs.MaxSelfCPUPercent > 0 && sm.CPUPercent > obs.MaxSelfCPUPercent {
		logger.Warn("memguard cpu overhead exceeds configured budget",
			"cpu_percent", sm.CPUPercent,
			"budget_percent", obs.MaxSelfCPUPercent,
		)
	}
}

// DefaultShutdownWait bounds test and runtime waits.
const DefaultShutdownWait = 5 * time.Second
