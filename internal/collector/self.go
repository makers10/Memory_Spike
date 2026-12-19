package collector

import (
	"context"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/memory-spike/memguard/internal/metrics"
)

// SelfProcessProbe optionally reads OS-level RSS/WorkingSet and CPU% for MemGuard's own PID.
type SelfProcessProbe func(ctx context.Context, pid int32) (rssBytes uint64, cpuPercent float64, err error)

// RuntimeSelfCollector measures MemGuard's own Go runtime and optional OS process overhead.
type RuntimeSelfCollector struct {
	pid   int32
	probe SelfProcessProbe

	mu               sync.Mutex
	samplingLatency  time.Duration
	detectionLatency time.Duration
	dbWriteLatency   time.Duration

	collectorErrors atomic.Uint64
	storageErrors   atomic.Uint64
}

// NewRuntimeSelfCollector creates a SelfCollector for the current process.
func NewRuntimeSelfCollector(probe SelfProcessProbe) *RuntimeSelfCollector {
	return &RuntimeSelfCollector{
		pid:   int32(os.Getpid()),
		probe: probe,
	}
}

// CollectSelf gathers MemGuard's own memory, goroutine, CPU, and latency metrics.
func (s *RuntimeSelfCollector) CollectSelf(ctx context.Context) (metrics.SelfMetrics, error) {
	if err := ctx.Err(); err != nil {
		return metrics.SelfMetrics{}, err
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	memBytes := ms.Sys
	var cpuPct float64
	var probeErr error
	if s.probe != nil {
		rss, cpu, err := s.probe(ctx, s.pid)
		if err != nil {
			probeErr = err
		} else {
			if rss > 0 {
				memBytes = rss
			}
			cpuPct = cpu
		}
	}

	s.mu.Lock()
	samplingLat := s.samplingLatency
	detectLat := s.detectionLatency
	dbLat := s.dbWriteLatency
	s.mu.Unlock()

	return metrics.SelfMetrics{
		PID:                 s.pid,
		Timestamp:           time.Now().UTC(),
		MemoryBytes:         memBytes,
		HeapAllocBytes:      ms.HeapAlloc,
		CPUPercent:          cpuPct,
		Goroutines:          runtime.NumGoroutine(),
		SamplingLatency:     samplingLat,
		DetectionLatency:    detectLat,
		DBWriteLatency:      dbLat,
		CollectorErrorCount: s.collectorErrors.Load(),
		StorageErrorCount:   s.storageErrors.Load(),
	}, probeErr
}

// RecordSamplingLatency updates the latest snapshot sampling duration.
func (s *RuntimeSelfCollector) RecordSamplingLatency(d time.Duration) {
	s.mu.Lock()
	s.samplingLatency = d
	s.mu.Unlock()
}

// RecordDetectionLatency updates the latest detection evaluation duration.
func (s *RuntimeSelfCollector) RecordDetectionLatency(d time.Duration) {
	s.mu.Lock()
	s.detectionLatency = d
	s.mu.Unlock()
}

// RecordDBWriteLatency updates the latest batched storage write duration.
func (s *RuntimeSelfCollector) RecordDBWriteLatency(d time.Duration) {
	s.mu.Lock()
	s.dbWriteLatency = d
	s.mu.Unlock()
}

// IncCollectorErrors increments the collector error counter.
func (s *RuntimeSelfCollector) IncCollectorErrors() {
	s.collectorErrors.Add(1)
}

// IncStorageErrors increments the storage error counter.
func (s *RuntimeSelfCollector) IncStorageErrors() {
	s.storageErrors.Add(1)
}
