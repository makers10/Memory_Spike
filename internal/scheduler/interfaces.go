// Package scheduler defines bounded, context-aware periodic execution contracts.
package scheduler

import (
	"context"
	"time"
)

// JobFunc is a context-aware unit of periodic work.
type JobFunc func(ctx context.Context) error

// Stats reports scheduler execution health and latency counters.
type Stats struct {
	JobName        string        `json:"job_name"`
	RunsTotal      uint64        `json:"runs_total"`
	ErrorsTotal    uint64        `json:"errors_total"`
	SkippedOverlap uint64        `json:"skipped_overlap"`
	LastRunAt      time.Time     `json:"last_run_at"`
	LastDuration   time.Duration `json:"last_duration"`
}

// Scheduler runs bounded periodic tasks without spawning unbounded goroutines.
type Scheduler interface {
	Register(name string, interval time.Duration, fn JobFunc) error
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	Stats() []Stats
}
