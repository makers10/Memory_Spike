package scheduler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

type jobEntry struct {
	name     string
	interval time.Duration
	fn       JobFunc

	running atomic.Bool

	mu           sync.Mutex
	runsTotal    uint64
	errorsTotal  uint64
	skipped      uint64
	lastRunAt    time.Time
	lastDuration time.Duration
}

// BoundedScheduler executes registered periodic jobs with fixed worker concurrency,
// overlap skipping, panic isolation, and graceful shutdown.
type BoundedScheduler struct {
	maxWorkers int
	logger     *slog.Logger

	mu      sync.Mutex
	started bool
	jobs    []*jobEntry
	cancel  context.CancelFunc
	done    chan struct{}
	wg      sync.WaitGroup
	sem     chan struct{}
}

// NewBoundedScheduler creates a Scheduler capped at maxWorkers concurrent job executions.
func NewBoundedScheduler(maxWorkers int, logger *slog.Logger) (*BoundedScheduler, error) {
	if maxWorkers < 1 {
		return nil, errors.New("maxWorkers must be >= 1")
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &BoundedScheduler{
		maxWorkers: maxWorkers,
		logger:     logger,
	}, nil
}

// Register adds a periodic job before Start is called.
func (s *BoundedScheduler) Register(name string, interval time.Duration, fn JobFunc) error {
	if name == "" {
		return errors.New("job name must be non-empty")
	}
	if interval <= 0 {
		return errors.New("job interval must be > 0")
	}
	if fn == nil {
		return errors.New("job function must be non-nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("cannot register jobs after scheduler has started")
	}
	for _, j := range s.jobs {
		if j.name == name {
			return fmt.Errorf("duplicate job name %q", name)
		}
	}
	s.jobs = append(s.jobs, &jobEntry{
		name:     name,
		interval: interval,
		fn:       fn,
	})
	return nil
}

// Start launches one bounded ticker loop per registered job until ctx is cancelled or Stop is called.
func (s *BoundedScheduler) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("scheduler already started")
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.cancel = cancel
	s.done = done
	s.sem = make(chan struct{}, s.maxWorkers)
	s.started = true
	jobs := make([]*jobEntry, len(s.jobs))
	copy(jobs, s.jobs)
	s.mu.Unlock()

	for _, job := range jobs {
		j := job
		trigger := make(chan struct{})
		s.wg.Add(2)
		go s.runLoop(runCtx, j, trigger)
		go s.runWorker(runCtx, j, trigger)
	}
	go func() {
		s.wg.Wait()
		close(done)
	}()
	return nil
}

// Stop cancels all periodic loops and waits for in-flight jobs or ctx expiration.
func (s *BoundedScheduler) Stop(ctx context.Context) error {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return nil
	}
	cancel := s.cancel
	done := s.done
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	if done == nil {
		s.mu.Lock()
		s.started = false
		s.mu.Unlock()
		return nil
	}

	select {
	case <-done:
		s.mu.Lock()
		s.started = false
		s.done = nil
		s.mu.Unlock()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stats returns a point-in-time snapshot of all registered job counters.
func (s *BoundedScheduler) Stats() []Stats {
	s.mu.Lock()
	jobs := make([]*jobEntry, len(s.jobs))
	copy(jobs, s.jobs)
	s.mu.Unlock()

	out := make([]Stats, 0, len(jobs))
	for _, j := range jobs {
		j.mu.Lock()
		out = append(out, Stats{
			JobName:        j.name,
			RunsTotal:      j.runsTotal,
			ErrorsTotal:    j.errorsTotal,
			SkippedOverlap: j.skipped,
			LastRunAt:      j.lastRunAt,
			LastDuration:   j.lastDuration,
		})
		j.mu.Unlock()
	}
	return out
}

func (s *BoundedScheduler) runLoop(ctx context.Context, j *jobEntry, trigger chan<- struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(j.interval)
	defer ticker.Stop()

	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			select {
			case trigger <- struct{}{}:
			default:
				j.mu.Lock()
				j.skipped++
				j.mu.Unlock()
				s.logger.Warn("skipping overlapping job tick", "job", j.name)
			}
		}
	}
}

func (s *BoundedScheduler) runWorker(ctx context.Context, j *jobEntry, trigger <-chan struct{}) {
	defer s.wg.Done()
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-trigger:
			if ctx.Err() != nil {
				return
			}
			s.tryExecute(ctx, j)
		}
	}
}

func (s *BoundedScheduler) tryExecute(ctx context.Context, j *jobEntry) {
	if !j.running.CompareAndSwap(false, true) {
		j.mu.Lock()
		j.skipped++
		j.mu.Unlock()
		s.logger.Warn("skipping overlapping job tick", "job", j.name)
		return
	}

	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		j.running.Store(false)
		return
	default:
		j.running.Store(false)
		j.mu.Lock()
		j.skipped++
		j.mu.Unlock()
		s.logger.Warn("skipping job tick due to worker saturation", "job", j.name)
		return
	}

	defer func() {
		<-s.sem
		j.running.Store(false)
	}()

	start := time.Now()
	err := s.executeSafely(ctx, j)
	dur := time.Since(start)

	j.mu.Lock()
	j.runsTotal++
	j.lastRunAt = start
	j.lastDuration = dur
	if err != nil {
		j.errorsTotal++
	}
	j.mu.Unlock()

	if err != nil && !errors.Is(err, context.Canceled) {
		s.logger.Error("scheduled job failed", "job", j.name, "duration", dur, "error", err)
	}
}

func (s *BoundedScheduler) executeSafely(ctx context.Context, j *jobEntry) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic recovered in job %s: %v", j.name, r)
		}
	}()
	return j.fn(ctx)
}
