package scheduler

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestBoundedSchedulerOverlapRecoveryAndShutdown(t *testing.T) {
	sched, err := NewBoundedScheduler(1, nil)
	if err != nil {
		t.Fatalf("NewBoundedScheduler: %v", err)
	}

	var attempts atomic.Int32
	if err := sched.Register("flaky_slow", 15*time.Millisecond, func(ctx context.Context) error {
		n := attempts.Add(1)
		if n == 1 {
			// Hold long enough to overlap subsequent ticks.
			select {
			case <-time.After(45 * time.Millisecond):
			case <-ctx.Done():
				return ctx.Err()
			}
			return errors.New("transient failure")
		}
		return nil
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := sched.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if attempts.Load() >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Second)
	defer stopCancel()
	if err := sched.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	stats := sched.Stats()
	if len(stats) != 1 {
		t.Fatalf("expected 1 job stat, got %d", len(stats))
	}
	st := stats[0]
	if st.RunsTotal < 3 {
		t.Fatalf("expected >= 3 runs, got %d", st.RunsTotal)
	}
	if st.ErrorsTotal != 1 {
		t.Fatalf("expected exactly 1 transient error before recovery, got %d", st.ErrorsTotal)
	}
	if st.SkippedOverlap < 1 {
		t.Fatalf("expected at least 1 skipped overlap tick, got %d", st.SkippedOverlap)
	}
}

func TestBoundedSchedulerPanicIsolation(t *testing.T) {
	sched, err := NewBoundedScheduler(2, nil)
	if err != nil {
		t.Fatalf("NewBoundedScheduler: %v", err)
	}

	var calls atomic.Int32
	if err := sched.Register("panicker", 10*time.Millisecond, func(ctx context.Context) error {
		if calls.Add(1) == 1 {
			panic("boom")
		}
		return nil
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := sched.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if calls.Load() >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Second)
	defer stopCancel()
	if err := sched.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	stats := sched.Stats()
	if stats[0].ErrorsTotal != 1 || stats[0].RunsTotal < 2 {
		t.Fatalf("expected panic to be isolated and counted as 1 error with >=2 runs: %+v", stats[0])
	}
}
