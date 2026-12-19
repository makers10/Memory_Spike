package storage

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/memory-spike/memguard/internal/metrics"
)

// BatchWriterOptions configures buffered writes, latency/error callbacks, and bounds.
type BatchWriterOptions struct {
	BatchSize     int
	FlushInterval time.Duration
	MaxBuffer     int
	Logger        *slog.Logger
	OnLatency     func(time.Duration)
	OnError       func()
	OnDrop        func(int)
}

// BatchWriter buffers MetricSnapshots and flushes them in bounded SQLite transactions.
type BatchWriter struct {
	store MetricStore
	opts  BatchWriterOptions

	flushMu  sync.Mutex
	mu       sync.Mutex
	buf      []metrics.MetricSnapshot
	closed   bool
	resetGen uint64
	dropped  atomic.Int64
}

// NewBatchWriter creates a bounded batched metric writer.
func NewBatchWriter(store MetricStore, opts BatchWriterOptions) *BatchWriter {
	if opts.BatchSize <= 0 {
		opts.BatchSize = 50
	}
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = 15 * time.Second
	}
	if opts.MaxBuffer < opts.BatchSize*2 {
		opts.MaxBuffer = opts.BatchSize * 4
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &BatchWriter{
		store: store,
		opts:  opts,
		buf:   make([]metrics.MetricSnapshot, 0, opts.BatchSize),
	}
}

// DroppedCount returns the total number of snapshots dropped due to buffer overflow.
func (w *BatchWriter) DroppedCount() int64 {
	return w.dropped.Load()
}

// Enqueue adds a snapshot to the buffer and flushes synchronously once BatchSize is reached.
// If the buffer exceeds MaxBuffer due to repeated DB errors, oldest entries are dropped
// so MemGuard's own memory stays strictly bounded.
func (w *BatchWriter) Enqueue(ctx context.Context, snap metrics.MetricSnapshot) error {
	var dropped int
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	if len(w.buf) >= w.opts.MaxBuffer {
		drop := len(w.buf) - w.opts.MaxBuffer + 1
		remaining := len(w.buf) - drop
		copy(w.buf, w.buf[drop:])
		var zero metrics.MetricSnapshot
		for i := remaining; i < len(w.buf); i++ {
			w.buf[i] = zero
		}
		w.buf = w.buf[:remaining]
		dropped = drop
	}
	w.buf = append(w.buf, snap)
	shouldFlush := len(w.buf) >= w.opts.BatchSize
	w.mu.Unlock()

	if dropped > 0 {
		w.recordDrops(dropped, "storage batch buffer full; dropping oldest snapshots")
	}

	if shouldFlush {
		return w.Flush(ctx)
	}
	return nil
}

// Flush writes all currently buffered snapshots in a single batch.
func (w *BatchWriter) Flush(ctx context.Context) error {
	w.flushMu.Lock()
	defer w.flushMu.Unlock()

	w.mu.Lock()
	if len(w.buf) == 0 {
		w.mu.Unlock()
		return nil
	}
	gen := w.resetGen
	batch := w.buf
	w.buf = make([]metrics.MetricSnapshot, 0, w.opts.BatchSize)
	w.mu.Unlock()

	start := time.Now()
	err := w.store.WriteSnapshotBatch(ctx, batch)
	dur := time.Since(start)
	if w.opts.OnLatency != nil {
		w.opts.OnLatency(dur)
	}
	if err != nil {
		if w.opts.OnError != nil {
			w.opts.OnError()
		}
		w.opts.Logger.Error("batched metric write failed", "batch_size", len(batch), "error", err)
		// Re-queue bounded tail so transient SQLite errors recover on next flush.
		if dropped := w.requeueOnError(batch, gen); dropped > 0 {
			w.recordDrops(dropped, "storage batch buffer full during requeue; dropping oldest snapshots")
		}
		return err
	}
	return nil
}

// Close flushes remaining buffered snapshots and stops accepting new entries.
func (w *BatchWriter) Close(ctx context.Context) error {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
	return w.Flush(ctx)
}

// Reset discards all buffered snapshots not yet flushed to SQLite.
func (w *BatchWriter) Reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.resetGen++
	w.buf = make([]metrics.MetricSnapshot, 0, w.opts.BatchSize)
}

func (w *BatchWriter) requeueOnError(failed []metrics.MetricSnapshot, gen uint64) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.resetGen != gen {
		return 0
	}
	combined := append(failed, w.buf...)
	var dropped int
	if len(combined) > w.opts.MaxBuffer {
		dropped = len(combined) - w.opts.MaxBuffer
		kept := make([]metrics.MetricSnapshot, w.opts.MaxBuffer)
		copy(kept, combined[dropped:])
		combined = kept
	}
	w.buf = combined
	return dropped
}

func (w *BatchWriter) recordDrops(n int, msg string) {
	w.dropped.Add(int64(n))
	w.opts.Logger.Warn(msg, "dropped", n, "total_dropped", w.dropped.Load())
	if w.opts.OnDrop != nil {
		w.opts.OnDrop(n)
	}
}
