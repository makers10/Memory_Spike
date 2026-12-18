package storage

import (
	"context"
	"io"
	"log/slog"
	"sync"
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
}

// BatchWriter buffers MetricSnapshots and flushes them in bounded SQLite transactions.
type BatchWriter struct {
	store MetricStore
	opts  BatchWriterOptions

	mu     sync.Mutex
	buf    []metrics.MetricSnapshot
	closed bool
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

// Enqueue adds a snapshot to the buffer and flushes synchronously once BatchSize is reached.
// If the buffer exceeds MaxBuffer due to repeated DB errors, oldest entries are dropped
// so MemGuard's own memory stays strictly bounded.
func (w *BatchWriter) Enqueue(ctx context.Context, snap metrics.MetricSnapshot) error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	if len(w.buf) >= w.opts.MaxBuffer {
		drop := len(w.buf) - w.opts.MaxBuffer + 1
		w.buf = w.buf[drop:]
		w.opts.Logger.Warn("storage batch buffer full; dropping oldest snapshots", "dropped", drop)
	}
	w.buf = append(w.buf, snap)
	shouldFlush := len(w.buf) >= w.opts.BatchSize
	w.mu.Unlock()

	if shouldFlush {
		return w.Flush(ctx)
	}
	return nil
}

// Flush writes all currently buffered snapshots in a single batch.
func (w *BatchWriter) Flush(ctx context.Context) error {
	w.mu.Lock()
	if len(w.buf) == 0 {
		w.mu.Unlock()
		return nil
	}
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
		w.requeueOnError(batch)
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
	w.buf = make([]metrics.MetricSnapshot, 0, w.opts.BatchSize)
}

func (w *BatchWriter) requeueOnError(failed []metrics.MetricSnapshot) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	combined := append(failed, w.buf...)
	if len(combined) > w.opts.MaxBuffer {
		combined = combined[len(combined)-w.opts.MaxBuffer:]
	}
	w.buf = combined
}
