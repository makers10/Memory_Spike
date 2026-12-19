package alerting

import (
	"context"
	"io"
	"log/slog"
	"sync"

	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/privacy"
)

// LogNotifier emits structured privacy-safe notifications to slog.
type LogNotifier struct {
	logger   *slog.Logger
	redactor *privacy.StrictRedactor
}

// NewLogNotifier creates a structured-logging alert notifier.
func NewLogNotifier(logger *slog.Logger) *LogNotifier {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &LogNotifier{
		logger:   logger,
		redactor: privacy.NewStrictRedactor(config.PrivacyConfig{RedactUsernames: true, CollectSensitivePaths: false}),
	}
}

// Notify logs alert lifecycle updates cleanly without exposing sensitive paths or CLI arguments.
func (n *LogNotifier) Notify(ctx context.Context, alert Alert) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	n.logger.Warn("memguard alert notification",
		"alert_id", alert.ID,
		"state", alert.State,
		"pid", alert.Signal.Process.PID,
		"app_key", n.redactor.RedactText(alert.Signal.Process.AppKey),
		"classification", alert.Signal.Classification,
		"leak_verdict", alert.Recommendation.LeakVerdict,
		"what_happened", n.redactor.RedactText(alert.Recommendation.WhatHappened),
	)
	return nil
}

// RingNotifier stores recent notifications in a bounded in-memory ring buffer for UI/tests.
type RingNotifier struct {
	maxItems int

	mu    sync.Mutex
	items []Alert
}

// NewRingNotifier builds a bounded notification buffer (defaults to 100 items).
func NewRingNotifier(maxItems int) *RingNotifier {
	if maxItems <= 0 {
		maxItems = 100
	}
	return &RingNotifier{maxItems: maxItems}
}

// Notify appends alert into the bounded ring buffer.
func (r *RingNotifier) Notify(ctx context.Context, alert Alert) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items = append(r.items, alert)
	if len(r.items) > r.maxItems {
		drop := len(r.items) - r.maxItems
		remaining := len(r.items) - drop
		copy(r.items, r.items[drop:])
		var zero Alert
		for i := remaining; i < len(r.items); i++ {
			r.items[i] = zero
		}
		r.items = r.items[:remaining]
	}
	return nil
}

// Recent returns a copy of buffered notifications.
func (r *RingNotifier) Recent() []Alert {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Alert, len(r.items))
	copy(out, r.items)
	return out
}
