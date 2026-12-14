// Package alerting handles alert deduplication, cooldown enforcement, recovery updates,
// and user dismissal state without noisy alerting.
package alerting

import (
	"context"
	"time"

	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/recommendation"
)

// AlertState tracks the lifecycle of a user-facing incident notification.
type AlertState string

const (
	AlertActive    AlertState = "active"
	AlertRecovered AlertState = "recovered"
	AlertDismissed AlertState = "dismissed"
)

// Alert pairs a detection signal with its explainable recommendation and lifecycle state.
type Alert struct {
	ID             string                        `json:"id"`
	DedupeKey      string                        `json:"dedupe_key"`
	State          AlertState                    `json:"state"`
	Signal         detection.Signal              `json:"signal"`
	Recommendation recommendation.Recommendation `json:"recommendation"`
	FirstSeenAt    time.Time                     `json:"first_seen_at"`
	LastUpdatedAt  time.Time                     `json:"last_updated_at"`
	CooldownUntil  time.Time                     `json:"cooldown_until"`
	DismissReason  string                        `json:"dismiss_reason,omitempty"`
}

// Manager deduplicates alerts, enforces cooldowns, processes recoveries, and supports dismissal.
type Manager interface {
	Process(ctx context.Context, signal detection.Signal, rec recommendation.Recommendation) (Alert, bool, error)
	Dismiss(ctx context.Context, alertID string, reason string) error
	ListActive(ctx context.Context) ([]Alert, error)
}

// Notifier delivers non-destructive local notifications (UI/log/webhook if configured).
type Notifier interface {
	Notify(ctx context.Context, alert Alert) error
}
