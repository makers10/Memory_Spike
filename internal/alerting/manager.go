package alerting

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/recommendation"
)

const defaultMaxAlerts = 1000

// DismissHook persists incident dismissal state when a user dismisses an alert.
type DismissHook func(ctx context.Context, incidentID string, reason string, at time.Time) error

// ManagerOptions configures cooldown, notifiers, and dismissal hooks.
type ManagerOptions struct {
	Cooldown  time.Duration
	Notifiers []Notifier
	OnDismiss DismissHook
	Logger    *slog.Logger
}

// LifecycleManager implements alerting.Manager with PID-identity-safe deduplication,
// cooldown suppression, recovery transitions, and user dismissal.
type LifecycleManager struct {
	opts ManagerOptions

	mu       sync.Mutex
	byDedupe map[string]*Alert
	byID     map[string]*Alert
	seq      uint64
}

// NewLifecycleManager builds a thread-safe alert lifecycle manager.
func NewLifecycleManager(opts ManagerOptions) *LifecycleManager {
	if opts.Cooldown <= 0 {
		opts.Cooldown = 15 * time.Minute
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &LifecycleManager{
		opts:     opts,
		byDedupe: make(map[string]*Alert),
		byID:     make(map[string]*Alert),
	}
}

// Process deduplicates signals, enforces cooldown/dismissal suppression, and dispatches notifications.
func (m *LifecycleManager) Process(
	ctx context.Context,
	signal detection.Signal,
	rec recommendation.Recommendation,
) (Alert, bool, error) {
	if err := ctx.Err(); err != nil {
		return Alert{}, false, err
	}

	now := signal.DetectedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	key := dedupeKey(signal.Process)

	m.mu.Lock()
	existing, exists := m.byDedupe[key]
	if exists && !existing.Signal.Process.Matches(signal.Process) {
		exists = false
		existing = nil
	}

	if signal.Recovered {
		if !exists || existing.State != AlertActive {
			m.mu.Unlock()
			return Alert{}, false, nil
		}
		existing.State = AlertRecovered
		existing.Signal = signal
		existing.Recommendation = rec
		existing.LastUpdatedAt = now
		snap := *existing
		m.mu.Unlock()
		m.dispatch(ctx, snap)
		return snap, true, nil
	}

	if exists && existing.State == AlertDismissed {
		if now.Before(existing.CooldownUntil) {
			m.mu.Unlock()
			return *existing, false, nil
		}
		// Cooldown expired after dismissal; allow fresh evaluation if issue persists.
	}

	if exists && existing.State == AlertActive {
		prevClass := existing.Signal.Classification
		escalated := classRank(signal.Classification) > classRank(prevClass)
		cooldownElapsed := !now.Before(existing.CooldownUntil)
		if !escalated && !cooldownElapsed {
			existing.LastUpdatedAt = now
			existing.Signal = signal
			// Preserve highest observed severity class during cooldown window.
			if classRank(prevClass) > classRank(existing.Signal.Classification) {
				existing.Signal.Classification = prevClass
			}
			snap := *existing
			m.mu.Unlock()
			return snap, false, nil
		}
		existing.Signal = signal
		existing.Recommendation = rec
		existing.LastUpdatedAt = now
		existing.CooldownUntil = now.Add(m.opts.Cooldown)
		snap := *existing
		m.mu.Unlock()
		m.dispatch(ctx, snap)
		return snap, true, nil
	}

	if len(m.byID) >= defaultMaxAlerts {
		m.evictOldestAlertLocked()
	}
	m.seq++
	id := fmt.Sprintf("alert-%d-%d", signal.Process.PID, m.seq)
	a := &Alert{
		ID:             id,
		DedupeKey:      key,
		State:          AlertActive,
		Signal:         signal,
		Recommendation: rec,
		FirstSeenAt:    now,
		LastUpdatedAt:  now,
		CooldownUntil:  now.Add(m.opts.Cooldown),
	}
	m.byDedupe[key] = a
	m.byID[id] = a
	snap := *a
	m.mu.Unlock()

	m.dispatch(ctx, snap)
	return snap, true, nil
}

// Dismiss marks an alert as user-dismissed and invokes any persistence hook.
func (m *LifecycleManager) Dismiss(ctx context.Context, alertID string, reason string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if alertID == "" {
		return errors.New("alertID must be non-empty")
	}

	now := time.Now().UTC()
	m.mu.Lock()
	a, ok := m.byID[alertID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("alert %q not found", alertID)
	}
	prevState := a.State
	prevReason := a.DismissReason
	prevUpdated := a.LastUpdatedAt
	prevCooldown := a.CooldownUntil
	a.State = AlertDismissed
	a.DismissReason = reason
	a.LastUpdatedAt = now
	if a.CooldownUntil.Before(now.Add(m.opts.Cooldown)) {
		a.CooldownUntil = now.Add(m.opts.Cooldown)
	}
	incidentID := a.Recommendation.IncidentID
	m.mu.Unlock()

	if m.opts.OnDismiss != nil && incidentID != "" {
		if err := m.opts.OnDismiss(ctx, incidentID, reason, now); err != nil {
			m.mu.Lock()
			if cur, stillExists := m.byID[alertID]; stillExists && cur == a {
				a.State = prevState
				a.DismissReason = prevReason
				a.LastUpdatedAt = prevUpdated
				a.CooldownUntil = prevCooldown
			}
			m.mu.Unlock()
			return err
		}
	}
	return nil
}

// ListActive returns currently active alerts ordered by FirstSeenAt ascending.
func (m *LifecycleManager) ListActive(ctx context.Context) ([]Alert, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []Alert
	for _, a := range m.byID {
		if a.State == AlertActive {
			out = append(out, *a)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].FirstSeenAt.Before(out[j].FirstSeenAt)
	})
	return out, nil
}

// Reset clears all in-memory alerts and deduplication state.
func (m *LifecycleManager) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.byDedupe = make(map[string]*Alert)
	m.byID = make(map[string]*Alert)
	m.seq = 0
}

func (m *LifecycleManager) evictOldestAlertLocked() {
	var victim *Alert
	victimInactive := false
	for _, a := range m.byID {
		inactive := a.State != AlertActive
		if victim == nil || (inactive && !victimInactive) || (inactive == victimInactive && a.LastUpdatedAt.Before(victim.LastUpdatedAt)) {
			victim = a
			victimInactive = inactive
		}
	}
	if victim != nil {
		delete(m.byID, victim.ID)
		if cur, ok := m.byDedupe[victim.DedupeKey]; ok && cur == victim {
			delete(m.byDedupe, victim.DedupeKey)
		}
	}
}

func (m *LifecycleManager) dispatch(ctx context.Context, a Alert) {
	for _, n := range m.opts.Notifiers {
		if n == nil {
			continue
		}
		if err := n.Notify(ctx, a); err != nil {
			m.opts.Logger.Warn("alert notifier warning", "alert_id", a.ID, "error", err)
		}
	}
}

func dedupeKey(id metrics.ProcessIdentity) string {
	return fmt.Sprintf("%d:%s", id.PID, id.Name)
}

func classRank(c detection.Classification) int {
	switch c {
	case detection.ClassTemporarySpike:
		return 1
	case detection.ClassSustainedHighUsage:
		return 2
	case detection.ClassContinuousGrowth:
		return 3
	case detection.ClassPotentialLeak:
		return 4
	default:
		return 0
	}
}
