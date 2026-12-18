package alerting_test

import (
	"context"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/alerting"
	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/recommendation"
)

type spyNotifier struct {
	alerts []alerting.Alert
}

func (s *spyNotifier) Notify(_ context.Context, a alerting.Alert) error {
	s.alerts = append(s.alerts, a)
	return nil
}

func TestLifecycleManagerDedupeCooldownDismissAndRecovery(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 15, 15, 0, 0, 0, time.UTC)
	id := metrics.ProcessIdentity{PID: 601, Name: "api", StartTime: t0.Add(-time.Hour), AppKey: "api"}

	spy := &spyNotifier{}
	var dismissedIncident string
	mgr := alerting.NewLifecycleManager(alerting.ManagerOptions{
		Cooldown:  5 * time.Minute,
		Notifiers: []alerting.Notifier{spy},
		OnDismiss: func(_ context.Context, incidentID, _ string, _ time.Time) error {
			dismissedIncident = incidentID
			return nil
		},
	})

	sig := detection.Signal{
		Process:        id,
		Classification: detection.ClassTemporarySpike,
		DetectedAt:     t0,
	}
	rec := recommendation.Recommendation{ID: "rec-1", IncidentID: "inc-1"}

	// 1. Initial trigger notifies once.
	a1, notify, err := mgr.Process(ctx, sig, rec)
	if err != nil || !notify || a1.State != alerting.AlertActive {
		t.Fatalf("expected initial active notify, notify=%v err=%v", notify, err)
	}

	// 2. Duplicate within cooldown does NOT re-notify.
	sigDup := sig
	sigDup.DetectedAt = t0.Add(time.Minute)
	if _, notify, err := mgr.Process(ctx, sigDup, rec); err != nil || notify {
		t.Fatalf("expected duplicate within cooldown to be suppressed, notify=%v err=%v", notify, err)
	}

	// 3. Escalation bypasses cooldown and notifies.
	sigEsc := sig
	sigEsc.Classification = detection.ClassPotentialLeak
	sigEsc.DetectedAt = t0.Add(2 * time.Minute)
	if _, notify, err := mgr.Process(ctx, sigEsc, rec); err != nil || !notify {
		t.Fatalf("expected escalation to bypass cooldown, notify=%v err=%v", notify, err)
	}

	// 4. Dismissal suppresses active alerts and invokes persistence hook.
	if err := mgr.Dismiss(ctx, a1.ID, "expected batch job"); err != nil {
		t.Fatalf("Dismiss failed: %v", err)
	}
	if dismissedIncident != "inc-1" {
		t.Fatalf("expected OnDismiss hook for inc-1, got %q", dismissedIncident)
	}
	active, _ := mgr.ListActive(ctx)
	if len(active) != 0 {
		t.Fatalf("expected 0 active alerts after dismissal, got %d", len(active))
	}

	// 5. Same signal during dismissal cooldown remains suppressed.
	sigAfterDismiss := sigEsc
	sigAfterDismiss.DetectedAt = t0.Add(3 * time.Minute)
	if _, notify, err := mgr.Process(ctx, sigAfterDismiss, rec); err != nil || notify {
		t.Fatalf("expected dismissed alert within cooldown not to re-notify")
	}

	// 6. Different process on reused PID gets a distinct alert and notifies cleanly.
	idReused := id
	idReused.StartTime = t0.Add(10 * time.Second)
	sigReused := sig
	sigReused.Process = idReused
	sigReused.DetectedAt = t0.Add(4 * time.Minute)
	a2, notify, err := mgr.Process(ctx, sigReused, recommendation.Recommendation{ID: "rec-2", IncidentID: "inc-2"})
	if err != nil || !notify || a2.ID == a1.ID {
		t.Fatalf("expected new alert on PID reuse, notify=%v a1=%s a2=%s", notify, a1.ID, a2.ID)
	}

	// 7. Recovery transitions active alert to recovered and notifies once.
	sigRec := sigReused
	sigRec.Recovered = true
	sigRec.DetectedAt = t0.Add(5 * time.Minute)
	aRec, notify, err := mgr.Process(ctx, sigRec, recommendation.Recommendation{ID: "rec-2", IncidentID: "inc-2"})
	if err != nil || !notify || aRec.State != alerting.AlertRecovered {
		t.Fatalf("expected recovery transition, notify=%v state=%s err=%v", notify, aRec.State, err)
	}
	if len(spy.alerts) != 4 {
		t.Fatalf("expected 4 total notifications (init, esc, reused, recovery), got %d", len(spy.alerts))
	}
}

func TestLifecycleManagerBoundsStoredAlerts(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	mgr := alerting.NewLifecycleManager(alerting.ManagerOptions{Cooldown: time.Minute})

	for i := 0; i < 1100; i++ {
		id := metrics.ProcessIdentity{PID: int32(1000 + i), PPID: 1, Name: "ephemeral", StartTime: t0, AppKey: "ephemeral"}
		sig := detection.Signal{Process: id, Classification: detection.ClassTemporarySpike, DetectedAt: t0.Add(time.Duration(i) * time.Second)}
		if _, _, err := mgr.Process(ctx, sig, recommendation.Recommendation{ID: "rec", IncidentID: "inc"}); err != nil {
			t.Fatalf("Process %d: %v", i, err)
		}
	}
	active, err := mgr.ListActive(ctx)
	if err != nil {
		t.Fatalf("ListActive: %v", err)
	}
	if len(active) > 1000 {
		t.Fatalf("expected active alerts bounded <= 1000, got %d", len(active))
	}
}
