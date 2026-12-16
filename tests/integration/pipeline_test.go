package integration_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/alerting"
	"github.com/memory-spike/memguard/internal/analyzer"
	"github.com/memory-spike/memguard/internal/approval"
	"github.com/memory-spike/memguard/internal/audit"
	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/investigation"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/prediction"
	"github.com/memory-spike/memguard/internal/process"
	"github.com/memory-spike/memguard/internal/recommendation"
	"github.com/memory-spike/memguard/internal/storage"
	"github.com/memory-spike/memguard/tests/mocks"
)

const mib = uint64(1024 * 1024)

func TestFullMonitorToApprovalPipelineDeterministic(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Storage.DatabasePath = filepath.Join(dir, "e2e.db")
	cfg.Approval.AuditLogPath = filepath.Join(dir, "e2e-audit.jsonl")
	cfg.Detection.MovingAverageWindow = 4
	cfg.Detection.ConsecutiveSamplesRequired = 3
	cfg.Detection.SustainedHighDuration = 2 * time.Minute

	store, err := storage.NewSQLiteStore(cfg.Storage)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	auditLog, err := audit.NewFileLogger(cfg.Approval.AuditLogPath)
	if err != nil {
		t.Fatalf("NewFileLogger: %v", err)
	}

	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	procStart := t0.Add(-30 * time.Minute)
	target := metrics.ProcessIdentity{PID: 4242, PPID: 1, Name: "leaky-worker", StartTime: procStart, AppKey: "leaky-worker"}

	var steps []mocks.Step
	for i := 0; i < 12; i++ {
		ts := t0.Add(time.Duration(i) * 30 * time.Second)
		mem := (100 + uint64(i)*12) * mib
		if i < 4 {
			mem = 100 * mib
		}
		steps = append(steps, mocks.Step{
			System: metrics.SystemResourceMetrics{
				Timestamp: ts,
				Platform:  metrics.PlatformLinux,
				Memory: metrics.SystemMemoryMetrics{
					TotalRAMBytes:         4096 * mib,
					UsedRAMBytes:          2048 * mib,
					AvailableRAMBytes:     2048 * mib,
					MemoryPressurePercent: 50.0,
				},
			},
			Processes: []metrics.ProcessMetrics{
				{
					Identity: target,
					Memory: metrics.ProcessMemoryMetrics{
						RSSBytes:    metrics.Uint64Ptr(mem),
						VMSBytes:    metrics.Uint64Ptr(mem * 2),
						PrimaryKind: metrics.MetricRSS,
					},
					CPUPercent: 18.0,
					SampledAt:  ts,
				},
			},
		})
	}

	mc := mocks.NewMockCollector(metrics.PlatformLinux, steps)
	snapCol, err := collector.NewDefaultSnapshotCollector(mc, nil, nil)
	if err != nil {
		t.Fatalf("NewDefaultSnapshotCollector: %v", err)
	}

	learner := baseline.NewStatisticalLearner(cfg.Baseline, store)
	guardCfg := detection.DefaultGuardConfig(cfg.Detection)
	guardCfg.StartupGraceDuration = time.Minute
	guardCfg.MinObservationDurationForLeak = 2 * time.Minute
	det := detection.NewFalsePositiveGuard(
		detection.NewStatisticalDetector(cfg.Detection, detection.Options{
			BaselineLookup:     learner.GetBaseline,
			MinLeakObservation: guardCfg.MinObservationDurationForLeak,
		}),
		guardCfg,
	)
	inv := investigation.NewEvidenceInvestigator(investigation.Options{HistoryLookup: store.QueryProcessHistory})
	la := analyzer.NewTrendLeakAnalyzer(analyzer.DefaultConfig())
	pred := prediction.NewTrendPredictor(prediction.DefaultConfig())
	recBuilder := recommendation.NewBuilder(cfg.Approval.Mode, cfg.Detection.SystemPressureThresholdPct)
	alertMgr := alerting.NewLifecycleManager(alerting.ManagerOptions{Cooldown: cfg.Detection.AlertCooldown})
	gw := approval.NewSafeGateway(cfg.Approval, process.NewLiveIdentityValidator(mc), auditLog, approval.DefaultReadOnlyExecutors(mc), nil)

	var lastRec recommendation.Recommendation
	var lastSignal *detection.Signal

	for i := range steps {
		snap, err := snapCol.CollectSnapshot(ctx)
		if err != nil {
			t.Fatalf("CollectSnapshot %d: %v", i, err)
		}
		snap.CollectedAt = steps[i].System.Timestamp
		_ = store.WriteSnapshotBatch(ctx, []metrics.MetricSnapshot{snap})
		for _, p := range snap.Processes {
			_ = learner.Observe(ctx, p)
		}
		_ = pred.ObserveSnapshot(ctx, snap)

		sigs, err := det.Evaluate(ctx, snap)
		if err != nil {
			t.Fatalf("Evaluate %d: %v", i, err)
		}
		for _, s := range sigs {
			sigCopy := s
			lastSignal = &sigCopy
			rep, err := inv.Investigate(ctx, s, snap)
			if err != nil {
				t.Fatalf("Investigate: %v", err)
			}
			hist, _ := store.QueryProcessHistory(ctx, s.Process.AppKey, rep.CreatedAt.Add(-time.Hour), 200)
			assess, err := la.Analyze(ctx, rep, hist)
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			pVal, _ := pred.PredictProcess(ctx, s.Process, 15*time.Minute)
			rec, err := recBuilder.Build(ctx, rep, assess, &pVal)
			if err != nil {
				t.Fatalf("Build rec: %v", err)
			}
			lastRec = rec
			_, _, _ = alertMgr.Process(ctx, s, rec)
		}
	}

	if lastSignal == nil || lastRec.ID == "" {
		t.Fatalf("expected detection signal and recommendation from spike stream")
	}
	if err := lastRec.Validate(); err != nil {
		t.Fatalf("recommendation failed 9-question validation: %v", err)
	}

	// Propose, explicitly approve, and execute read-only inspection via gateway.
	prop := approval.ActionProposal{
		ProposalID:     "prop-e2e-1",
		IncidentID:     lastRec.IncidentID,
		ActionKind:     "inspect_diagnostics",
		TargetProcess:  target,
		Summary:        "Inspect leaky-worker diagnostics",
		ExpectedImpact: "Zero impact",
		PossibleRisks:  "None",
		ReadOnly:       true,
	}
	if err := gw.Propose(ctx, prop); err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if err := gw.Decide(ctx, approval.ApprovalDecision{
		ProposalID: prop.ProposalID,
		Status:     approval.StatusApproved,
		ApprovedBy: "e2e-operator",
	}); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	res, err := gw.ExecuteApproved(ctx, prop.ProposalID)
	if err != nil || res.Status != approval.StatusExecuted || !res.IdentityVerified {
		t.Fatalf("ExecuteApproved failed: res=%+v err=%v", res, err)
	}
	if err := auditLog.VerifyIntegrity(ctx); err != nil {
		t.Fatalf("audit integrity failed: %v", err)
	}
}
