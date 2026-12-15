package approval_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/approval"
	"github.com/memory-spike/memguard/internal/audit"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/process"
	"github.com/memory-spike/memguard/tests/mocks"
)

type fakeClock struct {
	now time.Time
}

func (f *fakeClock) Now() time.Time { return f.now }

func TestSafeGatewayApprovalExecutionPIDReuseAndStaleTTL(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 15, 17, 0, 0, 0, time.UTC)
	clk := &fakeClock{now: t0}

	auditLog, err := audit.NewFileLogger(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatalf("NewFileLogger: %v", err)
	}

	target := metrics.ProcessIdentity{PID: 701, PPID: 1, Name: "worker.exe", StartTime: t0.Add(-time.Hour), AppKey: "worker.exe"}
	mc := mocks.NewMockCollector(metrics.PlatformWindows, []mocks.Step{
		{
			Processes: []metrics.ProcessMetrics{
				{
					Identity: target,
					Memory:   metrics.ProcessMemoryMetrics{PrivateBytes: metrics.Uint64Ptr(100 * 1024 * 1024), PrimaryKind: metrics.MetricPrivateBytes},
				},
			},
		},
	})
	validator := process.NewLiveIdentityValidator(mc)
	cfg := config.DefaultConfig().Approval
	cfg.ApprovalTTL = 5 * time.Minute

	gw := approval.NewSafeGateway(cfg, validator, auditLog, approval.DefaultReadOnlyExecutors(mc), clk.Now)

	// 1. Propose read-only diagnostic; executing without approval MUST fail.
	prop1 := approval.ActionProposal{
		ProposalID:     "prop-1",
		IncidentID:     "inc-1",
		ActionKind:     "inspect_diagnostics",
		TargetProcess:  target,
		Summary:        "Inspect worker memory breakdown",
		ExpectedImpact: "Zero disruption",
		PossibleRisks:  "None",
		ReadOnly:       true,
	}
	if err := gw.Propose(ctx, prop1); err != nil {
		t.Fatalf("Propose 1: %v", err)
	}
	if _, err := gw.ExecuteApproved(ctx, "prop-1"); !errors.Is(err, approval.ErrApprovalRequired) {
		t.Fatalf("expected ErrApprovalRequired before approval, got %v", err)
	}

	// 2. Approve and execute within TTL with matching live PID identity -> succeeds.
	if err := gw.Decide(ctx, approval.ApprovalDecision{
		ProposalID: "prop-1",
		Status:     approval.StatusApproved,
		ApprovedBy: "admin-user",
		Reason:     "confirm diagnostics",
	}); err != nil {
		t.Fatalf("Decide 1: %v", err)
	}
	res1, err := gw.ExecuteApproved(ctx, "prop-1")
	if err != nil || res1.Status != approval.StatusExecuted || !res1.IdentityVerified {
		t.Fatalf("expected successful execution, res=%+v err=%v", res1, err)
	}

	// Replay of already-executed proposal must fail.
	if _, err := gw.ExecuteApproved(ctx, "prop-1"); !errors.Is(err, approval.ErrAlreadyFinalized) {
		t.Fatalf("expected ErrAlreadyFinalized on replay, got %v", err)
	}

	// 3. Stale approval rejection after TTL expires.
	prop2 := prop1
	prop2.ProposalID = "prop-2"
	if err := gw.Propose(ctx, prop2); err != nil {
		t.Fatalf("Propose 2: %v", err)
	}
	if err := gw.Decide(ctx, approval.ApprovalDecision{
		ProposalID: "prop-2",
		Status:     approval.StatusApproved,
		ApprovedBy: "admin-user",
	}); err != nil {
		t.Fatalf("Decide 2: %v", err)
	}
	clk.now = clk.now.Add(6 * time.Minute) // past 5m TTL
	res2, err := gw.ExecuteApproved(ctx, "prop-2")
	if !errors.Is(err, approval.ErrApprovalStale) || !res2.StaleRejected || res2.Status != approval.StatusExpired {
		t.Fatalf("expected stale rejection, res=%+v err=%v", res2, err)
	}

	// 4. PID reuse protection: live process on PID 701 now has a newer StartTime -> MUST reject!
	reused := target
	reused.StartTime = clk.now.Add(-5 * time.Second)
	mcReused := mocks.NewMockCollector(metrics.PlatformWindows, []mocks.Step{
		{
			Processes: []metrics.ProcessMetrics{
				{Identity: reused, Memory: metrics.ProcessMemoryMetrics{PrivateBytes: metrics.Uint64Ptr(50 * 1024 * 1024), PrimaryKind: metrics.MetricPrivateBytes}},
			},
		},
	})
	gwReused := approval.NewSafeGateway(cfg, process.NewLiveIdentityValidator(mcReused), auditLog, approval.DefaultReadOnlyExecutors(mcReused), clk.Now)
	prop3 := prop1
	prop3.ProposalID = "prop-3"
	prop3.CreatedAt = clk.now
	prop3.ExpiresAt = clk.now.Add(5 * time.Minute)
	if err := gwReused.Propose(ctx, prop3); err != nil {
		t.Fatalf("Propose 3: %v", err)
	}
	if err := gwReused.Decide(ctx, approval.ApprovalDecision{
		ProposalID: "prop-3",
		Status:     approval.StatusApproved,
		ApprovedBy: "admin-user",
	}); err != nil {
		t.Fatalf("Decide 3: %v", err)
	}
	res3, err := gwReused.ExecuteApproved(ctx, "prop-3")
	if !errors.Is(err, approval.ErrPIDIdentityMismatch) || res3.IdentityVerified {
		t.Fatalf("expected PID reuse rejection, res=%+v err=%v", res3, err)
	}

	// 5. Read-only mode blocks impactful non-read-only actions even if approved.
	prop4 := prop3
	prop4.ProposalID = "prop-4"
	prop4.ReadOnly = false
	prop4.ActionKind = "terminate_process"
	if err := gwReused.Propose(ctx, prop4); err != nil {
		t.Fatalf("Propose 4: %v", err)
	}
	if err := gwReused.Decide(ctx, approval.ApprovalDecision{
		ProposalID: "prop-4",
		Status:     approval.StatusApproved,
		ApprovedBy: "admin-user",
	}); err != nil {
		t.Fatalf("Decide 4: %v", err)
	}
	if _, err := gwReused.ExecuteApproved(ctx, "prop-4"); !errors.Is(err, approval.ErrReadOnlyMode) {
		t.Fatalf("expected ErrReadOnlyMode for destructive action in read_only mode, got %v", err)
	}

	// Confirm append-only audit trail recorded all events cleanly with intact hash chain.
	if err := auditLog.VerifyIntegrity(ctx); err != nil {
		t.Fatalf("audit integrity failed: %v", err)
	}
	records, err := auditLog.Query(ctx, time.Time{}, 100)
	if err != nil || len(records) < 8 {
		t.Fatalf("expected >=8 audit records, got %d err=%v", len(records), err)
	}
}
