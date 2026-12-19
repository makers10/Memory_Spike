package approval_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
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

func TestSafeGatewaySecurityBoundariesAndValidation(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	clk := &fakeClock{now: t0}

	auditLog, err := audit.NewFileLogger(filepath.Join(t.TempDir(), "audit-sec.jsonl"))
	if err != nil {
		t.Fatalf("NewFileLogger: %v", err)
	}

	target := metrics.ProcessIdentity{PID: 901, PPID: 1, Name: "cache.exe", StartTime: t0.Add(-30 * time.Minute), AppKey: "cache.exe"}
	mc := mocks.NewMockCollector(metrics.PlatformWindows, []mocks.Step{
		{
			Processes: []metrics.ProcessMetrics{
				{
					Identity: target,
					Memory:   metrics.ProcessMemoryMetrics{PrivateBytes: metrics.Uint64Ptr(64 * 1024 * 1024), PrimaryKind: metrics.MetricPrivateBytes},
				},
			},
		},
	})

	// Test in Assisted mode with AllowProcessTermination=false to confirm termination stays blocked.
	cfg := config.DefaultConfig().Approval
	cfg.Mode = config.ModeAssisted
	cfg.AllowProcessTermination = false
	cfg.ApprovalTTL = 5 * time.Minute
	gw := approval.NewSafeGateway(cfg, process.NewLiveIdentityValidator(mc), auditLog, approval.DefaultReadOnlyExecutors(mc), clk.Now)

	// Input validation checks.
	if err := gw.Propose(ctx, approval.ActionProposal{}); err == nil {
		t.Fatalf("expected error for empty proposal")
	}
	baseProp := approval.ActionProposal{
		ProposalID:     "sec-1",
		IncidentID:     "inc-sec",
		ActionKind:     "run_shell_command",
		TargetProcess:  target,
		Summary:        "Arbitrary command",
		ExpectedImpact: "High",
		PossibleRisks:  "RCE",
		ReadOnly:       true,
	}
	if err := gw.Propose(ctx, baseProp); err != nil {
		t.Fatalf("Propose sec-1: %v", err)
	}
	if err := gw.Propose(ctx, baseProp); err == nil {
		t.Fatalf("expected duplicate proposal_id rejection")
	}
	if err := gw.Decide(ctx, approval.ApprovalDecision{ProposalID: "sec-1", Status: approval.StatusApproved, ApprovedBy: "op"}); err != nil {
		t.Fatalf("Decide sec-1: %v", err)
	}
	if _, err := gw.ExecuteApproved(ctx, "sec-1"); !errors.Is(err, approval.ErrUnsupportedAction) {
		t.Fatalf("expected ErrUnsupportedAction for unallowlisted ActionKind, got %v", err)
	}

	// Termination remains blocked even in ModeAssisted when AllowProcessTermination=false.
	termProp := baseProp
	termProp.ProposalID = "sec-term"
	termProp.ActionKind = "kill_process"
	termProp.ReadOnly = false
	if err := gw.Propose(ctx, termProp); err != nil {
		t.Fatalf("Propose sec-term: %v", err)
	}
	_ = gw.Decide(ctx, approval.ApprovalDecision{ProposalID: "sec-term", Status: approval.StatusApproved, ApprovedBy: "op"})
	if _, err := gw.ExecuteApproved(ctx, "sec-term"); !errors.Is(err, approval.ErrTerminationDisabled) {
		t.Fatalf("expected ErrTerminationDisabled, got %v", err)
	}

	// Process name mismatch on same PID + StartTime must fail live identity verification.
	mismatchTarget := target
	mismatchTarget.Name = "different.exe"
	nameMismatchProp := baseProp
	nameMismatchProp.ProposalID = "sec-name-mismatch"
	nameMismatchProp.ActionKind = "inspect_diagnostics"
	nameMismatchProp.TargetProcess = mismatchTarget
	if err := gw.Propose(ctx, nameMismatchProp); err != nil {
		t.Fatalf("Propose sec-name-mismatch: %v", err)
	}
	_ = gw.Decide(ctx, approval.ApprovalDecision{ProposalID: "sec-name-mismatch", Status: approval.StatusApproved, ApprovedBy: "op"})
	if _, err := gw.ExecuteApproved(ctx, "sec-name-mismatch"); !errors.Is(err, approval.ErrPIDIdentityMismatch) {
		t.Fatalf("expected ErrPIDIdentityMismatch on name mismatch, got %v", err)
	}

	// Rejected proposal cannot be executed afterward.
	rejProp := baseProp
	rejProp.ProposalID = "sec-rejected"
	rejProp.ActionKind = "observe_trend"
	_ = gw.Propose(ctx, rejProp)
	_ = gw.Decide(ctx, approval.ApprovalDecision{ProposalID: "sec-rejected", Status: approval.StatusRejected, ApprovedBy: "op"})
	if _, err := gw.ExecuteApproved(ctx, "sec-rejected"); !errors.Is(err, approval.ErrAlreadyFinalized) {
		t.Fatalf("expected ErrAlreadyFinalized on rejected proposal, got %v", err)
	}

	// Stale Decide after TTL expiration returns ErrApprovalStale.
	staleProp := baseProp
	staleProp.ProposalID = "sec-stale-decide"
	staleProp.ActionKind = "observe_trend"
	_ = gw.Propose(ctx, staleProp)
	clk.now = clk.now.Add(6 * time.Minute)
	if err := gw.Decide(ctx, approval.ApprovalDecision{ProposalID: "sec-stale-decide", Status: approval.StatusApproved, ApprovedBy: "op"}); !errors.Is(err, approval.ErrApprovalStale) {
		t.Fatalf("expected ErrApprovalStale on expired Decide, got %v", err)
	}

	if err := auditLog.VerifyIntegrity(ctx); err != nil {
		t.Fatalf("audit integrity failed: %v", err)
	}
}

func TestSafeGatewayClampsFutureCreatedAtAndBoundsProposals(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	clk := &fakeClock{now: t0}

	target := metrics.ProcessIdentity{PID: 404, PPID: 1, Name: "worker", StartTime: t0.Add(-time.Hour), AppKey: "worker"}
	mc := mocks.NewMockCollector(metrics.PlatformLinux, []mocks.Step{
		{Processes: []metrics.ProcessMetrics{{Identity: target, Memory: metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(32 * 1024 * 1024), PrimaryKind: metrics.MetricRSS}}}},
	})
	cfg := config.DefaultConfig().Approval
	cfg.ApprovalTTL = 5 * time.Minute
	gw := approval.NewSafeGateway(cfg, process.NewLiveIdentityValidator(mc), nil, approval.DefaultReadOnlyExecutors(mc), clk.Now)

	// BUG-009: A future CreatedAt must be clamped to now so ApprovalTTL cannot be extended.
	futureProp := approval.ActionProposal{
		ProposalID:     "future-prop",
		IncidentID:     "inc-fut",
		ActionKind:     "observe_trend",
		TargetProcess:  target,
		Summary:        "Future test",
		ExpectedImpact: "None",
		PossibleRisks:  "None",
		ReadOnly:       true,
		CreatedAt:      t0.Add(2 * time.Hour),
		ExpiresAt:      t0.Add(3 * time.Hour),
	}
	if err := gw.Propose(ctx, futureProp); err != nil {
		t.Fatalf("Propose future-prop: %v", err)
	}
	clk.now = t0.Add(6 * time.Minute)
	if err := gw.Decide(ctx, approval.ApprovalDecision{ProposalID: "future-prop", Status: approval.StatusApproved, ApprovedBy: "op"}); !errors.Is(err, approval.ErrApprovalStale) {
		t.Fatalf("expected future CreatedAt to be clamped and expire after 5m TTL, got %v", err)
	}

	// BUG-005: Proposing >1000 proposals remains bounded and succeeds without unbounded growth.
	for i := 0; i < 1050; i++ {
		p := futureProp
		p.ProposalID = "bulk-" + string(rune('A'+i%26)) + "-" + time.Duration(i).String()
		p.CreatedAt = t0.Add(6 * time.Minute)
		p.ExpiresAt = time.Time{}
		if err := gw.Propose(ctx, p); err != nil {
			t.Fatalf("Propose bulk %d: %v", i, err)
		}
	}
	pending, err := gw.ListPending(ctx)
	if err != nil || len(pending) > 1000 {
		t.Fatalf("expected pending bounded <= 1000, got %d err=%v", len(pending), err)
	}
}

type blockingExecutor struct {
	started chan struct{}
	release chan struct{}
	calls   atomic.Int32
	once    sync.Once
}

func (b *blockingExecutor) Execute(_ context.Context, _ approval.ActionProposal) (string, error) {
	b.calls.Add(1)
	b.once.Do(func() { close(b.started) })
	<-b.release
	return "done", nil
}

func TestSafeGatewayConcurrentExecuteApprovedRunsOnce(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	clk := &fakeClock{now: t0}

	target := metrics.ProcessIdentity{PID: 515, PPID: 1, Name: "worker", StartTime: t0.Add(-time.Hour), AppKey: "worker"}
	mc := mocks.NewMockCollector(metrics.PlatformLinux, []mocks.Step{
		{Processes: []metrics.ProcessMetrics{{Identity: target, Memory: metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(32 * 1024 * 1024), PrimaryKind: metrics.MetricRSS}}}},
	})
	exec := &blockingExecutor{started: make(chan struct{}), release: make(chan struct{})}
	cfg := config.DefaultConfig().Approval
	cfg.ApprovalTTL = 5 * time.Minute
	gw := approval.NewSafeGateway(cfg, process.NewLiveIdentityValidator(mc), nil, map[string]approval.ActionExecutor{
		"inspect_diagnostics": exec,
	}, clk.Now)

	prop := approval.ActionProposal{
		ProposalID:     "race-1",
		IncidentID:     "inc-race",
		ActionKind:     "inspect_diagnostics",
		TargetProcess:  target,
		Summary:        "Race test",
		ExpectedImpact: "None",
		PossibleRisks:  "None",
		ReadOnly:       true,
	}
	if err := gw.Propose(ctx, prop); err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if err := gw.Decide(ctx, approval.ApprovalDecision{ProposalID: "race-1", Status: approval.StatusApproved, ApprovedBy: "op"}); err != nil {
		t.Fatalf("Decide: %v", err)
	}

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := gw.ExecuteApproved(ctx, "race-1")
		errCh <- err
	}()
	<-exec.started

	_, err2 := gw.ExecuteApproved(ctx, "race-1")
	errCh <- err2
	close(exec.release)
	wg.Wait()
	close(errCh)

	if exec.calls.Load() != 1 {
		t.Fatalf("expected executor to run exactly once, got %d", exec.calls.Load())
	}
	var successes, replays int
	for err := range errCh {
		if err == nil {
			successes++
		} else if errors.Is(err, approval.ErrAlreadyFinalized) {
			replays++
		} else {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if successes != 1 || replays != 1 {
		t.Fatalf("expected 1 success and 1 replay rejection, got successes=%d replays=%d", successes, replays)
	}
}

type toctouProcessCollector struct {
	calls  atomic.Int32
	first  metrics.ProcessMetrics
	second metrics.ProcessMetrics
}

func (c *toctouProcessCollector) CollectProcesses(_ context.Context) ([]metrics.ProcessMetrics, error) {
	if c.calls.Add(1) == 1 {
		return []metrics.ProcessMetrics{c.first}, nil
	}
	return []metrics.ProcessMetrics{c.second}, nil
}

func (c *toctouProcessCollector) CollectProcessByPID(_ context.Context, _ int32) (metrics.ProcessMetrics, error) {
	if c.calls.Add(1) == 1 {
		return c.first, nil
	}
	return c.second, nil
}

func TestInspectProcessExecutorRejectsPIDReuseTOCTOU(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 19, 12, 30, 0, 0, time.UTC)
	clk := &fakeClock{now: t0}

	orig := metrics.ProcessIdentity{PID: 515, PPID: 1, Name: "worker.exe", StartTime: t0.Add(-time.Hour), AppKey: "worker.exe"}
	reused := orig
	reused.Name = "unrelated.exe"
	reused.StartTime = t0.Add(-2 * time.Second)

	col := &toctouProcessCollector{
		first:  metrics.ProcessMetrics{Identity: orig, Memory: metrics.ProcessMemoryMetrics{PrivateBytes: metrics.Uint64Ptr(64 * 1024 * 1024), PrimaryKind: metrics.MetricPrivateBytes}},
		second: metrics.ProcessMetrics{Identity: reused, Memory: metrics.ProcessMemoryMetrics{PrivateBytes: metrics.Uint64Ptr(16 * 1024 * 1024), PrimaryKind: metrics.MetricPrivateBytes}},
	}
	cfg := config.DefaultConfig().Approval
	cfg.ApprovalTTL = 5 * time.Minute
	gw := approval.NewSafeGateway(cfg, process.NewLiveIdentityValidator(col), nil, approval.DefaultReadOnlyExecutors(col), clk.Now)

	prop := approval.ActionProposal{
		ProposalID:     "toctou-1",
		IncidentID:     "inc-toctou",
		ActionKind:     "inspect_diagnostics",
		TargetProcess:  orig,
		Summary:        "Inspect worker",
		ExpectedImpact: "None",
		PossibleRisks:  "None",
		ReadOnly:       true,
	}
	if err := gw.Propose(ctx, prop); err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if err := gw.Decide(ctx, approval.ApprovalDecision{ProposalID: "toctou-1", Status: approval.StatusApproved, ApprovedBy: "op"}); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	res, err := gw.ExecuteApproved(ctx, "toctou-1")
	if !errors.Is(err, approval.ErrPIDIdentityMismatch) || res.IdentityVerified || res.Status != approval.StatusFailed {
		t.Fatalf("expected ErrPIDIdentityMismatch with IdentityVerified=false, got res=%+v err=%v", res, err)
	}
}
