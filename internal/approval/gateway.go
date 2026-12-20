package approval

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/memory-spike/memguard/internal/audit"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/process"
)

var (
	ErrProposalNotFound    = errors.New("approval proposal not found")
	ErrApprovalRequired    = errors.New("explicit user approval is required before execution")
	ErrApprovalStale       = errors.New("approval has expired and is rejected as stale")
	ErrPIDIdentityMismatch = errors.New("process identity mismatch (possible PID reuse or exit); action aborted")
	ErrReadOnlyMode        = errors.New("non-read-only action blocked in read_only mode")
	ErrTerminationDisabled = errors.New("automatic or gateway process termination is disabled")
	ErrAlreadyFinalized    = errors.New("proposal already finalized and cannot be replayed")
	ErrUnsupportedAction   = errors.New("no allowlisted executor registered for action kind")
)

const defaultMaxProposals = 1000

type proposalEntry struct {
	proposal  ActionProposal
	status    DecisionStatus
	decision  *ApprovalDecision
	executing bool
}

// SafeGateway enforces explicit user approval, TTL freshness, read-only posture,
// live PID-reuse verification, allowlisted execution, and append-only audit logging.
type SafeGateway struct {
	cfg       config.ApprovalConfig
	validator process.IdentityValidator
	auditLog  audit.Logger
	executors map[string]ActionExecutor
	nowFn     func() time.Time

	mu        sync.Mutex
	proposals map[string]*proposalEntry
}

// NewSafeGateway builds a human-in-the-loop approval gateway.
func NewSafeGateway(
	cfg config.ApprovalConfig,
	validator process.IdentityValidator,
	auditLog audit.Logger,
	executors map[string]ActionExecutor,
	nowFn func() time.Time,
) *SafeGateway {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	execCopy := make(map[string]ActionExecutor, len(executors))
	for k, v := range executors {
		if v != nil {
			execCopy[k] = v
		}
	}
	return &SafeGateway{
		cfg:       cfg,
		validator: validator,
		auditLog:  auditLog,
		executors: execCopy,
		nowFn:     nowFn,
		proposals: make(map[string]*proposalEntry),
	}
}

// Propose registers a pending action proposal bounded by ApprovalTTL without executing it.
func (g *SafeGateway) Propose(ctx context.Context, proposal ActionProposal) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	proposal.ProposalID = strings.TrimSpace(proposal.ProposalID)
	proposal.ActionKind = strings.TrimSpace(proposal.ActionKind)
	proposal.Summary = strings.TrimSpace(proposal.Summary)
	proposal.ExpectedImpact = strings.TrimSpace(proposal.ExpectedImpact)
	proposal.PossibleRisks = strings.TrimSpace(proposal.PossibleRisks)
	if proposal.ProposalID == "" {
		return errors.New("proposal_id must be non-empty")
	}
	if proposal.ActionKind == "" {
		return errors.New("action_kind must be non-empty")
	}
	if err := proposal.TargetProcess.Validate(); err != nil {
		return fmt.Errorf("invalid target_process: %w", err)
	}
	if proposal.Summary == "" || proposal.ExpectedImpact == "" || proposal.PossibleRisks == "" {
		return errors.New("proposal requires summary, expected_impact, and possible_risks")
	}

	now := g.nowFn()
	if proposal.CreatedAt.IsZero() || proposal.CreatedAt.After(now) {
		proposal.CreatedAt = now
	}
	maxExp := proposal.CreatedAt.Add(g.cfg.ApprovalTTL)
	if proposal.ExpiresAt.IsZero() || proposal.ExpiresAt.After(maxExp) {
		proposal.ExpiresAt = maxExp
	}

	g.mu.Lock()
	if _, exists := g.proposals[proposal.ProposalID]; exists {
		g.mu.Unlock()
		return fmt.Errorf("duplicate proposal_id %q", proposal.ProposalID)
	}
	if len(g.proposals) >= defaultMaxProposals {
		g.evictOldestProposalLocked(now)
	}
	g.proposals[proposal.ProposalID] = &proposalEntry{
		proposal: proposal,
		status:   StatusPending,
	}
	g.mu.Unlock()

	if err := g.writeAudit(ctx, audit.Record{
		Timestamp:  now,
		Type:       audit.EventProposalCreated,
		Actor:      "memguard",
		IncidentID: proposal.IncidentID,
		ProposalID: proposal.ProposalID,
		Summary:    fmt.Sprintf("Proposed %s for PID %d (%s)", proposal.ActionKind, proposal.TargetProcess.PID, proposal.TargetProcess.Name),
		Metadata: map[string]string{
			"action_kind": proposal.ActionKind,
			"read_only":   fmt.Sprintf("%t", proposal.ReadOnly),
		},
	}); err != nil {
		g.mu.Lock()
		delete(g.proposals, proposal.ProposalID)
		g.mu.Unlock()
		return fmt.Errorf("audit proposal failed: %w", err)
	}
	return nil
}

// Decide records an explicit human decision (approved, rejected, or dismissed) on a pending proposal.
func (g *SafeGateway) Decide(ctx context.Context, decision ApprovalDecision) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	decision.ProposalID = strings.TrimSpace(decision.ProposalID)
	decision.ApprovedBy = strings.TrimSpace(decision.ApprovedBy)
	decision.Reason = strings.TrimSpace(decision.Reason)
	if decision.ProposalID == "" || decision.ApprovedBy == "" {
		return errors.New("decision requires proposal_id and approved_by")
	}
	if decision.Status != StatusApproved && decision.Status != StatusRejected && decision.Status != StatusDismissed {
		return fmt.Errorf("invalid decision status %q", decision.Status)
	}

	now := g.nowFn()
	if decision.DecidedAt.IsZero() {
		decision.DecidedAt = now
	}

	g.mu.Lock()
	entry, ok := g.proposals[decision.ProposalID]
	if !ok {
		g.mu.Unlock()
		return ErrProposalNotFound
	}
	if entry.status != StatusPending {
		g.mu.Unlock()
		return ErrAlreadyFinalized
	}
	if !now.Before(entry.proposal.ExpiresAt) {
		entry.status = StatusExpired
		prop := entry.proposal
		g.mu.Unlock()
		_ = g.writeAudit(ctx, audit.Record{
			Timestamp:  now,
			Type:       audit.EventActionStaleDenied,
			Actor:      decision.ApprovedBy,
			IncidentID: prop.IncidentID,
			ProposalID: prop.ProposalID,
			Summary:    "Decision rejected because proposal TTL expired",
		})
		return ErrApprovalStale
	}

	dCopy := decision
	entry.status = decision.Status
	entry.decision = &dCopy
	prop := entry.proposal
	g.mu.Unlock()

	evtType := audit.EventActionApproved
	switch decision.Status {
	case StatusRejected:
		evtType = audit.EventActionRejected
	case StatusDismissed:
		evtType = audit.EventIncidentDismissed
	}
	if err := g.writeAudit(ctx, audit.Record{
		Timestamp:  now,
		Type:       evtType,
		Actor:      decision.ApprovedBy,
		IncidentID: prop.IncidentID,
		ProposalID: prop.ProposalID,
		Summary:    fmt.Sprintf("Operator %s marked proposal %s (%s)", decision.ApprovedBy, decision.Status, decision.Reason),
	}); err != nil {
		g.mu.Lock()
		entry.status = StatusPending
		entry.decision = nil
		g.mu.Unlock()
		return fmt.Errorf("audit decision failed: %w", err)
	}
	return nil
}

// ExecuteApproved validates approval presence, TTL freshness, safety mode, and live PID+StartTime
// identity before invoking an allowlisted executor.
func (g *SafeGateway) ExecuteApproved(ctx context.Context, proposalID string) (ExecutionResult, error) {
	if err := ctx.Err(); err != nil {
		return ExecutionResult{}, err
	}

	now := g.nowFn()

	g.mu.Lock()
	entry, ok := g.proposals[proposalID]
	if !ok {
		g.mu.Unlock()
		return ExecutionResult{}, ErrProposalNotFound
	}
	if entry.status == StatusPending {
		g.mu.Unlock()
		return ExecutionResult{ProposalID: proposalID, Status: StatusPending, ExecutedAt: now}, ErrApprovalRequired
	}
	if entry.executing {
		g.mu.Unlock()
		return ExecutionResult{ProposalID: proposalID, Status: StatusApproved, ExecutedAt: now}, ErrAlreadyFinalized
	}
	if entry.status != StatusApproved || entry.decision == nil || entry.decision.ApprovedBy == "" {
		st := entry.status
		g.mu.Unlock()
		return ExecutionResult{ProposalID: proposalID, Status: st, ExecutedAt: now}, ErrAlreadyFinalized
	}
	if !now.Before(entry.proposal.ExpiresAt) {
		entry.status = StatusExpired
		prop := entry.proposal
		actor := entry.decision.ApprovedBy
		g.mu.Unlock()
		_ = g.writeAudit(ctx, audit.Record{
			Timestamp:  now,
			Type:       audit.EventActionStaleDenied,
			Actor:      actor,
			IncidentID: prop.IncidentID,
			ProposalID: prop.ProposalID,
			Summary:    "Execution rejected due to expired approval TTL",
		})
		return ExecutionResult{
			ProposalID:    proposalID,
			Status:        StatusExpired,
			StaleRejected: true,
			ErrorMessage:  ErrApprovalStale.Error(),
			ExecutedAt:    now,
		}, ErrApprovalStale
	}

	prop := entry.proposal
	actor := entry.decision.ApprovedBy

	if !prop.ReadOnly && g.cfg.Mode == config.ModeReadOnly {
		entry.status = StatusFailed
		g.mu.Unlock()
		_ = g.writeAudit(ctx, audit.Record{
			Timestamp:  now,
			Type:       audit.EventActionExecuted,
			Actor:      actor,
			IncidentID: prop.IncidentID,
			ProposalID: prop.ProposalID,
			Summary:    fmt.Sprintf("Execution denied: %s", ErrReadOnlyMode),
		})
		return ExecutionResult{ProposalID: proposalID, Status: StatusFailed, ErrorMessage: ErrReadOnlyMode.Error(), ExecutedAt: now}, ErrReadOnlyMode
	}
	if (prop.ActionKind == "terminate_process" || prop.ActionKind == "kill_process") && !g.cfg.AllowProcessTermination {
		entry.status = StatusFailed
		g.mu.Unlock()
		_ = g.writeAudit(ctx, audit.Record{
			Timestamp:  now,
			Type:       audit.EventActionExecuted,
			Actor:      actor,
			IncidentID: prop.IncidentID,
			ProposalID: prop.ProposalID,
			Summary:    fmt.Sprintf("Execution denied: %s", ErrTerminationDisabled),
		})
		return ExecutionResult{ProposalID: proposalID, Status: StatusFailed, ErrorMessage: ErrTerminationDisabled.Error(), ExecutedAt: now}, ErrTerminationDisabled
	}

	exec, hasExec := g.executors[prop.ActionKind]
	if !hasExec {
		entry.status = StatusFailed
		g.mu.Unlock()
		_ = g.writeAudit(ctx, audit.Record{
			Timestamp:  now,
			Type:       audit.EventActionExecuted,
			Actor:      actor,
			IncidentID: prop.IncidentID,
			ProposalID: prop.ProposalID,
			Summary:    fmt.Sprintf("Execution denied: %s", ErrUnsupportedAction),
		})
		return ExecutionResult{ProposalID: proposalID, Status: StatusFailed, ErrorMessage: ErrUnsupportedAction.Error(), ExecutedAt: now}, ErrUnsupportedAction
	}
	entry.executing = true
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		entry.executing = false
		g.mu.Unlock()
	}()

	identityVerified := false
	// Mandatory live PID + Name + StartTime revalidation before execution.
	if g.cfg.RequirePIDAndStartTimeMatch {
		if g.validator == nil {
			g.mu.Lock()
			entry.status = StatusFailed
			g.mu.Unlock()
			return ExecutionResult{ProposalID: proposalID, Status: StatusFailed, ErrorMessage: ErrPIDIdentityMismatch.Error(), ExecutedAt: now}, ErrPIDIdentityMismatch
		}
		same, err := g.validator.VerifySameProcess(ctx, prop.TargetProcess)
		if err != nil || !same {
			g.mu.Lock()
			entry.status = StatusFailed
			g.mu.Unlock()
			_ = g.writeAudit(ctx, audit.Record{
				Timestamp:  now,
				Type:       audit.EventPIDMismatchDenied,
				Actor:      actor,
				IncidentID: prop.IncidentID,
				ProposalID: prop.ProposalID,
				Summary:    fmt.Sprintf("Execution blocked: PID %d (%s) identity check failed (same=%t err=%v)", prop.TargetProcess.PID, prop.TargetProcess.Name, same, err),
			})
			return ExecutionResult{
				ProposalID:       proposalID,
				Status:           StatusFailed,
				IdentityVerified: false,
				ErrorMessage:     ErrPIDIdentityMismatch.Error(),
				ExecutedAt:       now,
			}, ErrPIDIdentityMismatch
		}
		identityVerified = true
	}

	// Re-check approval TTL after live identity verification to prevent stale TOCTOU execution.
	if postCheckNow := g.nowFn(); !postCheckNow.Before(prop.ExpiresAt) {
		g.mu.Lock()
		entry.status = StatusExpired
		g.mu.Unlock()
		_ = g.writeAudit(ctx, audit.Record{
			Timestamp:  postCheckNow,
			Type:       audit.EventActionStaleDenied,
			Actor:      actor,
			IncidentID: prop.IncidentID,
			ProposalID: prop.ProposalID,
			Summary:    "Execution rejected because approval TTL expired during identity verification",
		})
		return ExecutionResult{
			ProposalID:       proposalID,
			Status:           StatusExpired,
			IdentityVerified: identityVerified,
			StaleRejected:    true,
			ErrorMessage:     ErrApprovalStale.Error(),
			ExecutedAt:       postCheckNow,
		}, ErrApprovalStale
	}

	outSummary, execErr := exec.Execute(ctx, prop)
	executedAt := g.nowFn()
	if errors.Is(execErr, ErrPIDIdentityMismatch) {
		identityVerified = false
	}
	g.mu.Lock()
	if execErr != nil {
		entry.status = StatusFailed
	} else {
		entry.status = StatusExecuted
	}
	finalStatus := entry.status
	g.mu.Unlock()

	errMsg := ""
	if execErr != nil {
		errMsg = execErr.Error()
	}
	auditErr := g.writeAudit(context.WithoutCancel(ctx), audit.Record{
		Timestamp:  executedAt,
		Type:       audit.EventActionExecuted,
		Actor:      actor,
		IncidentID: prop.IncidentID,
		ProposalID: prop.ProposalID,
		Summary:    fmt.Sprintf("Action %s finished with status=%s: %s", prop.ActionKind, finalStatus, outSummary),
	})
	retErr := execErr
	if auditErr != nil {
		auditErr = fmt.Errorf("audit execution failed: %w", auditErr)
		if retErr != nil {
			retErr = errors.Join(retErr, auditErr)
		} else {
			retErr = auditErr
		}
		errMsg = retErr.Error()
	}

	return ExecutionResult{
		ProposalID:       proposalID,
		Status:           finalStatus,
		IdentityVerified: identityVerified,
		OutputSummary:    outSummary,
		ErrorMessage:     errMsg,
		ExecutedAt:       executedAt,
	}, retErr
}

// ListPending returns all non-expired pending proposals ordered by CreatedAt ascending.
func (g *SafeGateway) ListPending(ctx context.Context) ([]ActionProposal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := g.nowFn()
	g.mu.Lock()
	defer g.mu.Unlock()

	var out []ActionProposal
	for _, entry := range g.proposals {
		if entry.status == StatusPending && now.Before(entry.proposal.ExpiresAt) {
			p := entry.proposal
			p.Status = entry.status
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// ListActive returns all non-expired pending and approved (awaiting execution) proposals
// ordered by CreatedAt ascending so operators can complete the Approve -> Execute flow.
func (g *SafeGateway) ListActive(ctx context.Context) ([]ActionProposal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := g.nowFn()
	g.mu.Lock()
	defer g.mu.Unlock()

	out := make([]ActionProposal, 0)
	for _, entry := range g.proposals {
		if (entry.status == StatusPending || entry.status == StatusApproved) && now.Before(entry.proposal.ExpiresAt) {
			p := entry.proposal
			p.Status = entry.status
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (g *SafeGateway) evictOldestProposalLocked(now time.Time) {
	var victimID string
	var victimTime time.Time
	victimInactive := false
	found := false

	for id, entry := range g.proposals {
		if entry.executing {
			continue
		}
		inactive := (entry.status != StatusPending && entry.status != StatusApproved) || !now.Before(entry.proposal.ExpiresAt)
		if !found || (inactive && !victimInactive) || (inactive == victimInactive && entry.proposal.CreatedAt.Before(victimTime)) {
			victimID = id
			victimTime = entry.proposal.CreatedAt
			victimInactive = inactive
			found = true
		}
	}
	if found {
		delete(g.proposals, victimID)
	}
}

func (g *SafeGateway) writeAudit(ctx context.Context, rec audit.Record) error {
	if g.auditLog == nil {
		return nil
	}
	aCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return g.auditLog.Record(aCtx, rec)
}
