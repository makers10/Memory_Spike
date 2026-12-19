// Package approval implements the mandatory human-in-the-loop gateway.
// No impactful action may execute without explicit, non-stale approval and PID-reuse verification.
package approval

import (
	"context"
	"time"

	"github.com/memory-spike/memguard/internal/metrics"
)

// DecisionStatus tracks the lifecycle of a proposed action.
type DecisionStatus string

const (
	StatusPending   DecisionStatus = "pending"
	StatusApproved  DecisionStatus = "approved"
	StatusRejected  DecisionStatus = "rejected"
	StatusExpired   DecisionStatus = "expired"
	StatusDismissed DecisionStatus = "dismissed"
	StatusExecuted  DecisionStatus = "executed"
	StatusFailed    DecisionStatus = "failed"
)

// ActionProposal describes a specific user-reviewable operation bound to a process identity.
type ActionProposal struct {
	ProposalID     string                  `json:"proposal_id"`
	IncidentID     string                  `json:"incident_id"`
	ActionKind     string                  `json:"action_kind"`
	TargetProcess  metrics.ProcessIdentity `json:"target_process"`
	Summary        string                  `json:"summary"`
	ExpectedImpact string                  `json:"expected_impact"`
	PossibleRisks  string                  `json:"possible_risks"`
	ReadOnly       bool                    `json:"read_only"`
	Status         DecisionStatus          `json:"status,omitempty"`
	CreatedAt      time.Time               `json:"created_at"`
	ExpiresAt      time.Time               `json:"expires_at"`
}

// ApprovalDecision records an explicit human decision on a proposal.
type ApprovalDecision struct {
	ProposalID string         `json:"proposal_id"`
	Status     DecisionStatus `json:"status"`
	ApprovedBy string         `json:"approved_by"`
	Reason     string         `json:"reason,omitempty"`
	DecidedAt  time.Time      `json:"decided_at"`
}

// ExecutionResult records the validated execution outcome of an approved action.
type ExecutionResult struct {
	ProposalID       string         `json:"proposal_id"`
	Status           DecisionStatus `json:"status"`
	IdentityVerified bool           `json:"identity_verified"`
	StaleRejected    bool           `json:"stale_rejected"`
	OutputSummary    string         `json:"output_summary"`
	ErrorMessage     string         `json:"error_message,omitempty"`
	ExecutedAt       time.Time      `json:"executed_at"`
}

// ActionExecutor performs a specific validated action after approval checks succeed.
type ActionExecutor interface {
	Execute(ctx context.Context, proposal ActionProposal) (string, error)
}

// Gateway enforces explicit confirmation, TTL checks, PID-reuse validation, and audit logging.
type Gateway interface {
	Propose(ctx context.Context, proposal ActionProposal) error
	Decide(ctx context.Context, decision ApprovalDecision) error
	ExecuteApproved(ctx context.Context, proposalID string) (ExecutionResult, error)
	ListPending(ctx context.Context) ([]ActionProposal, error)
}
