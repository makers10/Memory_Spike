// Package audit defines append-only audit trail contracts for approvals, dismissals,
// configuration changes, and executed actions.
package audit

import (
	"context"
	"time"
)

// EventType identifies auditable governance actions.
type EventType string

const (
	EventProposalCreated   EventType = "proposal_created"
	EventActionApproved    EventType = "action_approved"
	EventActionRejected    EventType = "action_rejected"
	EventActionStaleDenied EventType = "action_stale_denied"
	EventPIDMismatchDenied EventType = "pid_mismatch_denied"
	EventActionExecuted    EventType = "action_executed"
	EventIncidentDismissed EventType = "incident_dismissed"
	EventHistoryDeleted    EventType = "history_deleted"
)

// Record represents an immutable audit log entry.
type Record struct {
	EventID    string            `json:"event_id"`
	Timestamp  time.Time         `json:"timestamp"`
	Type       EventType         `json:"type"`
	Actor      string            `json:"actor"`
	IncidentID string            `json:"incident_id,omitempty"`
	ProposalID string            `json:"proposal_id,omitempty"`
	Summary    string            `json:"summary"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

// Logger persists and queries audit records in an append-only store.
type Logger interface {
	Record(ctx context.Context, entry Record) error
	Query(ctx context.Context, since time.Time, limit int) ([]Record, error)
}
