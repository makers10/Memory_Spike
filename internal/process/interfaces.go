// Package process defines contracts for process identity verification, PID-reuse protection,
// privacy-safe application grouping, and self-process exclusion.
package process

import (
	"context"

	"github.com/memory-spike/memguard/internal/metrics"
)

// LineageNode captures parent-child process relationships for investigation evidence.
type LineageNode struct {
	Identity metrics.ProcessIdentity   `json:"identity"`
	Children []metrics.ProcessIdentity `json:"children,omitempty"`
}

// IdentityValidator verifies that a target process is still the exact instance originally observed.
type IdentityValidator interface {
	// VerifySameProcess returns true only if PID, name, and start time still match.
	VerifySameProcess(ctx context.Context, expected metrics.ProcessIdentity) (bool, error)
}

// AppGrouper maps raw process identities into privacy-safe application identifiers.
type AppGrouper interface {
	ResolveAppKey(identity metrics.ProcessIdentity) string
}

// SelfFilter excludes MemGuard's own PID (or process tree when supported) from incident detection.
type SelfFilter interface {
	IsSelf(identity metrics.ProcessIdentity) bool
}
