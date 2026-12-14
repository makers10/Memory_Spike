// Package privacy enforces local-only defaults, sensitive data redaction,
// and strict isolation of optional cloud AI explanation providers.
package privacy

import (
	"context"

	"github.com/memory-spike/memguard/internal/recommendation"
)

// Redactor strips usernames, sensitive file paths, and command-line secrets before logging or export.
type Redactor interface {
	RedactText(input string) string
	RedactPath(path string) string
}

// PolicyEnforcer verifies that external network calls are blocked in local-only mode.
type PolicyEnforcer interface {
	IsLocalOnly() bool
	AllowExternalAI() error
}

// AIExplanationClient is an optional, explicitly opted-in explanation provider.
// AI output is strictly advisory and MUST NEVER trigger system actions.
type AIExplanationClient interface {
	Explain(ctx context.Context, redactedRec recommendation.Recommendation) (string, error)
}
