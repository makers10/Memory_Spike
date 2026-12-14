// Package api defines local-only HTTP/dashboard API server contracts.
package api

import (
	"context"
	"net/http"
)

// Server exposes authenticated, validated local endpoints for monitoring visibility,
// incident explanation, dismissal, and explicit approval submission.
type Server interface {
	Handler() http.Handler
	Start(ctx context.Context) error
	Shutdown(ctx context.Context) error
}
