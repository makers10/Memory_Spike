package process

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/metrics"
)

// LiveIdentityValidator verifies live process identity against an expected snapshot
// to prevent acting on a reused PID.
type LiveIdentityValidator struct {
	procs collector.ProcessCollector
}

// NewLiveIdentityValidator constructs an IdentityValidator backed by a ProcessCollector.
func NewLiveIdentityValidator(procs collector.ProcessCollector) *LiveIdentityValidator {
	return &LiveIdentityValidator{procs: procs}
}

// VerifySameProcess returns true only if the live process matches PID, Name, and StartTime.
func (v *LiveIdentityValidator) VerifySameProcess(ctx context.Context, expected metrics.ProcessIdentity) (bool, error) {
	if err := expected.Validate(); err != nil {
		return false, err
	}
	if v.procs == nil {
		return false, collector.ErrNotImplemented
	}
	live, err := v.procs.CollectProcessByPID(ctx, expected.PID)
	if err != nil {
		return false, err
	}
	return expected.Matches(live.Identity), nil
}

// PrivacySafeAppGrouper normalizes process names into privacy-safe application keys
// without retaining directory paths, usernames, or command-line arguments.
type PrivacySafeAppGrouper struct{}

// NewPrivacySafeAppGrouper creates a default PrivacySafeAppGrouper.
func NewPrivacySafeAppGrouper() *PrivacySafeAppGrouper {
	return &PrivacySafeAppGrouper{}
}

// ResolveAppKey produces a lowercase, path-stripped application identifier.
func (g *PrivacySafeAppGrouper) ResolveAppKey(identity metrics.ProcessIdentity) string {
	return NormalizeAppKey(identity.Name)
}

// NormalizeAppKey strips any path components and normalizes a process name for baseline grouping.
func NormalizeAppKey(name string) string {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return "unknown"
	}
	// Strip both Windows and POSIX path separators defensively in case an OS name included a path.
	clean = strings.ReplaceAll(clean, `\`, "/")
	clean = filepath.Base(clean)
	clean = strings.ToLower(strings.TrimSpace(clean))
	if clean == "" || clean == "." || clean == "/" {
		return "unknown"
	}
	return clean
}

// SelfProcessFilter identifies MemGuard's own process so it is excluded from incident analysis.
type SelfProcessFilter struct {
	selfPID int32
}

// NewSelfProcessFilter creates a filter bound to selfPID (defaults to os.Getpid() if <= 0).
func NewSelfProcessFilter(selfPID int32) *SelfProcessFilter {
	if selfPID <= 0 {
		selfPID = int32(os.Getpid())
	}
	return &SelfProcessFilter{selfPID: selfPID}
}

// IsSelf returns true when identity matches MemGuard's own PID.
func (f *SelfProcessFilter) IsSelf(identity metrics.ProcessIdentity) bool {
	return f.selfPID > 0 && identity.PID == f.selfPID
}
