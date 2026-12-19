package approval

import (
	"context"
	"fmt"

	"github.com/memory-spike/memguard/internal/collector"
)

type inspectProcessExecutor struct {
	procs collector.ProcessCollector
}

func (e *inspectProcessExecutor) Execute(ctx context.Context, proposal ActionProposal) (string, error) {
	if e.procs == nil {
		return fmt.Sprintf("read-only observation confirmed for PID %d (%s)", proposal.TargetProcess.PID, proposal.TargetProcess.Name), nil
	}
	pm, err := e.procs.CollectProcessByPID(ctx, proposal.TargetProcess.PID)
	if err != nil {
		return "", err
	}
	if !proposal.TargetProcess.Matches(pm.Identity) {
		return "", ErrPIDIdentityMismatch
	}
	val, _ := pm.Memory.PrimaryValue()
	return fmt.Sprintf("verified PID %d (%s): %s=%d bytes, cpu=%.2f%%",
		pm.Identity.PID, pm.Identity.Name, pm.Memory.PrimaryKind, val, pm.CPUPercent), nil
}

type observeOnlyExecutor struct{}

func (e *observeOnlyExecutor) Execute(_ context.Context, proposal ActionProposal) (string, error) {
	return fmt.Sprintf("continued read-only monitoring confirmed for PID %d (%s)",
		proposal.TargetProcess.PID, proposal.TargetProcess.Name), nil
}

// DefaultReadOnlyExecutors registers safe, non-destructive executors.
// Process termination is intentionally excluded.
func DefaultReadOnlyExecutors(procs collector.ProcessCollector) map[string]ActionExecutor {
	return map[string]ActionExecutor{
		"observe_trend":       &observeOnlyExecutor{},
		"inspect_diagnostics": &inspectProcessExecutor{procs: procs},
	}
}
