package investigation

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/process"
)

// HistoryLookup optionally fetches historical ProcessMetrics for corroborating prior memory values.
type HistoryLookup func(ctx context.Context, appKey string, since time.Time, limit int) ([]metrics.ProcessMetrics, error)

// Options configures optional historical lookup and ID generation for EvidenceInvestigator.
type Options struct {
	HistoryLookup HistoryLookup
	Lookback      time.Duration
	HighPressure  float64
}

// EvidenceInvestigator gathers verifiable system, baseline, and process-lineage facts
// before forming bounded, uncertainty-aware hypotheses.
type EvidenceInvestigator struct {
	opts Options
	seq  atomic.Uint64
}

// NewEvidenceInvestigator builds a safe, fact-first Investigator.
func NewEvidenceInvestigator(opts Options) *EvidenceInvestigator {
	if opts.Lookback <= 0 {
		opts.Lookback = 30 * time.Minute
	}
	if opts.HighPressure <= 0 {
		opts.HighPressure = 80.0
	}
	return &EvidenceInvestigator{opts: opts}
}

// Investigate collects corroborating evidence for a detection signal without inventing root causes.
func (e *EvidenceInvestigator) Investigate(
	ctx context.Context,
	signal detection.Signal,
	snapshot metrics.MetricSnapshot,
) (Report, error) {
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}

	now := signal.DetectedAt
	if now.IsZero() {
		now = snapshot.CollectedAt
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var matchedProc *metrics.ProcessMetrics
	var children []metrics.ProcessIdentity
	var parentName string

	for i := range snapshot.Processes {
		p := &snapshot.Processes[i]
		if p.Identity.Matches(signal.Process) {
			matchedProc = p
		}
		if p.Identity.PPID == signal.Process.PID && p.Identity.PID != signal.Process.PID {
			if p.Identity.StartTime.IsZero() || signal.Process.StartTime.IsZero() || !p.Identity.StartTime.Before(signal.Process.StartTime) {
				children = append(children, p.Identity)
			}
		}
		if signal.Process.PPID > 0 && p.Identity.PID == signal.Process.PPID {
			parentName = p.Identity.Name
		}
	}

	var procCPU float64
	if matchedProc != nil {
		procCPU = matchedProc.CPUPercent
	}

	var processAge time.Duration
	if !signal.Process.StartTime.IsZero() && now.After(signal.Process.StartTime) {
		processAge = now.Sub(signal.Process.StartTime)
	}

	prevBytes, hasPrev, lookupErr := e.lookupPreviousBytes(ctx, signal, now)

	facts := make([]EvidenceItem, 0, 10)
	var uncertainties []string
	if lookupErr != nil {
		uncertainties = append(uncertainties, fmt.Sprintf("historical lookup failed: %v", lookupErr))
	}

	facts = append(facts, EvidenceItem{
		Name:   "current_memory",
		Value:  fmt.Sprintf("%d bytes (%s)", signal.CurrentBytes, signal.MetricKind),
		Source: "detection.signal",
	})

	if hasPrev {
		facts = append(facts, EvidenceItem{
			Name:   "previous_memory",
			Value:  fmt.Sprintf("%d bytes (%s)", prevBytes, signal.MetricKind),
			Source: "history.store",
		})
	} else {
		uncertainties = append(uncertainties, "no prior matching process sample available for delta comparison")
	}

	facts = append(facts,
		EvidenceItem{
			Name:   "growth_rate_per_min",
			Value:  fmt.Sprintf("%.2f bytes/min", signal.GrowthBytesPerMin),
			Source: "detection.signal",
		},
		EvidenceItem{
			Name:   "process_age",
			Value:  processAge.Round(time.Second).String(),
			Source: "process.identity",
		},
		EvidenceItem{
			Name:   "process_cpu_percent",
			Value:  fmt.Sprintf("%.2f%%", procCPU),
			Source: "snapshot.process",
		},
		EvidenceItem{
			Name:   "system_memory_pressure",
			Value:  fmt.Sprintf("%.2f%% (available=%d / total=%d bytes)", snapshot.System.Memory.MemoryPressurePercent, snapshot.System.Memory.AvailableRAMBytes, snapshot.System.Memory.TotalRAMBytes),
			Source: "snapshot.system",
		},
		EvidenceItem{
			Name:   "swap_activity",
			Value:  fmt.Sprintf("used=%d / total=%d bytes", snapshot.System.Memory.SwapUsedBytes, snapshot.System.Memory.SwapTotalBytes),
			Source: "snapshot.system",
		},
	)

	if signal.Baseline != nil && signal.Baseline.Confidence != baseline.ConfidenceInsufficient &&
		(signal.Baseline.MetricKind == "" || signal.Baseline.MetricKind == signal.MetricKind) {
		facts = append(facts, EvidenceItem{
			Name: "historical_baseline",
			Value: fmt.Sprintf("median=%d p95=%d samples=%d confidence=%s",
				signal.Baseline.MedianBytes, signal.Baseline.P95Bytes, signal.Baseline.SampleCount, signal.Baseline.Confidence),
			Source: "baseline.learner",
		})
	} else {
		uncertainties = append(uncertainties, "historical application baseline is insufficient or unavailable")
	}

	if parentName != "" || len(children) > 0 {
		facts = append(facts, EvidenceItem{
			Name:   "process_lineage",
			Value:  fmt.Sprintf("ppid=%d (%s), active_children=%d", signal.Process.PPID, parentName, len(children)),
			Source: "snapshot.processes",
		})
	}

	if matchedProc != nil {
		facts = appendOSMemoryFacts(facts, snapshot.System.Platform, matchedProc.Memory)
	}

	insufficientData := !hasPrev && (signal.Baseline == nil || signal.Baseline.Confidence == baseline.ConfidenceInsufficient)
	if signal.ConsecutiveHits < 2 && !signal.Recovered {
		insufficientData = true
		uncertainties = append(uncertainties, "fewer than 2 consecutive elevated samples")
	}
	uncertainties = append(uncertainties, "OS-level memory metrics alone cannot identify internal object allocation call sites")

	hypotheses := buildBoundedHypotheses(signal, procCPU, snapshot.System.Memory.MemoryPressurePercent, snapshot.System.Memory.SwapUsedBytes, len(children), insufficientData, e.opts.HighPressure, uncertainties, facts)

	seq := e.seq.Add(1)
	return Report{
		IncidentID:        fmt.Sprintf("inc-%d-%d-%d", signal.Process.PID, now.UTC().UnixNano(), seq),
		CreatedAt:         now.UTC(),
		Signal:            signal,
		PreviousBytes:     prevBytes,
		CurrentBytes:      signal.CurrentBytes,
		GrowthRatePerMin:  signal.GrowthBytesPerMin,
		ProcessAge:        processAge,
		ProcessCPUPercent: procCPU,
		Lineage: process.LineageNode{
			Identity: signal.Process,
			Children: children,
		},
		SystemPressurePct:  snapshot.System.Memory.MemoryPressurePercent,
		SwapUsedBytes:      snapshot.System.Memory.SwapUsedBytes,
		Baseline:           signal.Baseline,
		Facts:              facts,
		Hypotheses:         hypotheses,
		InsufficientData:   insufficientData,
		UncertaintyReasons: uncertainties,
	}, nil
}

func (e *EvidenceInvestigator) lookupPreviousBytes(ctx context.Context, sig detection.Signal, now time.Time) (uint64, bool, error) {
	if e.opts.HistoryLookup == nil || sig.Process.AppKey == "" {
		return 0, false, nil
	}
	hist, err := e.opts.HistoryLookup(ctx, sig.Process.AppKey, now.Add(-e.opts.Lookback), 200)
	if err != nil {
		return 0, false, err
	}
	if len(hist) == 0 {
		return 0, false, nil
	}
	// Walk backwards to find the most recent prior sample for the exact same PID+StartTime+Name.
	for i := len(hist) - 1; i >= 0; i-- {
		h := hist[i]
		if !h.Identity.Matches(sig.Process) {
			continue
		}
		if !h.SampledAt.IsZero() && !h.SampledAt.Before(now) {
			continue
		}
		if v, ok := h.Memory.PrimaryValue(); ok && h.Memory.PrimaryKind == sig.MetricKind {
			return v, true, nil
		}
	}
	return 0, false, nil
}

func formatOptUint64(p *uint64) string {
	if p == nil {
		return "n/a"
	}
	return fmt.Sprintf("%d", *p)
}

func appendOSMemoryFacts(facts []EvidenceItem, platform metrics.PlatformKind, mem metrics.ProcessMemoryMetrics) []EvidenceItem {
	if mem.WorkingSetBytes != nil || mem.PrivateBytes != nil {
		facts = append(facts, EvidenceItem{
			Name:   "windows_memory_breakdown",
			Value:  fmt.Sprintf("working_set=%s private_bytes=%s", formatOptUint64(mem.WorkingSetBytes), formatOptUint64(mem.PrivateBytes)),
			Source: "os.windows",
		})
	}
	if mem.RSSBytes != nil || mem.VMSBytes != nil {
		source := "os.posix"
		switch platform {
		case metrics.PlatformLinux:
			source = "os.linux"
		case metrics.PlatformDarwin:
			source = "os.darwin"
		}
		facts = append(facts, EvidenceItem{
			Name:   "linux_memory_breakdown",
			Value:  fmt.Sprintf("rss=%s vms=%s shared=%s swap=%s", formatOptUint64(mem.RSSBytes), formatOptUint64(mem.VMSBytes), formatOptUint64(mem.SharedBytes), formatOptUint64(mem.SwapBytes)),
			Source: source,
		})
	}
	return facts
}

func filterPresentFactIDs(candidates []string, present map[string]struct{}) []string {
	var out []string
	for _, id := range candidates {
		if _, ok := present[id]; ok {
			out = append(out, id)
		}
	}
	return out
}

func buildBoundedHypotheses(
	sig detection.Signal,
	procCPU float64,
	sysPressure float64,
	swapUsed uint64,
	childCount int,
	insufficient bool,
	highPressure float64,
	uncertainties []string,
	facts []EvidenceItem,
) []Hypothesis {
	present := make(map[string]struct{}, len(facts))
	for _, f := range facts {
		present[f.Name] = struct{}{}
	}
	if sig.Recovered {
		return []Hypothesis{{
			Summary:       "Memory consumption dropped below the recovery threshold, consistent with temporary workload release or garbage collection.",
			Confidence:    minFloat(0.75, sig.Confidence),
			SupportingIDs: filterPresentFactIDs([]string{"current_memory", "growth_rate_per_min"}, present),
			Uncertainties: uncertainties,
		}}
	}

	if insufficient {
		return []Hypothesis{{
			Summary:       "Insufficient historical evidence to attribute a specific root cause beyond the current memory elevation.",
			Confidence:    0.30,
			SupportingIDs: filterPresentFactIDs([]string{"current_memory", "system_memory_pressure"}, present),
			Uncertainties: uncertainties,
		}}
	}

	var out []Hypothesis
	if sig.GrowthBytesPerMin > 0 && (sig.Classification == detection.ClassContinuousGrowth || sig.Classification == detection.ClassPotentialLeak) {
		out = append(out, Hypothesis{
			Summary:       "Sustained upward memory trend may indicate retained heap allocations, unbounded caches, or deferred cleanup.",
			Confidence:    minFloat(0.75, sig.Confidence),
			SupportingIDs: filterPresentFactIDs([]string{"current_memory", "previous_memory", "growth_rate_per_min", "historical_baseline"}, present),
			Uncertainties: uncertainties,
		})
	}
	if procCPU >= 25.0 {
		out = append(out, Hypothesis{
			Summary:       "Elevated process CPU alongside memory expansion is consistent with active compute or batch processing workload.",
			Confidence:    0.55,
			SupportingIDs: filterPresentFactIDs([]string{"process_cpu_percent", "current_memory"}, present),
			Uncertainties: uncertainties,
		})
	}
	if sysPressure >= highPressure || swapUsed > 0 || childCount > 0 {
		out = append(out, Hypothesis{
			Summary:       "System-wide memory pressure, swap usage, or child worker processes are contributing to host resource contention.",
			Confidence:    0.60,
			SupportingIDs: filterPresentFactIDs([]string{"system_memory_pressure", "swap_activity", "process_lineage"}, present),
			Uncertainties: uncertainties,
		})
	}
	if len(out) == 0 {
		out = append(out, Hypothesis{
			Summary:       "Process memory exceeds recent reference levels without sustained monotonic growth; may reflect normal working-set expansion.",
			Confidence:    minFloat(0.50, sig.Confidence),
			SupportingIDs: filterPresentFactIDs([]string{"current_memory", "growth_rate_per_min"}, present),
			Uncertainties: uncertainties,
		})
	}
	return out
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
