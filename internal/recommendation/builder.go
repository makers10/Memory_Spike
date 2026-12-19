package recommendation

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync/atomic"
	"time"

	"github.com/memory-spike/memguard/internal/analyzer"
	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/investigation"
	"github.com/memory-spike/memguard/internal/prediction"
)

// Builder constructs structured, explainable recommendations that strictly separate
// observed facts, bounded hypotheses, uncertainties, and safe user-controlled actions.
type Builder struct {
	approvalMode config.OperationMode
	highPressure float64
	seq          atomic.Uint64
}

// NewBuilder constructs a Recommender configured with the operational safety posture.
func NewBuilder(approvalMode config.OperationMode, highPressurePct float64) *Builder {
	if approvalMode == "" {
		approvalMode = config.ModeReadOnly
	}
	if highPressurePct <= 0 {
		highPressurePct = 85.0
	}
	return &Builder{
		approvalMode: approvalMode,
		highPressure: highPressurePct,
	}
}

// Build answers all 9 mandatory explainability questions from verified investigation and leak evidence.
func (b *Builder) Build(
	ctx context.Context,
	inv investigation.Report,
	leak analyzer.LeakAssessment,
	pred *prediction.MemoryPrediction,
) (Recommendation, error) {
	if err := ctx.Err(); err != nil {
		return Recommendation{}, err
	}

	now := inv.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	appLabel := inv.Signal.Process.AppKey
	if appLabel == "" {
		appLabel = inv.Signal.Process.Name
	}

	seq := b.seq.Add(1)
	whatHappened := summarizeWhatHappened(inv, leak, appLabel)
	memConsumed := formatMemoryConsumed(inv)
	baseCmp := formatBaselineComparison(inv)
	whyUnusual := formatWhyUnusual(inv, leak, b.highPressure)
	evidence := buildSupportingEvidence(inv, leak, pred)
	uncertain := buildUncertainties(inv, leak, pred)
	actions := b.buildSuggestedActions(inv, leak, appLabel, seq)
	impactAndRisk := summarizeImpactAndRisk(actions, b.approvalMode)

	rec := Recommendation{
		ID:                    fmt.Sprintf("rec-%d-%d-%d", inv.Signal.Process.PID, now.UTC().UnixNano(), seq),
		IncidentID:            inv.IncidentID,
		CreatedAt:             now.UTC(),
		WhatHappened:          whatHappened,
		ProcessInvolved:       inv.Signal.Process,
		MemoryConsumed:        memConsumed,
		BaselineComparison:    baseCmp,
		WhyConsideredUnusual:  whyUnusual,
		SupportingEvidence:    evidence,
		WhatIsUncertain:       uncertain,
		SuggestedActions:      actions,
		ExpectedImpactAndRisk: impactAndRisk,
		LeakVerdict:           leak.Verdict,
		Prediction:            pred,
	}
	if err := rec.Validate(); err != nil {
		return Recommendation{}, err
	}
	return rec, nil
}

// Validate enforces that all 9 explainability dimensions are populated.
func (r Recommendation) Validate() error {
	if r.WhatHappened == "" {
		return errors.New("recommendation missing WhatHappened")
	}
	if r.ProcessInvolved.PID <= 0 || r.ProcessInvolved.Name == "" {
		return errors.New("recommendation missing ProcessInvolved")
	}
	if r.MemoryConsumed == "" {
		return errors.New("recommendation missing MemoryConsumed")
	}
	if r.BaselineComparison == "" {
		return errors.New("recommendation missing BaselineComparison")
	}
	if r.WhyConsideredUnusual == "" {
		return errors.New("recommendation missing WhyConsideredUnusual")
	}
	if len(r.SupportingEvidence) == 0 {
		return errors.New("recommendation missing SupportingEvidence")
	}
	if len(r.WhatIsUncertain) == 0 {
		return errors.New("recommendation missing WhatIsUncertain")
	}
	if len(r.SuggestedActions) == 0 {
		return errors.New("recommendation missing SuggestedActions")
	}
	if r.ExpectedImpactAndRisk == "" {
		return errors.New("recommendation missing ExpectedImpactAndRisk")
	}
	return nil
}

func summarizeWhatHappened(inv investigation.Report, leak analyzer.LeakAssessment, appLabel string) string {
	if inv.Signal.Recovered {
		return fmt.Sprintf("Process %q (PID %d) memory returned below recovery threshold after an earlier %s.",
			appLabel, inv.Signal.Process.PID, inv.Signal.Classification)
	}
	switch leak.Verdict {
	case analyzer.VerdictStrongSustainedGrowth:
		return fmt.Sprintf("Process %q (PID %d) exhibited %s with strong evidence of sustained memory growth over %s.",
			appLabel, inv.Signal.Process.PID, inv.Signal.Classification, leak.ObservationSpan.Round(time.Second))
	case analyzer.VerdictPossibleLeak:
		return fmt.Sprintf("Process %q (PID %d) triggered %s with an upward trend classified as possible memory leak (not definitively confirmed).",
			appLabel, inv.Signal.Process.PID, inv.Signal.Classification)
	case analyzer.VerdictInsufficientEvidence:
		return fmt.Sprintf("Process %q (PID %d) triggered %s, but historical evidence is currently insufficient to assess a memory leak.",
			appLabel, inv.Signal.Process.PID, inv.Signal.Classification)
	default:
		return fmt.Sprintf("Process %q (PID %d) triggered %s without sustained memory-leak evidence.",
			appLabel, inv.Signal.Process.PID, inv.Signal.Classification)
	}
}

func formatMemoryConsumed(inv investigation.Report) string {
	mibVal := float64(inv.CurrentBytes) / (1024 * 1024)
	if inv.PreviousBytes > 0 {
		var deltaStr string
		if inv.CurrentBytes >= inv.PreviousBytes {
			deltaStr = fmt.Sprintf("+%d", inv.CurrentBytes-inv.PreviousBytes)
		} else {
			deltaStr = fmt.Sprintf("-%d", inv.PreviousBytes-inv.CurrentBytes)
		}
		return fmt.Sprintf("%.2f MiB (%d bytes, metric=%s; prior sample=%d bytes, delta=%s bytes)",
			mibVal, inv.CurrentBytes, inv.Signal.MetricKind, inv.PreviousBytes, deltaStr)
	}
	return fmt.Sprintf("%.2f MiB (%d bytes, metric=%s)", mibVal, inv.CurrentBytes, inv.Signal.MetricKind)
}

func formatBaselineComparison(inv investigation.Report) string {
	if inv.Baseline == nil || inv.Baseline.Confidence == baseline.ConfidenceInsufficient ||
		(inv.Baseline.MetricKind != "" && inv.Baseline.MetricKind != inv.Signal.MetricKind) {
		return "No confident historical baseline is available yet (confidence=insufficient); anomaly is evaluated against short-term session behavior only."
	}
	if inv.Baseline.MedianBytes == 0 {
		return fmt.Sprintf("Current %.2f MiB compared against baseline median=0.00 MiB and P95=%.2f MiB across %d samples (baseline confidence=%s).",
			float64(inv.CurrentBytes)/(1024*1024),
			float64(inv.Baseline.P95Bytes)/(1024*1024),
			inv.Baseline.SampleCount,
			inv.Baseline.Confidence,
		)
	}
	ratio := float64(inv.CurrentBytes) / float64(inv.Baseline.MedianBytes)
	return fmt.Sprintf("Current %.2f MiB is %.2fx the historical median (%.2f MiB) and compared against P95 (%.2f MiB) across %d samples (baseline confidence=%s).",
		float64(inv.CurrentBytes)/(1024*1024),
		ratio,
		float64(inv.Baseline.MedianBytes)/(1024*1024),
		float64(inv.Baseline.P95Bytes)/(1024*1024),
		inv.Baseline.SampleCount,
		inv.Baseline.Confidence,
	)
}

func formatWhyUnusual(inv investigation.Report, leak analyzer.LeakAssessment, highPressure float64) string {
	if inv.Signal.Recovered {
		return fmt.Sprintf("Memory returned below hysteresis exit threshold (EWMA=%.2f MiB) after earlier elevation.",
			inv.Signal.EWMABytes/(1024*1024))
	}
	parts := []string{
		fmt.Sprintf("exceeded threshold across %d consecutive samples", inv.Signal.ConsecutiveHits),
		fmt.Sprintf("classification=%s (confidence=%.2f)", inv.Signal.Classification, inv.Signal.Confidence),
	}
	if inv.GrowthRatePerMin > 0 {
		parts = append(parts, fmt.Sprintf("observed growth rate=%.2f MiB/min", inv.GrowthRatePerMin/(1024*1024)))
	}
	if !math.IsNaN(leak.BaselineDeviationZ) && !math.IsInf(leak.BaselineDeviationZ, 0) && leak.BaselineDeviationZ >= 2.0 {
		parts = append(parts, fmt.Sprintf("baseline Z-score=%.2f", leak.BaselineDeviationZ))
	}
	if inv.SystemPressurePct >= highPressure {
		parts = append(parts, fmt.Sprintf("host memory pressure=%.1f%%", inv.SystemPressurePct))
	}
	return strings.Join(parts, "; ") + "."
}

func buildSupportingEvidence(inv investigation.Report, leak analyzer.LeakAssessment, pred *prediction.MemoryPrediction) []string {
	out := make([]string, 0, len(inv.Facts)+len(inv.Hypotheses)+len(leak.EvidenceSummary)+1)
	for _, f := range inv.Facts {
		out = append(out, fmt.Sprintf("[Fact/%s] %s = %s", f.Source, f.Name, f.Value))
	}
	for _, s := range leak.EvidenceSummary {
		out = append(out, fmt.Sprintf("[Fact/analyzer] %s", s))
	}
	for _, h := range inv.Hypotheses {
		out = append(out, fmt.Sprintf("[Hypothesis confidence=%.2f] %s", h.Confidence, h.Summary))
	}
	if pred != nil && !pred.InsufficientHistory {
		out = append(out, fmt.Sprintf("[Forecast horizon=%s confidence=%.2f] predicted=%d bytes (range %d..%d, risk=%s)",
			pred.Horizon, pred.Confidence, pred.PredictedBytes, pred.LowerBoundBytes, pred.UpperBoundBytes, pred.PressureRisk))
	}
	if len(out) == 0 {
		out = append(out, fmt.Sprintf("[Fact/detection.signal] observed=%d bytes (%s), consecutive_hits=%d, classification=%s",
			inv.CurrentBytes, inv.Signal.MetricKind, inv.Signal.ConsecutiveHits, inv.Signal.Classification))
	}
	return out
}

func buildUncertainties(inv investigation.Report, leak analyzer.LeakAssessment, pred *prediction.MemoryPrediction) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, u := range inv.UncertaintyReasons {
		add(u)
	}
	for _, l := range leak.Limitations {
		add(l)
	}
	if pred != nil && pred.InsufficientHistory {
		add("Short-term prediction skipped or uncertain due to insufficient historical data.")
	}
	if len(out) == 0 {
		add("OS-level memory measurements cannot establish exact object-level retention causes without application profiling.")
	}
	return out
}

func (b *Builder) buildSuggestedActions(inv investigation.Report, leak analyzer.LeakAssessment, appLabel string, seq uint64) []SuggestedAction {
	actions := []SuggestedAction{
		{
			ActionID:         fmt.Sprintf("act-observe-%d-%d", inv.Signal.Process.PID, seq),
			Kind:             "observe_trend",
			Title:            "Continue read-only monitoring",
			Description:      fmt.Sprintf("Monitor %q (PID %d) over upcoming intervals to confirm whether memory stabilizes, cycles via GC, or keeps climbing.", appLabel, inv.Signal.Process.PID),
			ExpectedImpact:   "Zero disruption to running workload; gathers higher-confidence trend evidence.",
			Risks:            "Host memory pressure may increase if growth continues unchecked.",
			RequiresApproval: false,
			ReadOnlySafe:     true,
		},
		{
			ActionID:         fmt.Sprintf("act-inspect-%d-%d", inv.Signal.Process.PID, seq),
			Kind:             "inspect_diagnostics",
			Title:            "Inspect application caches or heap diagnostics manually",
			Description:      fmt.Sprintf("Review application logs, active jobs, or runtime heap/metrics endpoints for %q without modifying OS state.", appLabel),
			ExpectedImpact:   "Identifies internal workload or cache causes behind observed memory growth.",
			Risks:            "Minimal operational impact when using read-only runtime diagnostics.",
			RequiresApproval: false,
			ReadOnlySafe:     true,
		},
		{
			ActionID:         fmt.Sprintf("act-dismiss-%d-%d", inv.Signal.Process.PID, seq),
			Kind:             "dismiss_finding",
			Title:            "Dismiss finding if workload is expected",
			Description:      fmt.Sprintf("Dismiss this alert if %q is intentionally performing a large batch/cache task.", appLabel),
			ExpectedImpact:   "Suppresses repeat notifications for this incident during cooldown.",
			Risks:            "True growth will wait until cooldown expires or a new escalation threshold is crossed.",
			RequiresApproval: false,
			ReadOnlySafe:     true,
		},
	}

	// Only propose an impactful restart option when sustained growth/pressure evidence exists,
	// and always require explicit human approval (never autonomous termination).
	severeGrowth := leak.Verdict == analyzer.VerdictStrongSustainedGrowth ||
		(leak.Verdict == analyzer.VerdictPossibleLeak && inv.SystemPressurePct >= b.highPressure)
	if severeGrowth && !inv.Signal.Recovered {
		modeNote := "Requires explicit user approval via the Approval Gateway."
		if b.approvalMode == config.ModeReadOnly {
			modeNote = "Advisory only while approval.mode=read_only; switch to assisted_approval and confirm explicitly before execution."
		}
		actions = append(actions, SuggestedAction{
			ActionID:         fmt.Sprintf("act-restart-%d-%d", inv.Signal.Process.PID, seq),
			Kind:             "restart_service_advisory",
			Title:            "Consider controlled service restart (approval required)",
			Description:      fmt.Sprintf("Plan a graceful restart of %q (PID %d) during a safe window if memory growth threatens host stability. %s", appLabel, inv.Signal.Process.PID, modeNote),
			ExpectedImpact:   fmt.Sprintf("Reclaims process %s memory (~%.2f MiB currently tracked) and relieves host pressure.", inv.Signal.MetricKind, float64(inv.CurrentBytes)/(1024*1024)),
			Risks:            "Interrupts in-flight requests, drops unsaved in-memory state, and causes temporary service unavailability.",
			RequiresApproval: true,
			ReadOnlySafe:     false,
		})
	}
	return actions
}

func summarizeImpactAndRisk(actions []SuggestedAction, mode config.OperationMode) string {
	return fmt.Sprintf("%d suggested action(s) generated under approval.mode=%s (read-only diagnostics carry zero workload disruption; any service restart requires explicit human approval, fresh TTL, and PID+StartTime revalidation, and risks interrupting active work).",
		len(actions), mode)
}
