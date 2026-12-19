package detection

import (
	"context"
	"sync"
	"time"

	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/metrics"
)

// GuardConfig configures false-positive protection and noise-suppression gates.
type GuardConfig struct {
	StartupGraceDuration          time.Duration
	MinObservationDurationForLeak time.Duration
	MinConfidenceToAlert          float64
	SystemPressureOverridePct     float64
	SawtoothDropFraction          float64
}

// DefaultGuardConfig returns conservative, evidence-based false-positive protection defaults.
func DefaultGuardConfig(detCfg config.DetectionConfig) GuardConfig {
	minLeakDur := detCfg.SustainedHighDuration
	if minLeakDur < 5*time.Minute {
		minLeakDur = 5 * time.Minute
	}
	return GuardConfig{
		StartupGraceDuration:          2 * time.Minute,
		MinObservationDurationForLeak: minLeakDur,
		MinConfidenceToAlert:          0.45,
		SystemPressureOverridePct:     detCfg.SystemPressureThresholdPct,
		SawtoothDropFraction:          0.15,
	}
}

// SuppressionStats tracks why noisy or uncertain signals were suppressed or demoted.
type SuppressionStats struct {
	StartupGraceSuppressed   uint64 `json:"startup_grace_suppressed"`
	BaselineWithinP99Suppr   uint64 `json:"baseline_within_p99_suppressed"`
	LowConfidenceSuppressed  uint64 `json:"low_confidence_suppressed"`
	SawtoothDampened         uint64 `json:"sawtooth_dampened"`
	LeakDemotedInsufficient  uint64 `json:"leak_demoted_insufficient"`
	OrphanRecoverySuppressed uint64 `json:"orphan_recovery_suppressed"`
}

type guardTrack struct {
	identity     metrics.ProcessIdentity
	firstSeenAt  time.Time
	samples      []uint64
	emittedAlert bool
	missingTicks int
}

// FalsePositiveGuard wraps a Detector with startup grace filtering, confident-baseline
// tolerance, GC sawtooth detection, leak-claim demotion, and orphan-recovery suppression.
type FalsePositiveGuard struct {
	inner Detector
	cfg   GuardConfig

	mu     sync.Mutex
	tracks map[int32]*guardTrack
	stats  SuppressionStats
}

// NewFalsePositiveGuard wraps inner with false-positive protection gates.
func NewFalsePositiveGuard(inner Detector, cfg GuardConfig) *FalsePositiveGuard {
	if cfg.StartupGraceDuration <= 0 {
		cfg.StartupGraceDuration = 2 * time.Minute
	}
	if cfg.MinObservationDurationForLeak <= 0 {
		cfg.MinObservationDurationForLeak = 5 * time.Minute
	}
	if cfg.MinConfidenceToAlert <= 0 {
		cfg.MinConfidenceToAlert = 0.45
	}
	if cfg.SawtoothDropFraction <= 0 {
		cfg.SawtoothDropFraction = 0.15
	}
	return &FalsePositiveGuard{
		inner:  inner,
		cfg:    cfg,
		tracks: make(map[int32]*guardTrack),
	}
}

// Evaluate filters raw detector signals through false-positive protection gates.
func (g *FalsePositiveGuard) Evaluate(ctx context.Context, snapshot metrics.MetricSnapshot) ([]Signal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	now := snapshot.CollectedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	g.recordSnapshotObservations(snapshot, now)

	rawSignals, err := g.inner.Evaluate(ctx, snapshot)
	if err != nil {
		return nil, err
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	var accepted []Signal
	for _, sig := range rawSignals {
		if g.filterSignalLocked(&sig, snapshot.System, now) {
			accepted = append(accepted, sig)
		}
	}
	return accepted, nil
}

// ResetProcess clears both guard and inner detector tracking state for a process.
func (g *FalsePositiveGuard) ResetProcess(identity metrics.ProcessIdentity) {
	g.mu.Lock()
	if tr, ok := g.tracks[identity.PID]; ok && tr.identity.Matches(identity) {
		delete(g.tracks, identity.PID)
	}
	g.mu.Unlock()
	g.inner.ResetProcess(identity)
}

// Reset clears all guard tracking state and resets inner detector state if supported.
func (g *FalsePositiveGuard) Reset() {
	g.mu.Lock()
	g.tracks = make(map[int32]*guardTrack)
	g.mu.Unlock()
	if resetter, ok := g.inner.(interface{ Reset() }); ok {
		resetter.Reset()
	}
}

// Stats returns a copy of suppression and demotion counters.
func (g *FalsePositiveGuard) Stats() SuppressionStats {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stats
}

func (g *FalsePositiveGuard) recordSnapshotObservations(snapshot metrics.MetricSnapshot, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()

	seen := make(map[int32]struct{}, len(snapshot.Processes))
	for _, proc := range snapshot.Processes {
		if proc.IsSelf {
			continue
		}
		val, ok := proc.Memory.PrimaryValue()
		if !ok {
			continue
		}
		pid := proc.Identity.PID
		seen[pid] = struct{}{}
		ts := proc.SampledAt
		if ts.IsZero() {
			ts = now
		}

		tr, exists := g.tracks[pid]
		if !exists || !tr.identity.Matches(proc.Identity) {
			tr = &guardTrack{
				identity:    proc.Identity,
				firstSeenAt: ts,
			}
			g.tracks[pid] = tr
		}
		tr.missingTicks = 0
		tr.samples = append(tr.samples, val)
		if len(tr.samples) > 16 {
			drop := len(tr.samples) - 16
			copy(tr.samples, tr.samples[drop:])
			tr.samples = tr.samples[:16]
		}
	}

	for pid, tr := range g.tracks {
		if _, alive := seen[pid]; alive {
			continue
		}
		tr.missingTicks++
		if tr.missingTicks >= defaultMissEvictLimit {
			delete(g.tracks, pid)
		}
	}
}

func (g *FalsePositiveGuard) filterSignalLocked(sig *Signal, sys metrics.SystemResourceMetrics, now time.Time) bool {
	tr := g.tracks[sig.Process.PID]
	if tr != nil && !tr.identity.Matches(sig.Process) {
		tr = nil
	}

	if sig.Recovered {
		// Suppress recovery messages if the preceding alert was itself suppressed as noise.
		if tr == nil || !tr.emittedAlert {
			g.stats.OrphanRecoverySuppressed++
			return false
		}
		tr.emittedAlert = false
		return true
	}

	// 1. Confident baseline check: static high memory within normal P99 is NOT an anomaly.
	if sig.Baseline != nil &&
		sig.Baseline.Confidence != baseline.ConfidenceInsufficient &&
		sig.CurrentBytes <= sig.Baseline.P99Bytes &&
		sig.Classification != ClassContinuousGrowth &&
		sig.Classification != ClassPotentialLeak {
		g.stats.BaselineWithinP99Suppr++
		return false
	}

	// 2. Startup warm-up grace period (unless host memory pressure is already critical).
	processAge := time.Duration(0)
	if !sig.Process.StartTime.IsZero() && now.After(sig.Process.StartTime) {
		processAge = now.Sub(sig.Process.StartTime)
	}
	criticalPressure := g.cfg.SystemPressureOverridePct > 0 && sys.Memory.MemoryPressurePercent >= g.cfg.SystemPressureOverridePct
	if processAge > 0 && processAge < g.cfg.StartupGraceDuration && !criticalPressure {
		g.stats.StartupGraceSuppressed++
		return false
	}

	// 3. GC / cache-reclaim sawtooth filter: periodic drops back to non-rising troughs mean
	// memory is being freed, not leaked. Never suppress under critical host memory pressure.
	if !criticalPressure && tr != nil && hasSawtoothReclaim(tr.samples, g.cfg.SawtoothDropFraction) {
		if sig.Classification == ClassPotentialLeak || sig.Classification == ClassContinuousGrowth {
			g.stats.SawtoothDampened++
			return false
		}
	}

	// 4. Leak-claim guard: never label a short observation window or unconfident baseline as a leak.
	obsSpan := time.Duration(0)
	if tr != nil && now.After(tr.firstSeenAt) {
		obsSpan = now.Sub(tr.firstSeenAt)
	}
	if sig.Classification == ClassPotentialLeak {
		insufficientObs := obsSpan < g.cfg.MinObservationDurationForLeak
		unconfidentBase := sig.Baseline == nil || sig.Baseline.Confidence == baseline.ConfidenceInsufficient
		if insufficientObs || (unconfidentBase && obsSpan < g.cfg.MinObservationDurationForLeak*2) {
			sig.Classification = ClassContinuousGrowth
			if sig.Confidence > 0.70 {
				sig.Confidence = 0.70
			}
			g.stats.LeakDemotedInsufficient++
		}
	}

	// 5. Minimum confidence gate.
	if sig.Confidence < g.cfg.MinConfidenceToAlert {
		g.stats.LowConfidenceSuppressed++
		return false
	}

	if tr != nil {
		tr.emittedAlert = true
	}
	return true
}

// hasSawtoothReclaim returns true when recent memory shows repeated meaningful drops
// (e.g., GC cycles) whose troughs are not steadily climbing (distinguishes healthy GC from a climbing leak).
func hasSawtoothReclaim(samples []uint64, dropFraction float64) bool {
	if len(samples) < 4 {
		return false
	}
	var peak uint64
	var firstTrough, lastTrough uint64
	reclaims := 0
	for _, s := range samples {
		if s > peak {
			peak = s
			continue
		}
		if peak > 0 && float64(peak-s)/float64(peak) >= dropFraction {
			if reclaims == 0 {
				firstTrough = s
			}
			lastTrough = s
			reclaims++
			peak = s
		}
	}
	if reclaims < 2 {
		return false
	}
	// If troughs climbed materially (>15%), treat as a climbing leak rather than benign GC sawtooth.
	if firstTrough > 0 && float64(lastTrough) > float64(firstTrough)*1.15 {
		return false
	}
	return true
}
