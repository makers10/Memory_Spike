package detection

import (
	"context"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/metrics"
)

const (
	defaultMinNoiseFloorBytes   uint64 = 16 * 1024 * 1024 // 16 MiB floor prevents noise on tiny processes
	defaultMinRelativeJump             = 0.25             // 25% jump above stable reference when no baseline exists
	defaultMinGrowthBytesPerMin        = 1024 * 1024      // 1 MiB/min sustained slope threshold
	defaultMissEvictLimit              = 3
)

// BaselineLookup optionally supplies learned historical baselines (Phase 4+).
type BaselineLookup func(ctx context.Context, appKey string, kind metrics.MemoryMetricKind, at time.Time) (baseline.Baseline, error)

// Options configures optional hooks and noise floors for StatisticalDetector.
type Options struct {
	BaselineLookup     BaselineLookup
	MinNoiseFloorBytes uint64
	MinRelativeJump    float64
	MinGrowthSlopeBpm  float64
	MinLeakObservation time.Duration
	OnLatency          func(time.Duration)
}

type samplePoint struct {
	at    time.Time
	bytes uint64
}

type processState struct {
	identity        metrics.ProcessIdentity
	metricKind      metrics.MemoryMetricKind
	firstSeenAt     time.Time
	history         []samplePoint
	ewma            float64
	hasEWMA         bool
	refMean         float64
	refStdDev       float64
	hasReference    bool
	consecutiveHits int
	recoveryHits    int
	elevatedSince   time.Time
	activeAlert     bool
	lastClass       Classification
	cooldownUntil   time.Time
	missingTicks    int
}

// StatisticalDetector detects anomalous process memory spikes, sustained high usage,
// continuous growth, and recovery using moving averages, EWMA, hysteresis, and cooldowns.
type StatisticalDetector struct {
	cfg  config.DetectionConfig
	opts Options

	mu       sync.Mutex
	trackers map[int32]*processState
}

// NewStatisticalDetector builds a thread-safe StatisticalDetector from DetectionConfig.
func NewStatisticalDetector(cfg config.DetectionConfig, opts Options) *StatisticalDetector {
	if opts.MinNoiseFloorBytes == 0 {
		opts.MinNoiseFloorBytes = defaultMinNoiseFloorBytes
	}
	if opts.MinRelativeJump <= 0 {
		opts.MinRelativeJump = defaultMinRelativeJump
	}
	if opts.MinGrowthSlopeBpm <= 0 {
		opts.MinGrowthSlopeBpm = defaultMinGrowthBytesPerMin
	}
	return &StatisticalDetector{
		cfg:      cfg,
		opts:     opts,
		trackers: make(map[int32]*processState),
	}
}

// Evaluate processes one snapshot and returns newly triggered, escalated, or recovered Signals.
func (d *StatisticalDetector) Evaluate(ctx context.Context, snapshot metrics.MetricSnapshot) ([]Signal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	start := time.Now()
	defer func() {
		if d.opts.OnLatency != nil {
			d.opts.OnLatency(time.Since(start))
		}
	}()

	now := snapshot.CollectedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	seenPIDs := make(map[int32]struct{}, len(snapshot.Processes))
	var signals []Signal

	for _, proc := range snapshot.Processes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if proc.IsSelf {
			continue
		}
		val, ok := proc.Memory.PrimaryValue()
		if !ok {
			continue
		}
		pid := proc.Identity.PID
		seenPIDs[pid] = struct{}{}

		st := d.getOrResetTrackerLocked(proc, now)
		sig, emit := d.evaluateProcessLocked(ctx, st, proc, val, snapshot.System, now)
		if emit {
			signals = append(signals, sig)
		}
	}

	d.pruneMissingTrackersLocked(seenPIDs)
	return signals, nil
}

// ResetProcess removes tracked state for a specific process identity.
func (d *StatisticalDetector) ResetProcess(identity metrics.ProcessIdentity) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if st, exists := d.trackers[identity.PID]; exists && st.identity.Matches(identity) {
		delete(d.trackers, identity.PID)
	}
}

// Reset clears all tracked process windows and active alert state.
func (d *StatisticalDetector) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.trackers = make(map[int32]*processState)
}

func (d *StatisticalDetector) getOrResetTrackerLocked(proc metrics.ProcessMetrics, now time.Time) *processState {
	st, exists := d.trackers[proc.Identity.PID]
	if !exists || !st.identity.Matches(proc.Identity) || st.metricKind != proc.Memory.PrimaryKind {
		if !exists && d.cfg.MaxTrackedProcesses > 0 && len(d.trackers) >= d.cfg.MaxTrackedProcesses {
			d.evictTrackerLocked()
		}
		ts := proc.SampledAt
		if ts.IsZero() {
			ts = now
		}
		// PID reuse or new process instance: start with a clean tracker.
		st = &processState{
			identity:    proc.Identity,
			metricKind:  proc.Memory.PrimaryKind,
			firstSeenAt: ts,
		}
		d.trackers[proc.Identity.PID] = st
	}
	st.missingTicks = 0
	return st
}

func (d *StatisticalDetector) pruneMissingTrackersLocked(seenPIDs map[int32]struct{}) {
	for pid, st := range d.trackers {
		if _, ok := seenPIDs[pid]; ok {
			continue
		}
		st.missingTicks++
		if st.missingTicks >= defaultMissEvictLimit {
			delete(d.trackers, pid)
		}
	}
}

func (d *StatisticalDetector) evictTrackerLocked() {
	var victimPID int32
	var victimTime time.Time
	victimMissing := -1
	victimActive := true
	found := false

	for pid, st := range d.trackers {
		if !found ||
			st.missingTicks > victimMissing ||
			(st.missingTicks == victimMissing && !st.activeAlert && victimActive) ||
			(st.missingTicks == victimMissing && st.activeAlert == victimActive && st.firstSeenAt.Before(victimTime)) {
			victimPID = pid
			victimTime = st.firstSeenAt
			victimMissing = st.missingTicks
			victimActive = st.activeAlert
			found = true
		}
	}
	if found {
		delete(d.trackers, victimPID)
	}
}

func (d *StatisticalDetector) evaluateProcessLocked(
	ctx context.Context,
	st *processState,
	proc metrics.ProcessMetrics,
	val uint64,
	sys metrics.SystemResourceMetrics,
	now time.Time,
) (Signal, bool) {
	ts := proc.SampledAt
	if ts.IsZero() {
		ts = now
	}

	// Update EWMA before appending so we compare against established trend when needed.
	prevEWMA := st.ewma
	if !st.hasEWMA {
		st.ewma = float64(val)
		st.hasEWMA = true
		prevEWMA = float64(val)
	} else {
		alpha := d.cfg.EWMAAlpha
		st.ewma = alpha*float64(val) + (1.0-alpha)*st.ewma
	}

	maxHist := d.cfg.MovingAverageWindow * 2
	if maxHist < 12 {
		maxHist = 12
	}
	st.history = append(st.history, samplePoint{at: ts, bytes: val})
	if len(st.history) > maxHist {
		drop := len(st.history) - maxHist
		copy(st.history, st.history[drop:])
		st.history = st.history[:maxHist]
	}

	ma := movingAverage(st.history, d.cfg.MovingAverageWindow)
	slopeBpm, monoRatio := growthMetrics(st.history)

	var basePtr *baseline.Baseline
	if d.opts.BaselineLookup != nil && proc.Identity.AppKey != "" {
		if b, err := d.opts.BaselineLookup(ctx, proc.Identity.AppKey, proc.Memory.PrimaryKind, ts); err == nil &&
			b.Confidence != baseline.ConfidenceInsufficient && b.SampleCount > 0 {
			bCopy := b
			basePtr = &bCopy
		}
	}

	// Capture stable initial reference from pre-spike samples when no historical baseline exists.
	if !st.hasReference && len(st.history) >= minInt(d.cfg.MovingAverageWindow, 3) {
		mean, std := meanStdDev(st.history[:len(st.history)-1])
		if mean > 0 {
			st.refMean = mean
			st.refStdDev = std
			st.hasReference = true
		}
	}

	enterThresh := d.computeEnterThreshold(st, basePtr, prevEWMA)
	exitThresh := enterThresh * (1.0 - d.cfg.HysteresisPercent/100.0)

	// Gradual growth can still trigger anomaly tracking if slope + accumulated gain exceed noise floor
	// and (when a confident baseline exists) current memory exceeds baseline P95.
	aboveBaselineP95 := basePtr == nil || float64(val) > float64(basePtr.P95Bytes)
	gradualGrowthTrigger := st.hasReference &&
		aboveBaselineP95 &&
		slopeBpm >= d.opts.MinGrowthSlopeBpm &&
		monoRatio >= 0.70 &&
		float64(val) >= st.refMean+float64(d.opts.MinNoiseFloorBytes)

	isAboveEnter := float64(val) >= enterThresh || gradualGrowthTrigger
	isBelowExit := float64(val) <= exitThresh && !gradualGrowthTrigger

	if isAboveEnter {
		if st.consecutiveHits == 0 {
			st.elevatedSince = ts
		}
		st.consecutiveHits++
		st.recoveryHits = 0
	} else if isBelowExit {
		if st.activeAlert {
			st.recoveryHits++
			if st.recoveryHits >= d.cfg.RecoverySamplesRequired {
				// Confirmed recovery after alert.
				prevClass := st.lastClass
				if prevClass == "" {
					prevClass = ClassTemporarySpike
				}
				st.activeAlert = false
				st.consecutiveHits = 0
				st.recoveryHits = 0
				st.elevatedSince = time.Time{}
				st.lastClass = ""
				st.cooldownUntil = time.Time{}
				// Refresh reference mean and standard deviation on recovery.
				recMean, recStd := meanStdDev(st.history)
				if recMean > 0 {
					st.refMean = recMean
					st.refStdDev = recStd
				} else {
					st.refMean = ma
				}
				return Signal{
					Process:           proc.Identity,
					MetricKind:        proc.Memory.PrimaryKind,
					CurrentBytes:      val,
					MovingAvgBytes:    ma,
					EWMABytes:         st.ewma,
					GrowthBytesPerMin: slopeBpm,
					ConsecutiveHits:   0,
					Baseline:          basePtr,
					Confidence:        computeConfidence(st, basePtr, slopeBpm, monoRatio),
					Classification:    prevClass,
					Recovered:         true,
					DetectedAt:        ts,
				}, true
			}
		} else {
			// Below exit before alert fired: transient blip resets cleanly.
			st.consecutiveHits = 0
			st.elevatedSince = time.Time{}
			if st.hasReference && !gradualGrowthTrigger && slopeBpm < d.opts.MinGrowthSlopeBpm {
				// Slowly adapt reference during steady normal workload behavior,
				// but freeze it if monotonic upward growth is underway.
				st.refMean = 0.2*ma + 0.8*st.refMean
			}
		}
	}

	// Only evaluate new triggers or escalations on samples that actually breach enterThresh.
	// Samples inside the hysteresis band neither escalate nor clear an active alert.
	if !isAboveEnter || st.consecutiveHits < d.cfg.ConsecutiveSamplesRequired {
		return Signal{}, false
	}

	class := d.classifyAnomaly(st, slopeBpm, monoRatio, sys, ts)
	conf := computeConfidence(st, basePtr, slopeBpm, monoRatio)

	// Deduplication & cooldown: emit on first trigger, escalation, or cooldown expiration.
	escalated := st.activeAlert && severityRank(class) > severityRank(st.lastClass)
	cooldownElapsed := !st.cooldownUntil.IsZero() && !ts.Before(st.cooldownUntil)
	if st.activeAlert && !escalated && !cooldownElapsed {
		return Signal{}, false
	}

	st.activeAlert = true
	st.lastClass = class
	st.cooldownUntil = ts.Add(d.cfg.AlertCooldown)

	return Signal{
		Process:           proc.Identity,
		MetricKind:        proc.Memory.PrimaryKind,
		CurrentBytes:      val,
		MovingAvgBytes:    ma,
		EWMABytes:         st.ewma,
		GrowthBytesPerMin: slopeBpm,
		ConsecutiveHits:   st.consecutiveHits,
		Baseline:          basePtr,
		Confidence:        conf,
		Classification:    class,
		Recovered:         false,
		DetectedAt:        ts,
	}, true
}

func (d *StatisticalDetector) computeEnterThreshold(st *processState, b *baseline.Baseline, prevEWMA float64) float64 {
	floor := float64(d.opts.MinNoiseFloorBytes)
	if b != nil {
		zBound := b.MeanBytes + d.cfg.ProcessSpikeZScore*b.StdDevBytes
		pBound := float64(b.P95Bytes)
		baseCenter := math.Max(zBound, pBound)
		return math.Max(baseCenter, float64(b.MedianBytes)+floor)
	}
	if st.hasReference {
		zBound := st.refMean + d.cfg.ProcessSpikeZScore*st.refStdDev
		relBound := st.refMean * (1.0 + d.opts.MinRelativeJump)
		floorBound := st.refMean + floor
		return math.Max(zBound, math.Max(relBound, floorBound))
	}
	// Very early samples before reference stabilizes: require a clear jump above EWMA + floor.
	return math.Max(prevEWMA*(1.0+d.opts.MinRelativeJump), prevEWMA+floor)
}

func (d *StatisticalDetector) classifyAnomaly(
	st *processState,
	slopeBpm float64,
	monoRatio float64,
	sys metrics.SystemResourceMetrics,
	now time.Time,
) Classification {
	elevatedDur := time.Duration(0)
	if !st.elevatedSince.IsZero() && now.After(st.elevatedSince) {
		elevatedDur = now.Sub(st.elevatedSince)
	}

	isGrowing := slopeBpm >= d.opts.MinGrowthSlopeBpm && monoRatio >= 0.70
	sustained := elevatedDur >= d.cfg.SustainedHighDuration || st.consecutiveHits >= d.cfg.ConsecutiveSamplesRequired*2
	obsSpan := time.Duration(0)
	if !st.firstSeenAt.IsZero() && now.After(st.firstSeenAt) {
		obsSpan = now.Sub(st.firstSeenAt)
	}
	leakSpanOK := d.opts.MinLeakObservation <= 0 || (obsSpan >= d.opts.MinLeakObservation && elevatedDur >= d.opts.MinLeakObservation)

	if isGrowing && sustained && monoRatio >= 0.80 && leakSpanOK {
		return ClassPotentialLeak
	}
	if isGrowing {
		return ClassContinuousGrowth
	}
	if sustained || (d.cfg.SystemPressureThresholdPct > 0 && sys.Memory.MemoryPressurePercent >= d.cfg.SystemPressureThresholdPct && st.consecutiveHits >= d.cfg.ConsecutiveSamplesRequired) {
		return ClassSustainedHighUsage
	}
	return ClassTemporarySpike
}

func computeConfidence(st *processState, b *baseline.Baseline, slopeBpm, monoRatio float64) float64 {
	score := 0.35
	if st.consecutiveHits >= 3 {
		score += 0.20
	}
	if st.consecutiveHits >= 6 {
		score += 0.15
	}
	if b != nil {
		score += 0.20 * b.ConfidenceScore
	}
	if slopeBpm > 0 && monoRatio >= 0.75 {
		score += 0.10
	}
	if score > 0.95 {
		score = 0.95
	}
	return score
}

func severityRank(c Classification) int {
	switch c {
	case ClassNormalWorkload:
		return 0
	case ClassTemporarySpike:
		return 1
	case ClassSustainedHighUsage:
		return 2
	case ClassContinuousGrowth:
		return 3
	case ClassPotentialLeak:
		return 4
	default:
		return 0
	}
}

func movingAverage(points []samplePoint, window int) float64 {
	if len(points) == 0 {
		return 0
	}
	if window <= 0 || window > len(points) {
		window = len(points)
	}
	slice := points[len(points)-window:]
	var sum float64
	for _, p := range slice {
		sum += float64(p.bytes)
	}
	return sum / float64(len(slice))
}

func meanStdDev(points []samplePoint) (float64, float64) {
	if len(points) == 0 {
		return 0, 0
	}
	var sum float64
	for _, p := range points {
		sum += float64(p.bytes)
	}
	mean := sum / float64(len(points))
	if len(points) == 1 {
		return mean, 0
	}
	var sq float64
	for _, p := range points {
		d := float64(p.bytes) - mean
		sq += d * d
	}
	return mean, math.Sqrt(sq / float64(len(points)))
}

// growthMetrics calculates OLS linear slope (bytes/min) and fraction of strictly rising steps.
func growthMetrics(points []samplePoint) (slopeBytesPerMin float64, monotonicRatio float64) {
	n := len(points)
	if n < 2 {
		return 0, 0
	}

	sorted := points
	for i := 1; i < n; i++ {
		if points[i].at.Before(points[i-1].at) {
			sorted = make([]samplePoint, n)
			copy(sorted, points)
			sort.Slice(sorted, func(i, j int) bool {
				return sorted[i].at.Before(sorted[j].at)
			})
			break
		}
	}

	t0 := sorted[0].at
	var sumX, sumY, sumXY, sumXX float64
	var rises int
	for i, p := range sorted {
		x := p.at.Sub(t0).Minutes()
		y := float64(p.bytes)
		sumX += x
		sumY += y
		sumXY += x * y
		sumXX += x * x
		if i > 0 && p.bytes > sorted[i-1].bytes {
			rises++
		}
	}
	monotonicRatio = float64(rises) / float64(n-1)
	denom := float64(n)*sumXX - sumX*sumX
	if denom <= 1e-9 {
		return 0, monotonicRatio
	}
	slopeBytesPerMin = (float64(n)*sumXY - sumX*sumY) / denom
	return slopeBytesPerMin, monotonicRatio
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
