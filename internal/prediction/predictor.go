package prediction

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/memory-spike/memguard/internal/metrics"
)

// Config tunes short-term trend forecasting bounds and uncertainty gates.
type Config struct {
	MinSamples          int
	MinObservationSpan  time.Duration
	MaxHorizon          time.Duration
	MaxSamplesPerSeries int
	HighPressurePercent float64
	ModeratePressurePct float64
	ProcessHighSharePct float64
	ProcessModSharePct  float64
}

// DefaultConfig returns conservative forecasting parameters.
func DefaultConfig() Config {
	return Config{
		MinSamples:          6,
		MinObservationSpan:  2 * time.Minute,
		MaxHorizon:          2 * time.Hour,
		MaxSamplesPerSeries: 120,
		HighPressurePercent: 85.0,
		ModeratePressurePct: 70.0,
		ProcessHighSharePct: 50.0,
		ProcessModSharePct:  25.0,
	}
}

type procPoint struct {
	at    time.Time
	bytes uint64
}

type sysPoint struct {
	at          time.Time
	pressurePct float64
	totalRAM    uint64
}

const (
	maxTrackedProcSeries = 500
	procMissEvictTicks   = 3
	maxRelativeErrorCap  = 10.0
)

type procSeries struct {
	identity     metrics.ProcessIdentity
	kind         metrics.MemoryMetricKind
	points       []procPoint
	missingTicks int
}

type pendingForecast struct {
	identity metrics.ProcessIdentity
	pred     MemoryPrediction
	dueAt    time.Time
}

// ErrorStats summarizes realized forecast accuracy over evaluated predictions.
type ErrorStats struct {
	EvaluatedCount    int     `json:"evaluated_count"`
	MeanAbsErrorBytes uint64  `json:"mean_abs_error_bytes"`
	MeanRelativeError float64 `json:"mean_relative_error"`
}

// TrendPredictor computes bounded short-term linear forecasts with confidence intervals
// and tracks realized prediction errors without presenting uncertain guesses as facts.
type TrendPredictor struct {
	cfg Config

	mu         sync.Mutex
	procs      map[int32]*procSeries
	sysHistory []sysPoint
	pending    []pendingForecast
	errors     []ErrorRecord
}

// NewTrendPredictor builds a thread-safe TrendPredictor.
func NewTrendPredictor(cfg Config) *TrendPredictor {
	def := DefaultConfig()
	if cfg.MinSamples <= 0 {
		cfg.MinSamples = def.MinSamples
	}
	if cfg.MinObservationSpan <= 0 {
		cfg.MinObservationSpan = def.MinObservationSpan
	}
	if cfg.MaxHorizon <= 0 {
		cfg.MaxHorizon = def.MaxHorizon
	}
	if cfg.MaxSamplesPerSeries <= 0 {
		cfg.MaxSamplesPerSeries = def.MaxSamplesPerSeries
	}
	if cfg.HighPressurePercent <= 0 {
		cfg.HighPressurePercent = def.HighPressurePercent
	}
	if cfg.ModeratePressurePct <= 0 {
		cfg.ModeratePressurePct = def.ModeratePressurePct
	}
	if cfg.ProcessHighSharePct <= 0 {
		cfg.ProcessHighSharePct = def.ProcessHighSharePct
	}
	if cfg.ProcessModSharePct <= 0 {
		cfg.ProcessModSharePct = def.ProcessModSharePct
	}
	return &TrendPredictor{
		cfg:   cfg,
		procs: make(map[int32]*procSeries),
	}
}

// ObserveSnapshot feeds live system and process observations into bounded forecast windows.
func (p *TrendPredictor) ObserveSnapshot(ctx context.Context, snap metrics.MetricSnapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ts := snap.CollectedAt
	if ts.IsZero() {
		ts = snap.System.Timestamp
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	p.sysHistory = append(p.sysHistory, sysPoint{
		at:          ts,
		pressurePct: snap.System.Memory.MemoryPressurePercent,
		totalRAM:    snap.System.Memory.TotalRAMBytes,
	})
	if len(p.sysHistory) > p.cfg.MaxSamplesPerSeries {
		drop := len(p.sysHistory) - p.cfg.MaxSamplesPerSeries
		copy(p.sysHistory, p.sysHistory[drop:])
		p.sysHistory = p.sysHistory[:p.cfg.MaxSamplesPerSeries]
	}

	seen := make(map[int32]struct{}, len(snap.Processes))
	for _, proc := range snap.Processes {
		if proc.IsSelf {
			continue
		}
		val, ok := proc.Memory.PrimaryValue()
		if !ok {
			continue
		}
		pid := proc.Identity.PID
		seen[pid] = struct{}{}
		pts := proc.SampledAt
		if pts.IsZero() {
			pts = ts
		}
		ser, exists := p.procs[pid]
		if !exists || !ser.identity.Matches(proc.Identity) || ser.kind != proc.Memory.PrimaryKind {
			if !exists && len(p.procs) >= maxTrackedProcSeries {
				p.evictOldestSeriesLocked()
			}
			ser = &procSeries{identity: proc.Identity, kind: proc.Memory.PrimaryKind}
			p.procs[pid] = ser
		}
		ser.missingTicks = 0
		ser.points = append(ser.points, procPoint{at: pts, bytes: val})
		if len(ser.points) > p.cfg.MaxSamplesPerSeries {
			drop := len(ser.points) - p.cfg.MaxSamplesPerSeries
			copy(ser.points, ser.points[drop:])
			ser.points = ser.points[:p.cfg.MaxSamplesPerSeries]
		}
	}

	for pid, ser := range p.procs {
		if _, alive := seen[pid]; alive {
			continue
		}
		ser.missingTicks++
		if ser.missingTicks >= procMissEvictTicks {
			delete(p.procs, pid)
		}
	}
	return nil
}

func (p *TrendPredictor) evictOldestSeriesLocked() {
	var victimPID int32
	var victimAt time.Time
	found := false
	for pid, ser := range p.procs {
		var last time.Time
		if len(ser.points) > 0 {
			last = ser.points[len(ser.points)-1].at
		}
		if !found || last.Before(victimAt) {
			victimPID = pid
			victimAt = last
			found = true
		}
	}
	if found {
		delete(p.procs, victimPID)
	}
}

// Reset clears all in-memory forecast series, pending evaluations, and error history.
func (p *TrendPredictor) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.procs = make(map[int32]*procSeries)
	p.sysHistory = nil
	p.pending = nil
	p.errors = nil
}

// PredictProcess projects short-term memory usage for identity over horizon.
func (p *TrendPredictor) PredictProcess(
	ctx context.Context,
	identity metrics.ProcessIdentity,
	horizon time.Duration,
) (MemoryPrediction, error) {
	if err := ctx.Err(); err != nil {
		return MemoryPrediction{}, err
	}
	if horizon <= 0 || horizon > p.cfg.MaxHorizon {
		return MemoryPrediction{}, fmt.Errorf("horizon %s must be in (0, %s]", horizon, p.cfg.MaxHorizon)
	}

	now := time.Now().UTC()

	p.mu.Lock()
	ser, ok := p.procs[identity.PID]
	var pts []procPoint
	var kind metrics.MemoryMetricKind
	var totalRAM uint64
	if ok && ser.identity.Matches(identity) {
		pts = make([]procPoint, len(ser.points))
		copy(pts, ser.points)
		kind = ser.kind
	}
	if len(p.sysHistory) > 0 {
		totalRAM = p.sysHistory[len(p.sysHistory)-1].totalRAM
	}
	meanRelErr := p.meanRelativeErrorLocked()
	p.mu.Unlock()

	sort.Slice(pts, func(i, j int) bool { return pts[i].at.Before(pts[j].at) })
	if len(pts) < p.cfg.MinSamples || pts[len(pts)-1].at.Sub(pts[0].at) < p.cfg.MinObservationSpan {
		return MemoryPrediction{
			TargetAppKey:        identity.AppKey,
			MetricKind:          kind,
			Horizon:             horizon,
			Confidence:          0.20,
			PressureRisk:        RiskUncertain,
			InsufficientHistory: true,
			GeneratedAt:         now,
		}, nil
	}

	if !pts[len(pts)-1].at.IsZero() {
		now = pts[len(pts)-1].at
	}

	xs := make([]float64, len(pts))
	ys := make([]float64, len(pts))
	t0 := pts[0].at
	for i, pt := range pts {
		xs[i] = pt.at.Sub(t0).Minutes()
		ys[i] = float64(pt.bytes)
	}

	slope, r2, stdErr := linearFit(xs, ys)
	lastY := ys[len(ys)-1]
	projected := lastY + slope*horizon.Minutes()
	if projected < 0 {
		projected = 0
	}

	// Uncertainty widens with horizon and residual error.
	spanMin := xs[len(xs)-1]
	horizonRatio := 1.0
	if spanMin > 0 {
		horizonRatio = 1.0 + (horizon.Minutes() / spanMin)
	}
	margin := math.Max(2.0*stdErr*math.Sqrt(horizonRatio), lastY*0.05)
	lower := projected - margin
	if lower < 0 {
		lower = 0
	}
	upper := projected + margin

	conf := computeForecastConfidence(len(pts), p.cfg.MinSamples, r2, horizonRatio, meanRelErr)
	risk := classifyProcessRisk(projected, totalRAM, conf, p.cfg)

	pred := MemoryPrediction{
		TargetAppKey:        identity.AppKey,
		MetricKind:          kind,
		Horizon:             horizon,
		PredictedBytes:      safeRoundUint64(projected),
		LowerBoundBytes:     safeRoundUint64(lower),
		UpperBoundBytes:     safeRoundUint64(upper),
		Confidence:          conf,
		PressureRisk:        risk,
		InsufficientHistory: false,
		GeneratedAt:         now,
	}

	p.mu.Lock()
	p.enqueuePendingLocked(identity, pred, now.Add(horizon))
	p.mu.Unlock()

	return pred, nil
}

// PredictSystemPressure forecasts near-term host RAM pressure risk.
func (p *TrendPredictor) PredictSystemPressure(ctx context.Context, horizon time.Duration) (PressureRisk, float64, error) {
	if err := ctx.Err(); err != nil {
		return RiskUncertain, 0, err
	}
	if horizon <= 0 || horizon > p.cfg.MaxHorizon {
		return RiskUncertain, 0, fmt.Errorf("horizon %s must be in (0, %s]", horizon, p.cfg.MaxHorizon)
	}

	p.mu.Lock()
	sys := make([]sysPoint, len(p.sysHistory))
	copy(sys, p.sysHistory)
	meanRelErr := p.meanRelativeErrorLocked()
	p.mu.Unlock()

	sort.Slice(sys, func(i, j int) bool { return sys[i].at.Before(sys[j].at) })
	if len(sys) < p.cfg.MinSamples || sys[len(sys)-1].at.Sub(sys[0].at) < p.cfg.MinObservationSpan {
		return RiskUncertain, 0.20, nil
	}

	xs := make([]float64, len(sys))
	ys := make([]float64, len(sys))
	t0 := sys[0].at
	for i, s := range sys {
		xs[i] = s.at.Sub(t0).Minutes()
		ys[i] = s.pressurePct
	}
	slope, r2, _ := linearFit(xs, ys)
	proj := ys[len(ys)-1] + slope*horizon.Minutes()
	if proj < 0 {
		proj = 0
	}
	if proj > 100 {
		proj = 100
	}

	spanMin := xs[len(xs)-1]
	horizonRatio := 1.0
	if spanMin > 0 {
		horizonRatio = 1.0 + (horizon.Minutes() / spanMin)
	}
	conf := computeForecastConfidence(len(sys), p.cfg.MinSamples, r2, horizonRatio, meanRelErr)
	if conf < 0.40 {
		return RiskUncertain, conf, nil
	}
	if proj >= p.cfg.HighPressurePercent {
		return RiskHigh, conf, nil
	}
	if proj >= p.cfg.ModeratePressurePct {
		return RiskModerate, conf, nil
	}
	return RiskLow, conf, nil
}

// RecordOutcome evaluates realized prediction error against an earlier forecast.
func (p *TrendPredictor) RecordOutcome(ctx context.Context, pred MemoryPrediction, actualBytes uint64) (ErrorRecord, error) {
	if err := ctx.Err(); err != nil {
		return ErrorRecord{}, err
	}
	if pred.TargetAppKey == "" {
		return ErrorRecord{}, errors.New("prediction target_app_key must be non-empty")
	}
	if pred.InsufficientHistory {
		return ErrorRecord{}, errors.New("cannot record outcome for insufficient-history prediction")
	}

	rec := buildErrorRecord(pred, actualBytes, time.Now().UTC())
	p.mu.Lock()
	p.appendErrorLocked(rec)
	p.mu.Unlock()
	return rec, nil
}

// EvaluatePending checks previously issued forecasts whose horizon has elapsed
// against snap.Processes and records realized errors automatically.
func (p *TrendPredictor) EvaluatePending(ctx context.Context, snap metrics.MetricSnapshot) ([]ErrorRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := snap.CollectedAt
	if now.IsZero() {
		now = snap.System.Timestamp
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	byPID := make(map[int32]metrics.ProcessMetrics, len(snap.Processes))
	for _, proc := range snap.Processes {
		if !proc.IsSelf {
			byPID[proc.Identity.PID] = proc
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.pending) == 0 {
		return nil, nil
	}

	var evaluated []ErrorRecord
	remaining := p.pending[:0]

	for _, pf := range p.pending {
		if now.Before(pf.dueAt) {
			remaining = append(remaining, pf)
			continue
		}
		proc, ok := byPID[pf.identity.PID]
		if !ok {
			// Wait briefly for transient missing-process-info before dropping exited processes.
			if now.Sub(pf.dueAt) <= 2*time.Minute {
				remaining = append(remaining, pf)
			}
			continue
		}
		if !proc.Identity.Matches(pf.identity) || proc.Memory.PrimaryKind != pf.pred.MetricKind {
			// PID was reused by another process: drop without polluting error metrics.
			continue
		}
		actual, hasVal := proc.Memory.PrimaryValue()
		if !hasVal {
			continue
		}
		rec := buildErrorRecord(pf.pred, actual, now)
		p.appendErrorLocked(rec)
		evaluated = append(evaluated, rec)
	}

	p.pending = remaining
	return evaluated, nil
}

func (p *TrendPredictor) enqueuePendingLocked(id metrics.ProcessIdentity, pred MemoryPrediction, dueAt time.Time) {
	const maxPending = 100
	for _, existing := range p.pending {
		diff := dueAt.Sub(existing.dueAt)
		if diff < 0 {
			diff = -diff
		}
		if existing.identity.Matches(id) && existing.pred.Horizon == pred.Horizon && diff < pred.Horizon/2 {
			return
		}
	}
	p.pending = append(p.pending, pendingForecast{
		identity: id,
		pred:     pred,
		dueAt:    dueAt,
	})
	if len(p.pending) > maxPending {
		drop := len(p.pending) - maxPending
		copy(p.pending, p.pending[drop:])
		p.pending = p.pending[:maxPending]
	}
}

func (p *TrendPredictor) appendErrorLocked(rec ErrorRecord) {
	p.errors = append(p.errors, rec)
	if len(p.errors) > 200 {
		drop := len(p.errors) - 200
		copy(p.errors, p.errors[drop:])
		p.errors = p.errors[:200]
	}
}

func safeRoundUint64(v float64) uint64 {
	if math.IsNaN(v) || math.IsInf(v, -1) || v <= 0 {
		return 0
	}
	r := math.Round(v)
	if math.IsInf(r, 1) || r >= float64(math.MaxUint64) {
		return math.MaxUint64
	}
	return uint64(r)
}

func buildErrorRecord(pred MemoryPrediction, actualBytes uint64, at time.Time) ErrorRecord {
	var absErr uint64
	if actualBytes >= pred.PredictedBytes {
		absErr = actualBytes - pred.PredictedBytes
	} else {
		absErr = pred.PredictedBytes - actualBytes
	}
	var relErr float64
	if actualBytes > 0 {
		relErr = float64(absErr) / float64(actualBytes)
		if relErr > maxRelativeErrorCap {
			relErr = maxRelativeErrorCap
		}
	}
	return ErrorRecord{
		PredictionID:   fmt.Sprintf("pred-%s-%d", pred.TargetAppKey, pred.GeneratedAt.UTC().UnixNano()),
		PredictedBytes: pred.PredictedBytes,
		ActualBytes:    actualBytes,
		AbsErrorBytes:  absErr,
		RelativeError:  relErr,
		EvaluatedAt:    at.UTC(),
	}
}

// Stats returns aggregated accuracy metrics across recorded prediction outcomes.
func (p *TrendPredictor) Stats() ErrorStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.errors) == 0 {
		return ErrorStats{}
	}
	var sumAbs uint64
	var sumRel float64
	for _, e := range p.errors {
		sumAbs += e.AbsErrorBytes
		sumRel += e.RelativeError
	}
	n := uint64(len(p.errors))
	return ErrorStats{
		EvaluatedCount:    len(p.errors),
		MeanAbsErrorBytes: sumAbs / n,
		MeanRelativeError: sumRel / float64(len(p.errors)),
	}
}

func (p *TrendPredictor) meanRelativeErrorLocked() float64 {
	if len(p.errors) == 0 {
		return 0
	}
	var sum float64
	for _, e := range p.errors {
		sum += e.RelativeError
	}
	return sum / float64(len(p.errors))
}

func linearFit(xs, ys []float64) (slope, r2, stdErr float64) {
	n := float64(len(xs))
	if len(xs) < 2 {
		return 0, 0, 0
	}
	var sumX, sumY, sumXY, sumXX float64
	for i := range xs {
		sumX += xs[i]
		sumY += ys[i]
		sumXY += xs[i] * ys[i]
		sumXX += xs[i] * xs[i]
	}
	denom := n*sumXX - sumX*sumX
	if math.Abs(denom) <= 1e-9 {
		return 0, 0, 0
	}
	slope = (n*sumXY - sumX*sumY) / denom
	meanY := sumY / n
	intercept := meanY - slope*(sumX/n)

	var ssTot, ssRes float64
	for i := range xs {
		pred := intercept + slope*xs[i]
		res := ys[i] - pred
		ssRes += res * res
		diff := ys[i] - meanY
		ssTot += diff * diff
	}
	if ssTot > 1e-9 {
		r2 = 1.0 - (ssRes / ssTot)
		if r2 < 0 {
			r2 = 0
		}
	} else {
		r2 = 1.0
	}
	if len(xs) > 2 {
		stdErr = math.Sqrt(ssRes / float64(len(xs)-2))
	}
	return slope, r2, stdErr
}

func computeForecastConfidence(samples, minSamples int, r2, horizonRatio, meanRelErr float64) float64 {
	sampleScore := math.Min(1.0, float64(samples)/float64(minSamples*3))
	base := 0.35 + 0.35*r2 + 0.20*sampleScore
	// Penalize far extrapolation and large historical relative error.
	if horizonRatio > 1.5 {
		base -= math.Min(0.20, (horizonRatio-1.5)*0.08)
	}
	if meanRelErr > 0.15 {
		base -= math.Min(0.25, (meanRelErr-0.15)*0.5)
	}
	if base < 0.25 {
		base = 0.25
	}
	if base > 0.90 {
		base = 0.90
	}
	return base
}

func classifyProcessRisk(projected float64, totalRAM uint64, conf float64, cfg Config) PressureRisk {
	if conf < 0.40 {
		return RiskUncertain
	}
	if totalRAM == 0 {
		return RiskUncertain
	}
	sharePct := (projected / float64(totalRAM)) * 100.0
	if sharePct >= cfg.ProcessHighSharePct {
		return RiskHigh
	}
	if sharePct >= cfg.ProcessModSharePct {
		return RiskModerate
	}
	return RiskLow
}
