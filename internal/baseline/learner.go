package baseline

import (
	"context"
	"errors"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/metrics"
)

// Store is the persistence contract required by StatisticalLearner without importing internal/storage.
type Store interface {
	UpsertBaseline(ctx context.Context, b Baseline) error
	GetBaseline(ctx context.Context, appKey string, kind metrics.MemoryMetricKind, bucketHour *int) (Baseline, error)
}

const defaultMaxBaselineBuckets = 2000

type bucketKey struct {
	appKey     string
	metricKind metrics.MemoryMetricKind
	hour       int // -1 for global (all-hours) baseline
}

type sampleWindow struct {
	firstAt       time.Time
	lastAt        time.Time
	totalSeen     int
	priorCount    int
	priorDuration time.Duration
	hasPersisted  bool
	values        []uint64
	dirty         bool
	cached        Baseline
}

// StatisticalLearner builds bounded, confidence-gated historical baselines
// across global and time-of-day buckets.
type StatisticalLearner struct {
	cfg        config.BaselineConfig
	store      Store
	maxReserve int

	mu      sync.Mutex
	windows map[bucketKey]*sampleWindow
}

// NewStatisticalLearner constructs a historical baseline learner.
func NewStatisticalLearner(cfg config.BaselineConfig, store Store) *StatisticalLearner {
	maxReserve := cfg.HighConfidenceSamples * 2
	if maxReserve < 512 {
		maxReserve = 512
	}
	return &StatisticalLearner{
		cfg:        cfg,
		store:      store,
		maxReserve: maxReserve,
		windows:    make(map[bucketKey]*sampleWindow),
	}
}

// Observe records a non-self process metric into both its global and time-bucketed windows.
func (l *StatisticalLearner) Observe(ctx context.Context, sample metrics.ProcessMetrics) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if sample.IsSelf || sample.Identity.AppKey == "" {
		return nil
	}
	val, ok := sample.Memory.PrimaryValue()
	if !ok {
		return nil
	}
	ts := sample.SampledAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	globalKey := bucketKey{
		appKey:     sample.Identity.AppKey,
		metricKind: sample.Memory.PrimaryKind,
		hour:       -1,
	}
	l.observeBucket(ctx, globalKey, val, ts)

	if l.cfg.TimeBucketMinutes > 0 {
		hourKey := bucketKey{
			appKey:     sample.Identity.AppKey,
			metricKind: sample.Memory.PrimaryKind,
			hour:       ts.UTC().Hour(),
		}
		l.observeBucket(ctx, hourKey, val, ts)
	}
	return nil
}

func (l *StatisticalLearner) observeBucket(ctx context.Context, k bucketKey, val uint64, ts time.Time) {
	// Seed from persisted SQLite baseline on first sight after restart so prior
	// observation counts and durations are preserved rather than reset to zero.
	l.mu.Lock()
	_, exists := l.windows[k]
	l.mu.Unlock()

	var seeded *Baseline
	if !exists && l.store != nil {
		var hourPtr *int
		if k.hour >= 0 {
			h := k.hour
			hourPtr = &h
		}
		if b, err := l.store.GetBaseline(ctx, k.appKey, k.metricKind, hourPtr); err == nil {
			seeded = &b
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	l.recordLocked(k, val, ts, seeded)
}

// GetBaseline returns the most specific baseline (hourly bucket if confident, otherwise global).
// If neither has sufficient sample count and observation duration, ConfidenceInsufficient is returned.
func (l *StatisticalLearner) GetBaseline(ctx context.Context, appKey string, kind metrics.MemoryMetricKind, at time.Time) (Baseline, error) {
	if err := ctx.Err(); err != nil {
		return Baseline{}, err
	}
	if appKey == "" {
		return Baseline{}, errors.New("appKey must be non-empty")
	}

	global, hasGlobal := l.lookupBucket(ctx, bucketKey{appKey: appKey, metricKind: kind, hour: -1})

	if l.cfg.TimeBucketMinutes > 0 {
		h := at.UTC().Hour()
		if b, ok := l.lookupBucket(ctx, bucketKey{appKey: appKey, metricKind: kind, hour: h}); ok &&
			b.Confidence != ConfidenceInsufficient {
			if !hasGlobal || b.Confidence == ConfidenceHigh || b.Confidence == ConfidenceMedium || global.Confidence == ConfidenceInsufficient {
				return b, nil
			}
		}
	}

	if hasGlobal {
		return global, nil
	}

	return Baseline{
		AppKey:     appKey,
		MetricKind: kind,
		Confidence: ConfidenceInsufficient,
		UpdatedAt:  time.Now().UTC(),
	}, nil
}

// Flush persists all updated baselines to the backing store if configured.
func (l *StatisticalLearner) Flush(ctx context.Context) error {
	if l.store == nil {
		return nil
	}

	l.mu.Lock()
	var toPersist []Baseline
	var keys []bucketKey
	for k, w := range l.windows {
		if w.dirty {
			toPersist = append(toPersist, w.cached)
			keys = append(keys, k)
		}
	}
	l.mu.Unlock()

	for i, b := range toPersist {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := l.store.UpsertBaseline(ctx, b); err != nil {
			return err
		}
		l.mu.Lock()
		if w, exists := l.windows[keys[i]]; exists {
			w.dirty = false
		}
		l.mu.Unlock()
	}
	return nil
}

// Reset clears all in-memory baseline windows so a history wipe cannot be resurrected on Flush.
func (l *StatisticalLearner) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.windows = make(map[bucketKey]*sampleWindow)
}

func (l *StatisticalLearner) evictOldestBucketLocked() {
	var victim bucketKey
	var victimTime time.Time
	victimDirty := true
	found := false

	for k, w := range l.windows {
		if !found || (!w.dirty && victimDirty) || (w.dirty == victimDirty && w.lastAt.Before(victimTime)) {
			victim = k
			victimTime = w.lastAt
			victimDirty = w.dirty
			found = true
		}
	}
	if found {
		delete(l.windows, victim)
	}
}

func (l *StatisticalLearner) recordLocked(k bucketKey, val uint64, ts time.Time, seeded *Baseline) {
	w, exists := l.windows[k]
	if !exists {
		if len(l.windows) >= defaultMaxBaselineBuckets {
			l.evictOldestBucketLocked()
		}
		w = &sampleWindow{firstAt: ts, lastAt: ts}
		if seeded != nil {
			w.priorCount = seeded.SampleCount
			w.priorDuration = seeded.ObservationDuration
			w.hasPersisted = true
			w.cached = *seeded
		}
		l.windows[k] = w
	}
	if ts.Before(w.firstAt) {
		w.firstAt = ts
	}
	if ts.After(w.lastAt) {
		w.lastAt = ts
	}
	w.totalSeen++
	w.values = append(w.values, val)
	if len(w.values) > l.maxReserve {
		w.values = w.values[len(w.values)-l.maxReserve:]
	}

	// Preserve richer persisted distribution until enough new post-restart samples accumulate.
	if w.hasPersisted && len(w.values) < l.cfg.MinSampleCount {
		return
	}

	w.cached = l.computeBaseline(k, w)
	w.dirty = true
}

func (l *StatisticalLearner) lookupBucket(ctx context.Context, k bucketKey) (Baseline, bool) {
	l.mu.Lock()
	w, exists := l.windows[k]
	if exists {
		b := w.cached
		l.mu.Unlock()
		return b, true
	}
	l.mu.Unlock()

	if l.store == nil {
		return Baseline{}, false
	}
	var hourPtr *int
	if k.hour >= 0 {
		h := k.hour
		hourPtr = &h
	}
	b, err := l.store.GetBaseline(ctx, k.appKey, k.metricKind, hourPtr)
	if err != nil {
		return Baseline{}, false
	}
	return b, true
}

func (l *StatisticalLearner) computeBaseline(k bucketKey, w *sampleWindow) Baseline {
	sessionDur := w.lastAt.Sub(w.firstAt)
	if sessionDur < 0 {
		sessionDur = 0
	}
	obsDur := w.priorDuration + sessionDur
	totalSamples := w.priorCount + w.totalSeen

	sorted := make([]uint64, len(w.values))
	copy(sorted, w.values)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	mean, std := computeMeanStd(sorted)
	score, level := l.scoreConfidence(totalSamples, obsDur)

	var hourPtr *int
	if k.hour >= 0 {
		h := k.hour
		hourPtr = &h
	}

	return Baseline{
		AppKey:              k.appKey,
		MetricKind:          k.metricKind,
		SampleCount:         totalSamples,
		ObservationDuration: obsDur,
		MedianBytes:         percentile(sorted, 50),
		P75Bytes:            percentile(sorted, 75),
		P90Bytes:            percentile(sorted, 90),
		P95Bytes:            percentile(sorted, 95),
		P99Bytes:            percentile(sorted, 99),
		MeanBytes:           mean,
		StdDevBytes:         std,
		ConfidenceScore:     score,
		Confidence:          level,
		TimeBucketHour:      hourPtr,
		UpdatedAt:           w.lastAt,
	}
}

func (l *StatisticalLearner) scoreConfidence(samples int, obsDur time.Duration) (float64, ConfidenceLevel) {
	sampleFrac := float64(samples) / float64(l.cfg.HighConfidenceSamples)
	if sampleFrac > 1 {
		sampleFrac = 1
	}
	durFrac := 0.0
	if l.cfg.HighConfidenceDuration > 0 {
		durFrac = obsDur.Seconds() / l.cfg.HighConfidenceDuration.Seconds()
		if durFrac > 1 {
			durFrac = 1
		}
	}
	raw := 0.5*sampleFrac + 0.5*durFrac

	// Hard guard: never produce a confident baseline before meeting BOTH minimum count and duration.
	if samples < l.cfg.MinSampleCount || obsDur < l.cfg.MinObservationDuration {
		capped := raw * 0.9
		if capped >= l.cfg.ConfidenceThresholdLow {
			capped = l.cfg.ConfidenceThresholdLow * 0.9
		}
		return capped, ConfidenceInsufficient
	}

	if raw < l.cfg.ConfidenceThresholdLow {
		raw = l.cfg.ConfidenceThresholdLow
	}
	if raw > 1.0 {
		raw = 1.0
	}
	if raw >= l.cfg.ConfidenceThresholdHigh {
		return raw, ConfidenceHigh
	}
	mid := (l.cfg.ConfidenceThresholdLow + l.cfg.ConfidenceThresholdHigh) / 2.0
	if raw >= mid {
		return raw, ConfidenceMedium
	}
	return raw, ConfidenceLow
}

func percentile(sorted []uint64, p int) uint64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 || p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[len(sorted)-1]
	}
	idx := int(math.Ceil(float64(p)/100.0*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func computeMeanStd(vals []uint64) (float64, float64) {
	if len(vals) == 0 {
		return 0, 0
	}
	var sum float64
	for _, v := range vals {
		sum += float64(v)
	}
	mean := sum / float64(len(vals))
	if len(vals) == 1 {
		return mean, 0
	}
	var sq float64
	for _, v := range vals {
		d := float64(v) - mean
		sq += d * d
	}
	return mean, math.Sqrt(sq / float64(len(vals)))
}
