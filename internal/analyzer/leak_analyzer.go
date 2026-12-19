package analyzer

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/investigation"
	"github.com/memory-spike/memguard/internal/metrics"
)

// Config configures conservative evidence thresholds for leak trend analysis.
type Config struct {
	MinSamples               int
	MinObservationSpan       time.Duration
	StrongMinSamples         int
	StrongMinObservationSpan time.Duration
	MinSlopeBytesPerMin      float64
	MinNetGainBytes          uint64
}

// DefaultConfig returns evidence-conservative leak analysis thresholds.
func DefaultConfig() Config {
	return Config{
		MinSamples:               6,
		MinObservationSpan:       5 * time.Minute,
		StrongMinSamples:         12,
		StrongMinObservationSpan: 15 * time.Minute,
		MinSlopeBytesPerMin:      512 * 1024,       // 512 KiB/min
		MinNetGainBytes:          16 * 1024 * 1024, // 16 MiB
	}
}

type trendPoint struct {
	at    time.Time
	bytes uint64
}

// TrendLeakAnalyzer evaluates historical process memory trajectories conservatively,
// strictly distinguishing insufficient evidence from possible or strong sustained growth.
type TrendLeakAnalyzer struct {
	cfg Config
}

// NewTrendLeakAnalyzer builds a TrendLeakAnalyzer using conservative defaults for unset fields.
func NewTrendLeakAnalyzer(cfg Config) *TrendLeakAnalyzer {
	def := DefaultConfig()
	if cfg.MinSamples <= 0 {
		cfg.MinSamples = def.MinSamples
	}
	if cfg.MinObservationSpan <= 0 {
		cfg.MinObservationSpan = def.MinObservationSpan
	}
	if cfg.StrongMinSamples < cfg.MinSamples {
		if def.StrongMinSamples >= cfg.MinSamples {
			cfg.StrongMinSamples = def.StrongMinSamples
		} else {
			cfg.StrongMinSamples = cfg.MinSamples
		}
	}
	if cfg.StrongMinObservationSpan < cfg.MinObservationSpan {
		if def.StrongMinObservationSpan >= cfg.MinObservationSpan {
			cfg.StrongMinObservationSpan = def.StrongMinObservationSpan
		} else {
			cfg.StrongMinObservationSpan = cfg.MinObservationSpan
		}
	}
	if cfg.MinSlopeBytesPerMin <= 0 {
		cfg.MinSlopeBytesPerMin = def.MinSlopeBytesPerMin
	}
	if cfg.MinNetGainBytes == 0 {
		cfg.MinNetGainBytes = def.MinNetGainBytes
	}
	return &TrendLeakAnalyzer{cfg: cfg}
}

// Analyze inspects historical samples matching report.Signal.Process and emits one of
// the four permitted LeakVerdicts with explicit evidence and limitations.
func (a *TrendLeakAnalyzer) Analyze(
	ctx context.Context,
	report investigation.Report,
	history []metrics.ProcessMetrics,
) (LeakAssessment, error) {
	if err := ctx.Err(); err != nil {
		return LeakAssessment{}, err
	}

	now := report.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	points := collectMatchingPoints(report, history)
	limitations := []string{
		"OS-level memory metrics alone cannot definitively prove a code-level leak without runtime heap profiling.",
	}

	var obsSpan time.Duration
	if len(points) >= 2 {
		obsSpan = points[len(points)-1].at.Sub(points[0].at)
	}

	hasMatchingBaseline := report.Baseline != nil &&
		report.Baseline.Confidence != baseline.ConfidenceInsufficient &&
		(report.Baseline.MetricKind == "" || report.Baseline.MetricKind == report.Signal.MetricKind)

	var baselineZ float64
	if hasMatchingBaseline && report.Baseline.StdDevBytes > 0 && len(points) > 0 {
		baselineZ = (float64(points[len(points)-1].bytes) - report.Baseline.MeanBytes) / report.Baseline.StdDevBytes
		if math.IsNaN(baselineZ) || math.IsInf(baselineZ, 0) {
			baselineZ = 0
		}
	}

	if len(points) < a.cfg.MinSamples || obsSpan < a.cfg.MinObservationSpan {
		limitations = append(limitations, fmt.Sprintf(
			"observation requires at least %d samples over %s (got %d samples over %s)",
			a.cfg.MinSamples, a.cfg.MinObservationSpan, len(points), obsSpan.Round(time.Second),
		))
		return LeakAssessment{
			Process:            report.Signal.Process,
			Verdict:            VerdictInsufficientEvidence,
			Confidence:         0.25,
			ObservationSpan:    obsSpan,
			SampleCount:        len(points),
			BaselineDeviationZ: baselineZ,
			EvidenceSummary: []string{
				fmt.Sprintf("observed %d matching samples across %s", len(points), obsSpan.Round(time.Second)),
			},
			Limitations: limitations,
			AssessedAt:  now,
		}, nil
	}

	slopeBpm, monoRatio := computeSlopeAndMonotonicity(points)
	firstVal := points[0].bytes
	lastVal := points[len(points)-1].bytes
	netGainPositive := lastVal > firstVal
	var netGainMag uint64
	var netGainStr string
	if lastVal >= firstVal {
		netGainMag = lastVal - firstVal
		netGainStr = fmt.Sprintf("+%d", netGainMag)
	} else {
		netGainMag = firstVal - lastVal
		netGainStr = fmt.Sprintf("-%d", netGainMag)
	}

	evidence := []string{
		fmt.Sprintf("samples=%d span=%s metric=%s", len(points), obsSpan.Round(time.Second), report.Signal.MetricKind),
		fmt.Sprintf("net_change=%s bytes slope=%.2f bytes/min monotonic_ratio=%.2f", netGainStr, slopeBpm, monoRatio),
	}
	if hasMatchingBaseline {
		evidence = append(evidence, fmt.Sprintf("baseline_z=%.2f (median=%d p95=%d)", baselineZ, report.Baseline.MedianBytes, report.Baseline.P95Bytes))
	} else {
		limitations = append(limitations, "historical application baseline is insufficient; assessment relies on session trend only")
	}

	if report.Signal.Recovered || slopeBpm < a.cfg.MinSlopeBytesPerMin || !netGainPositive || monoRatio < 0.45 {
		return LeakAssessment{
			Process:            report.Signal.Process,
			Verdict:            VerdictNoEvidence,
			Confidence:         0.75,
			ObservationSpan:    obsSpan,
			SampleCount:        len(points),
			SlopeBytesPerMin:   slopeBpm,
			MonotonicRatio:     monoRatio,
			BaselineDeviationZ: baselineZ,
			EvidenceSummary:    evidence,
			Limitations:        limitations,
			AssessedAt:         now,
		}, nil
	}

	aboveBaseline := !hasMatchingBaseline ||
		baselineZ >= 2.0 ||
		lastVal > report.Baseline.P95Bytes

	majorReclaim := hasMajorRecentReclaim(points, 0.20)
	if len(points) >= a.cfg.StrongMinSamples &&
		obsSpan >= a.cfg.StrongMinObservationSpan &&
		monoRatio >= 0.75 &&
		netGainMag >= a.cfg.MinNetGainBytes &&
		aboveBaseline &&
		!majorReclaim {
		conf := 0.72
		if hasMatchingBaseline {
			conf = 0.80
			if report.Baseline.Confidence == baseline.ConfidenceHigh {
				conf = 0.88
			}
		}
		return LeakAssessment{
			Process:            report.Signal.Process,
			Verdict:            VerdictStrongSustainedGrowth,
			Confidence:         conf,
			ObservationSpan:    obsSpan,
			SampleCount:        len(points),
			SlopeBytesPerMin:   slopeBpm,
			MonotonicRatio:     monoRatio,
			BaselineDeviationZ: baselineZ,
			EvidenceSummary:    evidence,
			Limitations:        limitations,
			AssessedAt:         now,
		}, nil
	}

	if monoRatio >= 0.55 && netGainMag >= a.cfg.MinNetGainBytes/2 && aboveBaseline {
		if majorReclaim {
			limitations = append(limitations, "recent meaningful memory reclaim observed; strong growth verdict downgraded pending further samples")
		}
		return LeakAssessment{
			Process:            report.Signal.Process,
			Verdict:            VerdictPossibleLeak,
			Confidence:         0.62,
			ObservationSpan:    obsSpan,
			SampleCount:        len(points),
			SlopeBytesPerMin:   slopeBpm,
			MonotonicRatio:     monoRatio,
			BaselineDeviationZ: baselineZ,
			EvidenceSummary:    evidence,
			Limitations:        limitations,
			AssessedAt:         now,
		}, nil
	}

	return LeakAssessment{
		Process:            report.Signal.Process,
		Verdict:            VerdictNoEvidence,
		Confidence:         0.65,
		ObservationSpan:    obsSpan,
		SampleCount:        len(points),
		SlopeBytesPerMin:   slopeBpm,
		MonotonicRatio:     monoRatio,
		BaselineDeviationZ: baselineZ,
		EvidenceSummary:    evidence,
		Limitations:        limitations,
		AssessedAt:         now,
	}, nil
}

func collectMatchingPoints(report investigation.Report, history []metrics.ProcessMetrics) []trendPoint {
	points := make([]trendPoint, 0, len(history)+1)
	for _, h := range history {
		if !h.Identity.Matches(report.Signal.Process) {
			continue
		}
		if h.Memory.PrimaryKind != report.Signal.MetricKind {
			continue
		}
		v, ok := h.Memory.PrimaryValue()
		if !ok {
			continue
		}
		ts := h.SampledAt
		if ts.IsZero() {
			continue
		}
		points = append(points, trendPoint{at: ts, bytes: v})
	}
	if !report.CreatedAt.IsZero() && report.CurrentBytes > 0 {
		hasLatest := false
		for _, p := range points {
			if p.at.Equal(report.CreatedAt) {
				hasLatest = true
				break
			}
		}
		if !hasLatest {
			points = append(points, trendPoint{at: report.CreatedAt, bytes: report.CurrentBytes})
		}
	}
	sort.Slice(points, func(i, j int) bool {
		return points[i].at.Before(points[j].at)
	})
	// Deduplicate identical timestamps, keeping the latest observed value.
	if len(points) > 1 {
		dedup := points[:0]
		for _, p := range points {
			if len(dedup) > 0 && dedup[len(dedup)-1].at.Equal(p.at) {
				dedup[len(dedup)-1] = p
			} else {
				dedup = append(dedup, p)
			}
		}
		points = dedup
	}
	return points
}

func hasMajorRecentReclaim(points []trendPoint, dropFrac float64) bool {
	if len(points) < 3 {
		return false
	}
	var peak uint64
	for _, p := range points {
		if p.bytes > peak {
			peak = p.bytes
		}
	}
	if peak == 0 {
		return false
	}
	last := points[len(points)-1].bytes
	return last < peak && float64(peak-last)/float64(peak) >= dropFrac
}

func computeSlopeAndMonotonicity(points []trendPoint) (slopeBpm float64, monoRatio float64) {
	n := len(points)
	if n < 2 {
		return 0, 0
	}
	t0 := points[0].at
	var sumX, sumY, sumXY, sumXX float64
	var rises int
	for i, p := range points {
		x := p.at.Sub(t0).Minutes()
		y := float64(p.bytes)
		sumX += x
		sumY += y
		sumXY += x * y
		sumXX += x * x
		if i > 0 && p.bytes > points[i-1].bytes {
			rises++
		}
	}
	monoRatio = float64(rises) / float64(n-1)
	denom := float64(n)*sumXX - sumX*sumX
	if denom <= 1e-9 {
		return 0, monoRatio
	}
	slopeBpm = (float64(n)*sumXY - sumX*sumY) / denom
	return slopeBpm, monoRatio
}
