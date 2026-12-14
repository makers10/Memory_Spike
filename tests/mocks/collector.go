// Package mocks provides deterministic synthetic metric streams and fault-injection
// collectors covering every scenario required by the Memory_Spike test plan.
package mocks

import (
	"context"
	"errors"
	"sync"

	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/metrics"
)

// ScenarioKind enumerates deterministic simulation scenarios from Section 8.
type ScenarioKind string

const (
	ScenarioNormalUsage          ScenarioKind = "normal_memory_usage"
	ScenarioSuddenSpike          ScenarioKind = "sudden_memory_spike"
	ScenarioTemporarySpikeRecov  ScenarioKind = "temporary_spike_with_recovery"
	ScenarioGradualGrowth        ScenarioKind = "gradually_increasing_memory"
	ScenarioSustainedHigh        ScenarioKind = "sustained_high_memory"
	ScenarioMultiProcessPressure ScenarioKind = "multi_process_pressure"
	ScenarioProcessTermination   ScenarioKind = "process_termination_during_sampling"
	ScenarioPIDReuse             ScenarioKind = "pid_reuse"
	ScenarioMissingProcessInfo   ScenarioKind = "missing_process_info"
	ScenarioCollectorFailure     ScenarioKind = "collector_failure"
	ScenarioInsufficientBaseline ScenarioKind = "insufficient_baseline"
	ScenarioAppStartupShutdown   ScenarioKind = "app_startup_shutdown"
)

// Step defines one deterministic sample tick returned by MockCollector.
type Step struct {
	System    metrics.SystemResourceMetrics
	Processes []metrics.ProcessMetrics
	Err       error
}

// MockCollector replays deterministic metric streams safely under concurrent access.
type MockCollector struct {
	mu       sync.Mutex
	platform metrics.PlatformKind
	steps    []Step
	cursor   int
	health   collector.HealthStatus
}

// NewMockCollector initializes a deterministic collector from ordered steps.
func NewMockCollector(platform metrics.PlatformKind, steps []Step) *MockCollector {
	return &MockCollector{
		platform: platform,
		steps:    steps,
		health: collector.HealthStatus{
			Healthy:  true,
			Platform: platform,
		},
	}
}

func (m *MockCollector) Platform() metrics.PlatformKind {
	return m.platform
}

func (m *MockCollector) Health() collector.HealthStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}

func (m *MockCollector) CollectSystem(ctx context.Context) (metrics.SystemResourceMetrics, error) {
	if err := ctx.Err(); err != nil {
		return metrics.SystemResourceMetrics{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	step, err := m.currentStepLocked()
	if err != nil {
		m.recordFailLocked(err)
		return metrics.SystemResourceMetrics{}, err
	}
	m.health.Healthy = true
	m.health.ConsecutiveFails = 0
	return step.System, nil
}

func (m *MockCollector) CollectProcesses(ctx context.Context) ([]metrics.ProcessMetrics, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	step, err := m.advanceStepLocked()
	if err != nil {
		m.recordFailLocked(err)
		return nil, err
	}
	m.health.Healthy = true
	m.health.ConsecutiveFails = 0
	out := make([]metrics.ProcessMetrics, len(step.Processes))
	copy(out, step.Processes)
	return out, nil
}

func (m *MockCollector) CollectProcessByPID(ctx context.Context, pid int32) (metrics.ProcessMetrics, error) {
	if err := ctx.Err(); err != nil {
		return metrics.ProcessMetrics{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	step, err := m.currentStepLocked()
	if err != nil {
		return metrics.ProcessMetrics{}, err
	}
	for _, p := range step.Processes {
		if p.Identity.PID == pid {
			return p, nil
		}
	}
	return metrics.ProcessMetrics{}, errors.New("process not found")
}

func (m *MockCollector) currentStepLocked() (Step, error) {
	if len(m.steps) == 0 {
		return Step{}, errors.New("mock collector has no steps")
	}
	idx := m.cursor
	if idx >= len(m.steps) {
		idx = len(m.steps) - 1
	}
	step := m.steps[idx]
	if step.Err != nil {
		return Step{}, step.Err
	}
	return step, nil
}

func (m *MockCollector) advanceStepLocked() (Step, error) {
	step, err := m.currentStepLocked()
	if m.cursor < len(m.steps)-1 {
		m.cursor++
	}
	return step, err
}

func (m *MockCollector) recordFailLocked(err error) {
	m.health.Healthy = false
	m.health.ConsecutiveFails++
	m.health.LastError = err.Error()
}
