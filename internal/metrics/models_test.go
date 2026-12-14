package metrics

import (
	"testing"
	"time"
)

func TestProcessIdentityMatchesProtectsAgainstPIDReuse(t *testing.T) {
	baseTime := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	orig := ProcessIdentity{
		PID:       4242,
		PPID:      100,
		Name:      "worker.exe",
		StartTime: baseTime,
		AppKey:    "worker.exe",
	}

	if err := orig.Validate(); err != nil {
		t.Fatalf("expected valid identity, got error: %v", err)
	}

	// Same process within 1s OS clock rounding tolerance.
	same := orig
	same.StartTime = baseTime.Add(500 * time.Millisecond)
	if !orig.Matches(same) {
		t.Fatalf("expected same process identity within tolerance to match")
	}

	// Reused PID with newer start time.
	reusedTime := orig
	reusedTime.StartTime = baseTime.Add(5 * time.Second)
	if orig.Matches(reusedTime) {
		t.Fatalf("expected PID reuse with different start time not to match")
	}

	// Reused PID with different process name.
	reusedName := orig
	reusedName.Name = "other.exe"
	if orig.Matches(reusedName) {
		t.Fatalf("expected PID reuse with different name not to match")
	}
}

func TestProcessMemoryMetricsKeepsKindsDistinct(t *testing.T) {
	mem := ProcessMemoryMetrics{
		WorkingSetBytes: Uint64Ptr(150 * 1024 * 1024),
		PrivateBytes:    Uint64Ptr(90 * 1024 * 1024),
		VMSBytes:        Uint64Ptr(400 * 1024 * 1024),
		PrimaryKind:     MetricPrivateBytes,
	}

	if err := mem.Validate(); err != nil {
		t.Fatalf("expected valid process memory metrics, got: %v", err)
	}
	if mem.RSSBytes != nil {
		t.Fatalf("expected RSSBytes to remain nil when not populated")
	}
	val, ok := mem.PrimaryValue()
	if !ok || val != 90*1024*1024 {
		t.Fatalf("expected primary value to be PrivateBytes (90MiB), got %d (ok=%v)", val, ok)
	}

	missingPrimary := ProcessMemoryMetrics{
		WorkingSetBytes: Uint64Ptr(150 * 1024 * 1024),
		PrimaryKind:     MetricRSS,
	}
	if err := missingPrimary.Validate(); err == nil {
		t.Fatalf("expected error when PrimaryKind points to unpopulated metric")
	}
}
