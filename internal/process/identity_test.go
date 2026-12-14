package process_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/process"
	"github.com/memory-spike/memguard/tests/mocks"
)

func TestLiveIdentityValidatorDetectsPIDReuse(t *testing.T) {
	origStart := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	expected := metrics.ProcessIdentity{
		PID:       5555,
		PPID:      1,
		Name:      "worker.exe",
		StartTime: origStart,
		AppKey:    "worker.exe",
	}

	// Matching live process.
	mcSame := mocks.NewMockCollector(metrics.PlatformWindows, []mocks.Step{
		{
			Processes: []metrics.ProcessMetrics{
				{Identity: expected},
			},
		},
	})
	vSame := process.NewLiveIdentityValidator(mcSame)
	ok, err := vSame.VerifySameProcess(context.Background(), expected)
	if err != nil || !ok {
		t.Fatalf("expected same process to validate, ok=%v err=%v", ok, err)
	}

	// Reused PID with different StartTime.
	reused := expected
	reused.StartTime = origStart.Add(30 * time.Second)
	mcReused := mocks.NewMockCollector(metrics.PlatformWindows, []mocks.Step{
		{
			Processes: []metrics.ProcessMetrics{
				{Identity: reused},
			},
		},
	})
	vReused := process.NewLiveIdentityValidator(mcReused)
	ok, err = vReused.VerifySameProcess(context.Background(), expected)
	if err != nil {
		t.Fatalf("unexpected error on PID reuse check: %v", err)
	}
	if ok {
		t.Fatalf("expected PID reuse (different start time) to return false")
	}

	// Exited process.
	mcMissing := mocks.NewMockCollector(metrics.PlatformWindows, []mocks.Step{
		{Processes: nil},
	})
	vMissing := process.NewLiveIdentityValidator(mcMissing)
	ok, err = vMissing.VerifySameProcess(context.Background(), expected)
	if err == nil && ok {
		t.Fatalf("expected exited process not to validate")
	}
	_ = errors.Is(err, context.Canceled)
}

func TestPrivacySafeAppGrouperStripsPaths(t *testing.T) {
	g := process.NewPrivacySafeAppGrouper()
	cases := []struct {
		in   string
		want string
	}{
		{`C:\Users\alice\AppData\Local\MyApp.exe`, "myapp.exe"},
		{`/home/bob/bin/Worker-Daemon`, "worker-daemon"},
		{"  python3  ", "python3"},
		{"", "unknown"},
	}
	for _, tc := range cases {
		got := g.ResolveAppKey(metrics.ProcessIdentity{Name: tc.in})
		if got != tc.want {
			t.Fatalf("ResolveAppKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSelfProcessFilter(t *testing.T) {
	f := process.NewSelfProcessFilter(9999)
	if !f.IsSelf(metrics.ProcessIdentity{PID: 9999, Name: "memguard"}) {
		t.Fatalf("expected self PID 9999 to match")
	}
	if f.IsSelf(metrics.ProcessIdentity{PID: 1000, Name: "other"}) {
		t.Fatalf("expected non-self PID 1000 not to match")
	}
}
