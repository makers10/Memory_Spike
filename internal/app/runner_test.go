package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/app"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/storage"
	"github.com/memory-spike/memguard/tests/mocks"
)

func writeTempConfig(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "memguard-test.db")
	cfg := config.DefaultConfig()
	cfg.Storage.DatabasePath = dbPath
	cfg.Approval.AuditLogPath = filepath.Join(dir, "audit.jsonl")
	cfg.API.ListenAddress = "127.0.0.1:0"
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal temp config: %v", err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return cfgPath, dbPath
}

func TestRunOnceWithMockCollectorPersistsSnapshot(t *testing.T) {
	cfgPath, dbPath := writeTempConfig(t)
	now := time.Now().UTC()
	mc := mocks.NewMockCollector(metrics.PlatformLinux, []mocks.Step{
		{
			System: metrics.SystemResourceMetrics{
				Timestamp:        now,
				Platform:         metrics.PlatformLinux,
				CPUUsagePercent:  12.5,
				DiskUsagePercent: 41.0,
				Memory: metrics.SystemMemoryMetrics{
					TotalRAMBytes:         16 * 1024 * 1024 * 1024,
					UsedRAMBytes:          6 * 1024 * 1024 * 1024,
					AvailableRAMBytes:     10 * 1024 * 1024 * 1024,
					MemoryPressurePercent: 37.5,
				},
			},
			Processes: []metrics.ProcessMetrics{
				{
					Identity: metrics.ProcessIdentity{PID: 321, PPID: 1, Name: "worker", StartTime: now.Add(-time.Minute)},
					Memory:   metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(64 * 1024 * 1024), PrimaryKind: metrics.MetricRSS},
				},
			},
		},
	})

	var out, errBuf bytes.Buffer
	err := app.Run(context.Background(), []string{"-config", cfgPath, "-once"}, mc, nil, &out, &errBuf, "memguard")
	if err != nil {
		t.Fatalf("app.Run -once failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), "snapshot collected") {
		t.Fatalf("expected snapshot log output, got %q", out.String())
	}

	// Confirm snapshot was flushed into embedded SQLite DB.
	scfg := config.DefaultConfig().Storage
	scfg.DatabasePath = dbPath
	st, err := storage.NewSQLiteStore(scfg)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer st.Close()
	hist, err := st.QueryProcessHistory(context.Background(), "worker", now.Add(-time.Minute), 10)
	if err != nil || len(hist) != 1 {
		t.Fatalf("expected 1 persisted process row, got %d err=%v", len(hist), err)
	}
}

func TestRunGracefulCancel(t *testing.T) {
	cfgPath, _ := writeTempConfig(t)
	mc := mocks.NewMockCollector(metrics.PlatformWindows, []mocks.Step{
		{
			System: metrics.SystemResourceMetrics{
				Platform: metrics.PlatformWindows,
			},
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	var out, errBuf bytes.Buffer
	if err := app.Run(ctx, []string{"-config", cfgPath}, mc, nil, &out, &errBuf, "memguard-agent"); err != nil {
		t.Fatalf("expected clean cancellation exit, got %v", err)
	}
	if !strings.Contains(out.String(), "monitoring stopped cleanly") {
		t.Fatalf("expected clean shutdown log, got %q", out.String())
	}
}
