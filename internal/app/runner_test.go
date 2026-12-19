package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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

func TestRunLiveLoopbackAPIAndPredictionOutcomeHealth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Agent.SamplingInterval = time.Second
	cfg.Storage.DatabasePath = filepath.Join(dir, "live.db")
	cfg.Approval.AuditLogPath = filepath.Join(dir, "live-audit.jsonl")
	cfg.API.ListenAddress = addr
	cfg.API.AuthToken = "test-live-bearer-token"

	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal cfg: %v", err)
	}
	cfgPath := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	mc := mocks.NewMockCollector(metrics.PlatformWindows, []mocks.Step{
		{
			System: metrics.SystemResourceMetrics{
				Platform:        metrics.PlatformWindows,
				CPUUsagePercent: 10.0,
				Memory:          metrics.SystemMemoryMetrics{TotalRAMBytes: 8 * 1024 * 1024 * 1024, UsedRAMBytes: 3 * 1024 * 1024 * 1024},
			},
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var out, errBuf bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx, []string{"-config", cfgPath}, mc, nil, &out, &errBuf, "memguard")
	}()

	client := &http.Client{Timeout: time.Second}
	var healthyBody string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/api/v1/health", nil)
		req.Header.Set("Authorization", "Bearer test-live-bearer-token")
		resp, reqErr := client.Do(req)
		if reqErr == nil {
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				healthyBody = buf.String()
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}

	cancel()
	if runErr := <-done; runErr != nil {
		t.Fatalf("app.Run exited with error: %v", runErr)
	}
	if !strings.Contains(healthyBody, `"prediction_error_stats"`) {
		t.Fatalf("expected live /api/v1/health with prediction_error_stats, got %q", healthyBody)
	}
}

func TestRunHistoryDeleteClearsInMemoryBaselinesAcrossShutdownFlush(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "wipe-live.db")
	cfg := config.DefaultConfig()
	cfg.Agent.SamplingInterval = time.Second
	cfg.Storage.DatabasePath = dbPath
	cfg.Storage.FlushInterval = 30 * time.Second
	cfg.Approval.AuditLogPath = filepath.Join(dir, "wipe-audit.jsonl")
	cfg.API.ListenAddress = addr
	cfg.API.ReadOnly = false
	cfg.API.AuthToken = "test-wipe-token-01"

	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal cfg: %v", err)
	}
	cfgPath := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	now := time.Now().UTC()
	mc := mocks.NewMockCollector(metrics.PlatformLinux, []mocks.Step{
		{
			System: metrics.SystemResourceMetrics{
				Timestamp: now,
				Platform:  metrics.PlatformLinux,
				Memory:    metrics.SystemMemoryMetrics{TotalRAMBytes: 8 * 1024 * 1024 * 1024, UsedRAMBytes: 2 * 1024 * 1024 * 1024},
			},
			Processes: []metrics.ProcessMetrics{
				{
					Identity:  metrics.ProcessIdentity{PID: 555, PPID: 1, Name: "cache", StartTime: now.Add(-time.Minute), AppKey: "cache"},
					Memory:    metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(128 * 1024 * 1024), PrimaryKind: metrics.MetricRSS},
					SampledAt: now,
				},
			},
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var out, errBuf bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx, []string{"-config", cfgPath}, mc, nil, &out, &errBuf, "memguard")
	}()

	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(6 * time.Second)
	observed := false
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/api/v1/snapshot", nil)
		req.Header.Set("Authorization", "Bearer test-wipe-token-01")
		resp, reqErr := client.Do(req)
		if reqErr == nil {
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && strings.Contains(buf.String(), `"cache"`) {
				observed = true
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !observed {
		cancel()
		<-done
		t.Fatalf("timed out waiting for initial snapshot observation")
	}

	delReq, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/api/v1/history/delete", strings.NewReader(`{"confirm":true,"actor":"sec-admin"}`))
	delReq.Header.Set("Authorization", "Bearer test-wipe-token-01")
	delReq.Header.Set("Content-Type", "application/json")
	delResp, err := client.Do(delReq)
	if err != nil {
		cancel()
		<-done
		t.Fatalf("POST /api/v1/history/delete failed: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		cancel()
		<-done
		t.Fatalf("expected 200 on history delete, got %d", delResp.StatusCode)
	}

	// Cancel immediately after delete so shutdown runs batcher.Close + learner.Flush;
	// wiped in-memory baselines and buffered snapshots must NOT resurrect in SQLite.
	cancel()
	if runErr := <-done; runErr != nil {
		t.Fatalf("app.Run exited with error: %v", runErr)
	}

	st, err := storage.NewSQLiteStore(cfg.Storage)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer st.Close()

	if _, err := st.GetBaseline(context.Background(), "cache", metrics.MetricRSS, nil); err == nil {
		t.Fatalf("expected wiped baseline to remain absent after shutdown Flush")
	}
	hist, err := st.QueryProcessHistory(context.Background(), "cache", now.Add(-time.Hour), 10)
	if err != nil || len(hist) != 0 {
		t.Fatalf("expected 0 process rows after history wipe + shutdown flush, got %d err=%v", len(hist), err)
	}
}

func TestRunSlowCloudAIDoesNotBlockSnapshotLoop(t *testing.T) {
	var aiCalls atomic.Int32
	aiDone := make(chan struct{})
	slowAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aiCalls.Add(1)
		select {
		case <-time.After(3500 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"Slow advisory response"}}]}`))
		select {
		case <-aiDone:
		default:
			close(aiDone)
		}
	}))
	defer slowAI.Close()

	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Agent.SamplingInterval = time.Second
	cfg.Storage.DatabasePath = filepath.Join(dir, "slow-ai.db")
	cfg.Approval.AuditLogPath = filepath.Join(dir, "slow-ai-audit.jsonl")
	cfg.API.Enabled = false
	cfg.Detection.MovingAverageWindow = 2
	cfg.Detection.ConsecutiveSamplesRequired = 2
	cfg.Privacy.LocalOnly = false
	cfg.Privacy.CloudAIEnabled = true
	cfg.Privacy.CloudAIProvider = "openai"
	cfg.Privacy.CloudAIEndpoint = slowAI.URL + "/v1/chat/completions"
	cfg.Privacy.CloudAITimeout = 5 * time.Second

	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal cfg: %v", err)
	}
	cfgPath := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	t0 := time.Now().UTC().Add(-10 * time.Minute)
	mib := uint64(1024 * 1024)
	mkStep := func(memMiB uint64, offset time.Duration) mocks.Step {
		ts := t0.Add(offset)
		return mocks.Step{
			System: metrics.SystemResourceMetrics{
				Timestamp: ts,
				Platform:  metrics.PlatformLinux,
				Memory:    metrics.SystemMemoryMetrics{TotalRAMBytes: 4096 * mib, UsedRAMBytes: 2048 * mib, MemoryPressurePercent: 50},
			},
			Processes: []metrics.ProcessMetrics{
				{
					Identity:  metrics.ProcessIdentity{PID: 808, PPID: 1, Name: "spiker", StartTime: t0.Add(-5 * time.Minute), AppKey: "spiker"},
					Memory:    metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(memMiB * mib), PrimaryKind: metrics.MetricRSS},
					SampledAt: ts,
				},
			},
		}
	}
	mc := mocks.NewMockCollector(metrics.PlatformLinux, []mocks.Step{
		mkStep(100, 0),
		mkStep(100, 10*time.Second),
		mkStep(400, 20*time.Second),
		mkStep(450, 30*time.Second),
		mkStep(460, 40*time.Second),
		mkStep(470, 50*time.Second),
		mkStep(480, 60*time.Second),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 6500*time.Millisecond)
	defer cancel()

	var out, errBuf bytes.Buffer
	if err := app.Run(ctx, []string{"-config", cfgPath}, mc, nil, &out, &errBuf, "memguard"); err != nil {
		t.Fatalf("app.Run exited with error: %v", err)
	}

	snapshotCount := strings.Count(out.String(), `"snapshot collected"`)
	if snapshotCount < 4 {
		t.Fatalf("expected >= 4 snapshots despite 3.5s slow AI server, got %d (out=%s)", snapshotCount, out.String())
	}
	if aiCalls.Load() < 1 {
		t.Fatalf("expected slow AI endpoint to be invoked asynchronously at least once")
	}
}

func TestRunEphemeralAPITokenFileWrittenAndCleanedUp(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Agent.SamplingInterval = time.Second
	cfg.Storage.DatabasePath = filepath.Join(dir, "ephemeral.db")
	cfg.Approval.AuditLogPath = filepath.Join(dir, "ephemeral-audit.jsonl")
	cfg.API.ListenAddress = addr
	cfg.API.RequireAuthToken = true
	cfg.API.AuthToken = ""

	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal cfg: %v", err)
	}
	cfgPath := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	mc := mocks.NewMockCollector(metrics.PlatformLinux, []mocks.Step{
		{System: metrics.SystemResourceMetrics{Platform: metrics.PlatformLinux, Memory: metrics.SystemMemoryMetrics{TotalRAMBytes: 4 * 1024 * 1024 * 1024}}},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var out, errBuf bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx, []string{"-config", cfgPath}, mc, nil, &out, &errBuf, "memguard")
	}()

	tokenPath := filepath.Join(dir, "api.token")
	client := &http.Client{Timeout: time.Second}
	var statusOK bool
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		tokRaw, readErr := os.ReadFile(tokenPath)
		if readErr == nil && strings.TrimSpace(string(tokRaw)) != "" {
			req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/api/v1/health", nil)
			req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tokRaw)))
			if resp, reqErr := client.Do(req); reqErr == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					statusOK = true
					break
				}
			}
		}
		time.Sleep(30 * time.Millisecond)
	}

	cancel()
	if runErr := <-done; runErr != nil {
		t.Fatalf("app.Run exited with error: %v", runErr)
	}
	if !statusOK {
		t.Fatalf("failed to authenticate using ephemeral api.token file (stderr=%q)", errBuf.String())
	}
	if _, statErr := os.Stat(tokenPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected ephemeral api.token file removed on clean shutdown, statErr=%v", statErr)
	}
}
