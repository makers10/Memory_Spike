//go:build windows

package integration_test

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
	"github.com/memory-spike/memguard/internal/process"
	"github.com/memory-spike/memguard/internal/storage"
	"github.com/memory-spike/memguard/platform"
)

func TestWindowsLiveEndToEndIntegration(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Storage.DatabasePath = filepath.Join(dir, "win-e2e.db")
	cfg.Approval.AuditLogPath = filepath.Join(dir, "win-audit.jsonl")
	cfg.API.ListenAddress = "127.0.0.1:0"

	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	cfgPath := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	plat := platform.NewPlatformCollector()
	probe := platform.NewSelfProcessProbe()

	var out, errBuf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := app.Run(ctx, []string{"-config", cfgPath, "-once"}, plat, probe, &out, &errBuf, "memguard"); err != nil {
		t.Fatalf("app.Run -once on windows failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), `"platform":"windows"`) {
		t.Fatalf("expected windows snapshot log output, got %q", out.String())
	}

	st, err := storage.NewSQLiteStore(cfg.Storage)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer st.Close()

	sysHist, err := st.QuerySystemHistory(ctx, time.Now().UTC().Add(-time.Minute), 10)
	if err != nil || len(sysHist) != 1 {
		t.Fatalf("expected 1 persisted windows system metric row, got %d err=%v", len(sysHist), err)
	}
	if sysHist[0].Platform != metrics.PlatformWindows || sysHist[0].Memory.TotalRAMBytes == 0 {
		t.Fatalf("unexpected persisted windows system metrics: %+v", sysHist[0])
	}

	selfProc, err := plat.CollectProcessByPID(ctx, int32(os.Getpid()))
	if err != nil {
		t.Fatalf("CollectProcessByPID(self): %v", err)
	}
	if selfProc.Memory.WorkingSetBytes == nil || selfProc.Memory.PrivateBytes == nil || selfProc.Memory.RSSBytes != nil {
		t.Fatalf("windows process metrics must keep WorkingSet/PrivateBytes distinct and RSS nil: %+v", selfProc.Memory)
	}
	validator := process.NewLiveIdentityValidator(plat)
	ok, err := validator.VerifySameProcess(ctx, selfProc.Identity)
	if err != nil || !ok {
		t.Fatalf("VerifySameProcess failed on windows: ok=%v err=%v", ok, err)
	}
}
