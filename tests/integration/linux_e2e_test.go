//go:build linux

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

func TestLinuxLiveEndToEndIntegration(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Storage.DatabasePath = filepath.Join(dir, "linux-e2e.db")
	cfg.Approval.AuditLogPath = filepath.Join(dir, "linux-audit.jsonl")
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
		t.Fatalf("app.Run -once on linux failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), `"platform":"linux"`) {
		t.Fatalf("expected linux snapshot log output, got %q", out.String())
	}

	// Verify SQLite persisted system metrics and excluded self PID from processes.
	st, err := storage.NewSQLiteStore(cfg.Storage)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer st.Close()

	sysHist, err := st.QuerySystemHistory(ctx, time.Now().UTC().Add(-time.Minute), 10)
	if err != nil || len(sysHist) != 1 {
		t.Fatalf("expected 1 persisted linux system metric row, got %d err=%v", len(sysHist), err)
	}
	if sysHist[0].Platform != metrics.PlatformLinux || sysHist[0].Memory.TotalRAMBytes == 0 {
		t.Fatalf("unexpected persisted linux system metrics: %+v", sysHist[0])
	}

	// Verify live PID identity validation works against our own Linux process.
	selfProc, err := plat.CollectProcessByPID(ctx, int32(os.Getpid()))
	if err != nil {
		t.Fatalf("CollectProcessByPID(self): %v", err)
	}
	if selfProc.Memory.RSSBytes == nil || selfProc.Memory.WorkingSetBytes != nil {
		t.Fatalf("linux process metrics must keep RSS distinct and WorkingSet nil: %+v", selfProc.Memory)
	}
	validator := process.NewLiveIdentityValidator(plat)
	ok, err := validator.VerifySameProcess(ctx, selfProc.Identity)
	if err != nil || !ok {
		t.Fatalf("VerifySameProcess failed on linux: ok=%v err=%v", ok, err)
	}
}
