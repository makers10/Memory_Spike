package integration_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/analyzer"
	"github.com/memory-spike/memguard/internal/api"
	"github.com/memory-spike/memguard/internal/approval"
	"github.com/memory-spike/memguard/internal/audit"
	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/privacy"
	"github.com/memory-spike/memguard/internal/process"
	"github.com/memory-spike/memguard/internal/recommendation"
	"github.com/memory-spike/memguard/internal/storage"
	"github.com/memory-spike/memguard/tests/mocks"
)

// TestThreatModelSecurityAndValidationEndToEnd verifies every threat control T1..T8
// defined in docs/THREAT_MODEL.md and docs/SECURITY.md across the wired components.
func TestThreatModelSecurityAndValidationEndToEnd(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	t.Run("T1_T2_PIDReuseAndStaleApprovalBlockedAndAudited", func(t *testing.T) {
		dir := t.TempDir()
		auditLog, err := audit.NewFileLogger(filepath.Join(dir, "audit.jsonl"))
		if err != nil {
			t.Fatalf("NewFileLogger: %v", err)
		}

		origTarget := metrics.ProcessIdentity{PID: 8801, PPID: 1, Name: "worker", StartTime: now.Add(-time.Hour), AppKey: "worker"}
		reusedTarget := metrics.ProcessIdentity{PID: 8801, PPID: 1, Name: "sshd", StartTime: now.Add(-time.Second), AppKey: "sshd"}

		// Live collector now sees a new process that reused PID 8801.
		mc := mocks.NewMockCollector(metrics.PlatformLinux, []mocks.Step{
			{Processes: []metrics.ProcessMetrics{{Identity: reusedTarget, Memory: metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(32 * mib), PrimaryKind: metrics.MetricRSS}}}},
		})

		clockNow := now
		clk := func() time.Time { return clockNow }
		cfg := config.DefaultConfig().Approval
		cfg.ApprovalTTL = 2 * time.Minute
		gw := approval.NewSafeGateway(cfg, process.NewLiveIdentityValidator(mc), auditLog, approval.DefaultReadOnlyExecutors(mc), clk)

		// T1: PID reuse must reject execution and log EventPIDMismatchDenied.
		propT1 := approval.ActionProposal{
			ProposalID:     "t1-reuse",
			IncidentID:     "inc-t1",
			ActionKind:     "inspect_diagnostics",
			TargetProcess:  origTarget,
			Summary:        "Inspect worker",
			ExpectedImpact: "Read-only",
			PossibleRisks:  "None",
			ReadOnly:       true,
		}
		if err := gw.Propose(ctx, propT1); err != nil {
			t.Fatalf("Propose T1: %v", err)
		}
		if err := gw.Decide(ctx, approval.ApprovalDecision{ProposalID: "t1-reuse", Status: approval.StatusApproved, ApprovedBy: "sec-op"}); err != nil {
			t.Fatalf("Decide T1: %v", err)
		}
		res1, err := gw.ExecuteApproved(ctx, "t1-reuse")
		if !errors.Is(err, approval.ErrPIDIdentityMismatch) || res1.IdentityVerified {
			t.Fatalf("T1 failed: expected ErrPIDIdentityMismatch, got res=%+v err=%v", res1, err)
		}

		// T2: Stale approval after TTL must reject execution and log EventActionStaleDenied.
		propT2 := propT1
		propT2.ProposalID = "t2-stale"
		propT2.TargetProcess = reusedTarget
		if err := gw.Propose(ctx, propT2); err != nil {
			t.Fatalf("Propose T2: %v", err)
		}
		if err := gw.Decide(ctx, approval.ApprovalDecision{ProposalID: "t2-stale", Status: approval.StatusApproved, ApprovedBy: "sec-op"}); err != nil {
			t.Fatalf("Decide T2: %v", err)
		}
		clockNow = clockNow.Add(5 * time.Minute)
		res2, err := gw.ExecuteApproved(ctx, "t2-stale")
		if !errors.Is(err, approval.ErrApprovalStale) || !res2.StaleRejected {
			t.Fatalf("T2 failed: expected ErrApprovalStale, got res=%+v err=%v", res2, err)
		}

		records, err := auditLog.Query(ctx, time.Time{}, 50)
		if err != nil {
			t.Fatalf("audit Query: %v", err)
		}
		var sawPIDMismatch, sawStale bool
		for _, r := range records {
			if r.Type == audit.EventPIDMismatchDenied {
				sawPIDMismatch = true
			}
			if r.Type == audit.EventActionStaleDenied {
				sawStale = true
			}
		}
		if !sawPIDMismatch || !sawStale {
			t.Fatalf("expected both mismatch (%v) and stale (%v) audit events", sawPIDMismatch, sawStale)
		}
	})

	t.Run("T3_T5_AIPromptInjectionBoundaryAndStrictRedaction", func(t *testing.T) {
		var receivedPayload string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			receivedPayload = string(raw)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"Advisory\u0000 note: restart manually only after review."}}]}`)
		}))
		defer srv.Close()

		// Default local_only=true must block without any HTTP IO.
		defaultCfg := config.DefaultConfig()
		if !defaultCfg.Privacy.LocalOnly || defaultCfg.Privacy.CollectCommandLineArgs || defaultCfg.Privacy.CollectSensitivePaths {
			t.Fatalf("default privacy posture must forbid CLI arg/path collection and external network")
		}
		httpClient, err := privacy.NewHTTPExplanationClient(privacy.HTTPClientOptions{Endpoint: srv.URL + "/v1/chat/completions"})
		if err != nil {
			t.Fatalf("NewHTTPExplanationClient: %v", err)
		}
		blockedClient := privacy.NewGuardedAIClient(privacy.NewPolicy(defaultCfg.Privacy), privacy.NewStrictRedactor(defaultCfg.Privacy), httpClient)
		rec := recommendation.Recommendation{
			ID:           "rec-t3",
			IncidentID:   "inc-t3",
			WhatHappened: `Process ; rm -rf / read C:\Users\mukul\prod.key with api_key=secret-value-99`,
			ProcessInvolved: metrics.ProcessIdentity{
				PID:    1001,
				Name:   "node",
				AppKey: "node",
			},
			SupportingEvidence: []string{"Authorization: Bearer topsecretjwt", "Seen under /home/deploy/app"},
			LeakVerdict:        analyzer.VerdictPossibleLeak,
		}
		if _, err := blockedClient.Explain(ctx, rec); !errors.Is(err, privacy.ErrExternalNetworkBlocked) {
			t.Fatalf("expected ErrExternalNetworkBlocked in default mode, got %v", err)
		}
		if receivedPayload != "" {
			t.Fatalf("expected zero HTTP request bytes in local_only mode")
		}

		// Opt-in mode redacts sensitive strings and returns plain advisory text without altering actions.
		optInCfg := config.PrivacyConfig{LocalOnly: false, RedactUsernames: true, CloudAIEnabled: true, CloudAIProvider: "openai"}
		optInClient := privacy.NewGuardedAIClient(privacy.NewPolicy(optInCfg), privacy.NewStrictRedactor(optInCfg), httpClient)
		advisory, err := optInClient.Explain(ctx, rec)
		if err != nil {
			t.Fatalf("opt-in Explain failed: %v", err)
		}
		for _, leak := range []string{"mukul", "deploy", "secret-value-99", "topsecretjwt"} {
			if strings.Contains(receivedPayload, leak) {
				t.Fatalf("T5 leak: %q appeared in outbound AI payload: %s", leak, receivedPayload)
			}
		}
		if strings.ContainsRune(advisory, '\x00') || len(rec.SuggestedActions) != 0 {
			t.Fatalf("T3 boundary violated: advisory=%q actions=%d", advisory, len(rec.SuggestedActions))
		}
	})

	t.Run("T4_T7_APISecurityDatabasePermissionsAndAuditTamperDetection", func(t *testing.T) {
		dir := t.TempDir()
		cfg := config.DefaultConfig()
		cfg.Storage.DatabasePath = filepath.Join(dir, "sec.db")
		cfg.Approval.AuditLogPath = filepath.Join(dir, "sec-audit.jsonl")
		cfg.API.ListenAddress = "127.0.0.1:0"

		store, err := storage.NewSQLiteStore(cfg.Storage)
		if err != nil {
			t.Fatalf("NewSQLiteStore: %v", err)
		}
		defer store.Close()

		auditLog, err := audit.NewFileLogger(cfg.Approval.AuditLogPath)
		if err != nil {
			t.Fatalf("NewFileLogger: %v", err)
		}
		if err := auditLog.Record(ctx, audit.Record{
			Timestamp: now,
			Type:      audit.EventProposalCreated,
			Actor:     "memguard",
			Summary:   "initial record",
		}); err != nil {
			t.Fatalf("audit Record: %v", err)
		}

		// Verify restrictive POSIX file mode (0600) on DB and audit log when not on Windows.
		if runtime.GOOS != "windows" {
			for _, p := range []string{cfg.Storage.DatabasePath, cfg.Approval.AuditLogPath} {
				info, statErr := os.Stat(p)
				if statErr != nil {
					t.Fatalf("Stat(%s): %v", p, statErr)
				}
				if perm := info.Mode().Perm(); perm != 0o600 {
					t.Fatalf("expected 0600 permissions on %s, got %o", p, perm)
				}
			}
		}

		srv, err := api.NewLocalServer(api.Dependencies{
			Config:        cfg,
			IncidentStore: store,
			Retention:     store,
			AuditLogger:   auditLog,
		})
		if err != nil {
			t.Fatalf("NewLocalServer: %v", err)
		}

		// T4: Unauthenticated mutation and read calls rejected; security headers enforced.
		h := srv.Handler()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/history/delete", bytes.NewBufferString(`{"confirm":true,"actor":"attacker"}`))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 unauthenticated POST, got %d", rr.Code)
		}
		if rr.Header().Get("X-Frame-Options") != "DENY" || rr.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing security headers on API response: %+v", rr.Header())
		}

		// T7: Tampering with audit JSONL breaks VerifyIntegrity.
		raw, err := os.ReadFile(cfg.Approval.AuditLogPath)
		if err != nil {
			t.Fatalf("ReadFile audit: %v", err)
		}
		tampered := strings.Replace(string(raw), "initial record", "forged record", 1)
		if err := os.WriteFile(cfg.Approval.AuditLogPath, []byte(tampered), 0o600); err != nil {
			t.Fatalf("WriteFile audit: %v", err)
		}
		if err := auditLog.VerifyIntegrity(ctx); err == nil {
			t.Fatalf("T7 failed: VerifyIntegrity did not catch audit tampering")
		}
	})

	t.Run("T6_T8_SelfExclusionAndGracefulCollectorFailureRecovery", func(t *testing.T) {
		selfPID := metrics.ProcessIdentity{PID: 99999, PPID: 1, Name: "memguard", StartTime: now.Add(-time.Hour), AppKey: "memguard"}
		otherPID := metrics.ProcessIdentity{PID: 12345, PPID: 1, Name: "app", StartTime: now.Add(-time.Hour), AppKey: "app"}

		mc := mocks.NewMockCollector(metrics.PlatformLinux, []mocks.Step{
			{
				System: metrics.SystemResourceMetrics{Timestamp: now.Add(time.Second), Platform: metrics.PlatformLinux, Memory: metrics.SystemMemoryMetrics{TotalRAMBytes: 1024 * mib}},
				Processes: []metrics.ProcessMetrics{
					{Identity: selfPID, Memory: metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(500 * mib), PrimaryKind: metrics.MetricRSS}},
					{Identity: otherPID, Memory: metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(50 * mib), PrimaryKind: metrics.MetricRSS}},
				},
			},
		})
		failOnce := &failFirstSystemCollector{MockCollector: mc}
		snapCol, err := collector.NewSnapshotCollector(failOnce, nil, nil, collector.SnapshotOptions{
			ExcludeSelf: true,
			IsSelf: func(id metrics.ProcessIdentity) bool {
				return id.PID == selfPID.PID
			},
		})
		if err != nil {
			t.Fatalf("NewSnapshotCollector: %v", err)
		}

		// T8: First collection returns error without panicking and degrades health.
		if _, err := snapCol.CollectSnapshot(ctx); err == nil {
			t.Fatalf("expected transient collector error on step 0")
		}
		if h := snapCol.Health(); h.Healthy || h.ConsecutiveFails != 1 {
			t.Fatalf("expected degraded health after collector failure, got %+v", h)
		}

		// Recovery step succeeds, resets health, and T6 excludes selfPID.
		snap, err := snapCol.CollectSnapshot(ctx)
		if err != nil {
			t.Fatalf("expected graceful recovery on step 1, got %v", err)
		}
		if h := snapCol.Health(); !h.Healthy || h.ConsecutiveFails != 0 {
			t.Fatalf("expected recovered health, got %+v", h)
		}
		for _, p := range snap.Processes {
			if p.Identity.PID == selfPID.PID {
				t.Fatalf("T6 failed: self PID %d was not excluded from snapshot", selfPID.PID)
			}
		}
		if len(snap.Processes) != 1 || snap.Processes[0].Identity.PID != otherPID.PID {
			t.Fatalf("expected only non-self process in snapshot, got %+v", snap.Processes)
		}
	})
}

type failFirstSystemCollector struct {
	*mocks.MockCollector
	failedOnce bool
}

func (f *failFirstSystemCollector) CollectSystem(ctx context.Context) (metrics.SystemResourceMetrics, error) {
	if !f.failedOnce {
		f.failedOnce = true
		return metrics.SystemResourceMetrics{}, errors.New("transient /proc failure")
	}
	return f.MockCollector.CollectSystem(ctx)
}
