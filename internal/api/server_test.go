package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/alerting"
	"github.com/memory-spike/memguard/internal/api"
	"github.com/memory-spike/memguard/internal/approval"
	"github.com/memory-spike/memguard/internal/audit"
	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/prediction"
	"github.com/memory-spike/memguard/internal/process"
	"github.com/memory-spike/memguard/internal/recommendation"
	"github.com/memory-spike/memguard/internal/storage"
	"github.com/memory-spike/memguard/tests/mocks"
)

func setupTestAPI(t *testing.T, readOnly bool) (*api.LocalServer, *alerting.LifecycleManager, *approval.SafeGateway, *audit.FileLogger) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Storage.DatabasePath = filepath.Join(dir, "test.db")
	cfg.Approval.AuditLogPath = filepath.Join(dir, "audit.jsonl")
	cfg.API.ReadOnly = readOnly
	cfg.API.ListenAddress = "127.0.0.1:0"

	store, err := storage.NewSQLiteStore(cfg.Storage)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	auditLog, err := audit.NewFileLogger(cfg.Approval.AuditLogPath)
	if err != nil {
		t.Fatalf("NewFileLogger: %v", err)
	}

	now := time.Now().UTC()
	target := metrics.ProcessIdentity{PID: 515, PPID: 1, Name: "worker", StartTime: now.Add(-time.Hour), AppKey: "worker"}
	mc := mocks.NewMockCollector(metrics.PlatformLinux, []mocks.Step{
		{
			Processes: []metrics.ProcessMetrics{
				{
					Identity: target,
					Memory:   metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(120 * 1024 * 1024), PrimaryKind: metrics.MetricRSS},
				},
			},
		},
	})

	gw := approval.NewSafeGateway(cfg.Approval, process.NewLiveIdentityValidator(mc), auditLog, approval.DefaultReadOnlyExecutors(mc), nil)
	alertMgr := alerting.NewLifecycleManager(alerting.ManagerOptions{Cooldown: time.Minute})
	_, _, _ = alertMgr.Process(context.Background(), detection.Signal{
		Process:        target,
		Classification: detection.ClassTemporarySpike,
		DetectedAt:     now,
	}, recommendation.Recommendation{ID: "rec-1", IncidentID: "inc-1", WhatHappened: "spike"})

	_ = gw.Propose(context.Background(), approval.ActionProposal{
		ProposalID:     "prop-1",
		IncidentID:     "inc-1",
		ActionKind:     "inspect_diagnostics",
		TargetProcess:  target,
		Summary:        "Inspect worker",
		ExpectedImpact: "None",
		PossibleRisks:  "None",
		ReadOnly:       true,
	})

	srv, err := api.NewLocalServer(api.Dependencies{
		Config: cfg,
		SnapshotProvider: func() (metrics.MetricSnapshot, bool) {
			return metrics.MetricSnapshot{CollectedAt: now}, true
		},
		HealthProvider: func() (collector.HealthStatus, metrics.SelfMetrics) {
			return collector.HealthStatus{Healthy: true, Platform: metrics.PlatformLinux}, metrics.SelfMetrics{Goroutines: 4}
		},
		PredictionStatsProvider: func() prediction.ErrorStats {
			return prediction.ErrorStats{EvaluatedCount: 3, MeanAbsErrorBytes: 1024}
		},
		AlertManager:  alertMgr,
		IncidentStore: store,
		Retention:     store,
		Gateway:       gw,
		AuditLogger:   auditLog,
	})
	if err != nil {
		t.Fatalf("NewLocalServer: %v", err)
	}
	return srv, alertMgr, gw, auditLog
}

func TestLocalServerAuthReadOnlyAndInputValidation(t *testing.T) {
	srv, _, _, _ := setupTestAPI(t, true)
	h := srv.Handler()

	// Dashboard HTML renders without external assets.
	dashReq := httptest.NewRequest(http.MethodGet, "/", nil)
	dashRec := httptest.NewRecorder()
	h.ServeHTTP(dashRec, dashReq)
	if dashRec.Code != http.StatusOK || !strings.Contains(dashRec.Body.String(), "MemGuard") {
		t.Fatalf("expected dashboard 200, got %d", dashRec.Code)
	}
	if dashRec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected X-Frame-Options DENY")
	}

	// Unauthenticated API call MUST be rejected (401).
	unauthReq := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", unauthRec.Code)
	}

	// Authenticated GET /api/v1/health succeeds and exposes prediction_error_stats.
	authReq := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	authReq.Header.Set("Authorization", "Bearer "+srv.AuthToken())
	authRec := httptest.NewRecorder()
	h.ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusOK || !strings.Contains(authRec.Body.String(), `"prediction_error_stats"`) {
		t.Fatalf("expected 200 with prediction_error_stats, got %d body=%s", authRec.Code, authRec.Body.String())
	}

	// Mutating endpoint MUST return 403 when api.read_only=true.
	mutReq := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/prop-1/decide", bytes.NewBufferString(`{"status":"approved","approved_by":"op"}`))
	mutReq.Header.Set("Authorization", "Bearer "+srv.AuthToken())
	mutRec := httptest.NewRecorder()
	h.ServeHTTP(mutRec, mutReq)
	if mutRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 in api.read_only=true mode, got %d", mutRec.Code)
	}
}

func TestLocalServerAuthenticatedApprovalAndDismissalFlow(t *testing.T) {
	srv, alertMgr, _, auditLog := setupTestAPI(t, false)
	h := srv.Handler()

	doPost := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+srv.AuthToken())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Unknown JSON field must fail input validation (400).
	badRec := doPost("/api/v1/approvals/prop-1/decide", `{"status":"approved","approved_by":"op","evil":true}`)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown JSON field, got %d", badRec.Code)
	}

	// Valid approval -> still listed as approved for Execute -> execute -> audit recorded.
	if rec := doPost("/api/v1/approvals/prop-1/decide", `{"status":"approved","approved_by":"op","reason":"ok"}`); rec.Code != http.StatusOK {
		t.Fatalf("decide failed: %d %s", rec.Code, rec.Body.String())
	}
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/approvals", nil)
	listReq.Header.Set("Authorization", "Bearer "+srv.AuthToken())
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), `"status":"approved"`) {
		t.Fatalf("expected approved proposal to remain visible on GET /api/v1/approvals, got %d %s", listRec.Code, listRec.Body.String())
	}
	execRec := doPost("/api/v1/approvals/prop-1/execute", `{}`)
	if execRec.Code != http.StatusOK {
		t.Fatalf("execute failed: %d %s", execRec.Code, execRec.Body.String())
	}
	var execPayload approval.ExecutionResult
	if err := json.Unmarshal(execRec.Body.Bytes(), &execPayload); err != nil || execPayload.Status != approval.StatusExecuted {
		t.Fatalf("unexpected execute payload: %s err=%v", execRec.Body.String(), err)
	}

	// Dismiss active alert via API.
	active, _ := alertMgr.ListActive(context.Background())
	if len(active) != 1 {
		t.Fatalf("expected 1 active alert, got %d", len(active))
	}
	if rec := doPost("/api/v1/alerts/"+active[0].ID+"/dismiss", `{"reason":"known batch"}`); rec.Code != http.StatusOK {
		t.Fatalf("dismiss failed: %d %s", rec.Code, rec.Body.String())
	}

	// Confirm audit trail integrity holds.
	if err := auditLog.VerifyIntegrity(context.Background()); err != nil {
		t.Fatalf("audit integrity failed: %v", err)
	}
}

func TestLocalServerSecurityHeadersAuthAndValidationEdgeCases(t *testing.T) {
	srv, _, gw, auditLog := setupTestAPI(t, false)
	h := srv.Handler()

	// Verify security headers on API error responses as well as dashboard HTML.
	unauth := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauth)
	for hdr, wantSub := range map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Cache-Control":           "no-store",
		"Content-Security-Policy": "default-src 'self'",
	} {
		if got := unauthRec.Header().Get(hdr); !strings.Contains(got, wantSub) {
			t.Fatalf("expected header %s containing %q, got %q", hdr, wantSub, got)
		}
	}

	// Wrong token and malformed Authorization schemes must fail 401.
	for _, authHdr := range []string{"", "Basic abc", "Bearer ", "Bearer wrong-token"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
		if authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for Authorization=%q, got %d", authHdr, rec.Code)
		}
	}

	doPost := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+srv.AuthToken())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Trailing JSON object and oversized (>64KiB) payloads must fail 400.
	if rec := doPost("/api/v1/approvals/prop-1/decide", `{"status":"approved","approved_by":"op"}{"extra":1}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on trailing JSON, got %d", rec.Code)
	}
	oversized := `{"reason":"` + strings.Repeat("a", 70*1024) + `"}`
	if rec := doPost("/api/v1/alerts/alert-1/dismiss", oversized); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on oversized JSON body, got %d", rec.Code)
	}
	if rec := doPost("/api/v1/approvals/prop-1/decide", `{"status":"invalid","approved_by":"op"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid decision status, got %d", rec.Code)
	}
	if rec := doPost("/api/v1/history/delete", `{"confirm":false,"actor":"op"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when confirm=false, got %d", rec.Code)
	}

	// Non-read-only termination proposal returns 403 Forbidden from execute endpoint.
	termProp := approval.ActionProposal{
		ProposalID:     "prop-term-api",
		IncidentID:     "inc-1",
		ActionKind:     "terminate_process",
		TargetProcess:  metrics.ProcessIdentity{PID: 515, PPID: 1, Name: "worker", StartTime: time.Now().UTC().Add(-time.Hour), AppKey: "worker"},
		Summary:        "Terminate process",
		ExpectedImpact: "Stops service",
		PossibleRisks:  "Data loss",
		ReadOnly:       false,
	}
	if err := gw.Propose(context.Background(), termProp); err != nil {
		t.Fatalf("Propose term: %v", err)
	}
	if rec := doPost("/api/v1/approvals/prop-term-api/decide", `{"status":"approved","approved_by":"op"}`); rec.Code != http.StatusOK {
		t.Fatalf("decide term failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doPost("/api/v1/approvals/prop-term-api/execute", `{}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for forbidden destructive execute, got %d body=%s", rec.Code, rec.Body.String())
	}

	// History delete in mutable mode succeeds and writes EventHistoryDeleted to audit log.
	if rec := doPost("/api/v1/history/delete", `{"confirm":true,"actor":"sec-admin"}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on history delete, got %d body=%s", rec.Code, rec.Body.String())
	}
	if err := auditLog.VerifyIntegrity(context.Background()); err != nil {
		t.Fatalf("audit integrity after history wipe failed: %v", err)
	}
}

type failingRetention struct{}

func (failingRetention) PruneOlderThan(context.Context, time.Time) (int64, error) { return 0, nil }
func (failingRetention) DeleteAllHistory(context.Context) error {
	return errors.New("sqlite internal C:\\secret\\path\\db.sqlite locked")
}
func (failingRetention) DatabaseSizeBytes(context.Context) (int64, error) { return 0, nil }

func TestLocalServerAuthRateLimitAndSanitizedInternalErrors(t *testing.T) {
	srv, _, _, _ := setupTestAPI(t, false)
	h := srv.Handler()

	// BUG-007: Repeated auth failures trigger 429 rate limiting with Retry-After header.
	for i := 0; i < 20; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		req.RemoteAddr = "127.0.0.1:45678"
		req.Header.Set("Authorization", "Bearer bad-guess")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i, rec.Code)
		}
	}
	throttledReq := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	throttledReq.RemoteAddr = "127.0.0.1:45679"
	throttledReq.Header.Set("Authorization", "Bearer "+srv.AuthToken())
	throttledRec := httptest.NewRecorder()
	h.ServeHTTP(throttledRec, throttledReq)
	if throttledRec.Code != http.StatusTooManyRequests || throttledRec.Header().Get("Retry-After") != "60" {
		t.Fatalf("expected 429 with Retry-After: 60 after 20 failures, got %d headers=%+v", throttledRec.Code, throttledRec.Header())
	}

	// BUG-008: Internal errors must NOT leak DB file paths or internal error strings.
	cfg := config.DefaultConfig()
	cfg.API.ReadOnly = false
	errSrv, err := api.NewLocalServer(api.Dependencies{
		Config:    cfg,
		Retention: failingRetention{},
	})
	if err != nil {
		t.Fatalf("NewLocalServer: %v", err)
	}
	errReq := httptest.NewRequest(http.MethodPost, "/api/v1/history/delete", bytes.NewBufferString(`{"confirm":true,"actor":"op"}`))
	errReq.Header.Set("Authorization", "Bearer "+errSrv.AuthToken())
	errRec := httptest.NewRecorder()
	errSrv.Handler().ServeHTTP(errRec, errReq)
	if errRec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", errRec.Code)
	}
	if strings.Contains(errRec.Body.String(), "sqlite") || strings.Contains(errRec.Body.String(), "secret") {
		t.Fatalf("internal error detail leaked in HTTP 500 body: %s", errRec.Body.String())
	}

	// Strict CSP without unsafe-inline, WCAG form label, and embedded /app.js & /styles.css assets.
	dashReq := httptest.NewRequest(http.MethodGet, "/", nil)
	dashRec := httptest.NewRecorder()
	h.ServeHTTP(dashRec, dashReq)
	if csp := dashRec.Header().Get("Content-Security-Policy"); strings.Contains(csp, "unsafe-inline") || !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("expected strict CSP without unsafe-inline, got %q", csp)
	}
	if dashRec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("expected Referrer-Policy no-referrer, got %q", dashRec.Header().Get("Referrer-Policy"))
	}
	body := dashRec.Body.String()
	if !strings.Contains(body, `<label for="token">`) || !strings.Contains(body, `<main>`) || !strings.Contains(body, `aria-live="polite"`) || !strings.Contains(body, `id="autoRefresh"`) {
		t.Fatalf("expected accessible label, main landmark, aria-live, and autoRefresh toggle in dashboard HTML")
	}
	for _, asset := range []string{"/styles.css", "/app.js"} {
		aReq := httptest.NewRequest(http.MethodGet, asset, nil)
		aRec := httptest.NewRecorder()
		h.ServeHTTP(aRec, aReq)
		if aRec.Code != http.StatusOK || len(aRec.Body.Bytes()) == 0 {
			t.Fatalf("expected embedded asset %s 200 non-empty, got %d", asset, aRec.Code)
		}
	}

	// Execute endpoint rejects unknown/malformed JSON payloads (400) while allowing {} or empty body.
	badExecReq := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/prop-1/execute", bytes.NewBufferString(`{"unexpected":true}`))
	badExecReq.Header.Set("Authorization", "Bearer "+errSrv.AuthToken())
	badExecRec := httptest.NewRecorder()
	errSrv.Handler().ServeHTTP(badExecRec, badExecReq)
	if badExecRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unexpected JSON on execute, got %d body=%s", badExecRec.Code, badExecRec.Body.String())
	}
}
