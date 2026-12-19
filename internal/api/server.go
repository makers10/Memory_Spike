package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/memory-spike/memguard/internal/alerting"
	"github.com/memory-spike/memguard/internal/approval"
	"github.com/memory-spike/memguard/internal/audit"
	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/prediction"
	"github.com/memory-spike/memguard/internal/storage"
	"github.com/memory-spike/memguard/web/dashboard"
)

const maxJSONBodyBytes = 64 * 1024

// Dependencies supplies runtime services exposed via the local authenticated HTTP API.
type Dependencies struct {
	Config                  config.Config
	SnapshotProvider        func() (metrics.MetricSnapshot, bool)
	HealthProvider          func() (collector.HealthStatus, metrics.SelfMetrics)
	SuppressionProvider     func() detection.SuppressionStats
	PredictionStatsProvider func() prediction.ErrorStats
	AlertManager            alerting.Manager
	IncidentStore           storage.IncidentStore
	Retention               storage.RetentionManager
	Gateway                 approval.Gateway
	AuditLogger             audit.Logger
	Logger                  *slog.Logger
}

// LocalServer implements Server with bearer-token auth, strict input validation,
// read-only posture enforcement, and embedded zero-external-dependency dashboard UI.
type LocalServer struct {
	deps      Dependencies
	authToken string
	handler   http.Handler
	logger    *slog.Logger

	mu         sync.Mutex
	srv        *http.Server
	listenAddr string

	authMu    sync.Mutex
	authFails map[string][]time.Time
}

// NewLocalServer creates a LocalServer configured from Dependencies.
func NewLocalServer(deps Dependencies) (*LocalServer, error) {
	if deps.Logger == nil {
		deps.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	token := deps.Config.API.AuthToken
	if deps.Config.API.RequireAuthToken && token == "" {
		var buf [32]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, fmt.Errorf("generate api auth token: %w", err)
		}
		token = hex.EncodeToString(buf[:])
	}

	s := &LocalServer{
		deps:      deps,
		authToken: token,
		logger:    deps.Logger,
		authFails: make(map[string][]time.Time),
	}
	s.handler = s.buildRouter()
	return s, nil
}

// AuthToken returns the active bearer token (empty if RequireAuthToken is false).
func (s *LocalServer) AuthToken() string {
	return s.authToken
}

// Handler returns the configured HTTP handler with security headers and auth middleware.
func (s *LocalServer) Handler() http.Handler {
	return s.handler
}

// ListenAddress returns the bound address once Start has opened the listener.
func (s *LocalServer) ListenAddress() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listenAddr != "" {
		return s.listenAddr
	}
	return s.deps.Config.API.ListenAddress
}

// Start binds the configured local address and serves HTTP requests until Shutdown or ctx cancel.
func (s *LocalServer) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.deps.Config.API.ListenAddress)
	if err != nil {
		return fmt.Errorf("listen %q: %w", s.deps.Config.API.ListenAddress, err)
	}

	srv := &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	s.mu.Lock()
	s.srv = srv
	s.listenAddr = ln.Addr().String()
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return s.Shutdown(shutCtx)
	}
}

// Shutdown gracefully drains active HTTP requests.
func (s *LocalServer) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	srv := s.srv
	s.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

func (s *LocalServer) buildRouter() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.handleDashboard)
	mux.HandleFunc("GET /styles.css", s.handleStaticAsset("styles.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /app.js", s.handleStaticAsset("app.js", "application/javascript; charset=utf-8"))
	mux.Handle("GET /api/v1/health", s.requireAuth(http.HandlerFunc(s.handleHealth)))
	mux.Handle("GET /api/v1/snapshot", s.requireAuth(http.HandlerFunc(s.handleSnapshot)))
	mux.Handle("GET /api/v1/alerts", s.requireAuth(http.HandlerFunc(s.handleListAlerts)))
	mux.Handle("GET /api/v1/incidents", s.requireAuth(http.HandlerFunc(s.handleListIncidents)))
	mux.Handle("GET /api/v1/approvals", s.requireAuth(http.HandlerFunc(s.handleListApprovals)))
	mux.Handle("GET /api/v1/audit", s.requireAuth(http.HandlerFunc(s.handleListAudit)))

	mux.Handle("POST /api/v1/alerts/{id}/dismiss", s.requireAuth(s.requireMutable(http.HandlerFunc(s.handleDismissAlert))))
	mux.Handle("POST /api/v1/approvals/{id}/decide", s.requireAuth(s.requireMutable(http.HandlerFunc(s.handleDecideApproval))))
	mux.Handle("POST /api/v1/approvals/{id}/execute", s.requireAuth(s.requireMutable(http.HandlerFunc(s.handleExecuteApproval))))
	mux.Handle("POST /api/v1/history/delete", s.requireAuth(s.requireMutable(http.HandlerFunc(s.handleDeleteHistory))))

	return withSecurityHeaders(mux)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'")
		next.ServeHTTP(w, r)
	})
}

const (
	authFailureWindow = time.Minute
	maxAuthFailures   = 20
	maxTrackedAuthIPs = 1024
)

func (s *LocalServer) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.deps.Config.API.RequireAuthToken {
			next.ServeHTTP(w, r)
			return
		}
		clientKey := authClientKey(r.RemoteAddr)
		if s.isAuthRateLimited(clientKey) {
			w.Header().Set("Retry-After", "60")
			writeJSONError(w, http.StatusTooManyRequests, "too many failed authentication attempts")
			return
		}
		hdr := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(hdr, prefix) {
			s.recordAuthFailure(clientKey, r.URL.Path)
			writeJSONError(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		got := strings.TrimPrefix(hdr, prefix)
		if len(got) == 0 || subtle.ConstantTimeCompare([]byte(got), []byte(s.authToken)) != 1 {
			s.recordAuthFailure(clientKey, r.URL.Path)
			writeJSONError(w, http.StatusUnauthorized, "invalid bearer token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func authClientKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil && host != "" {
		return host
	}
	if remoteAddr == "" {
		return "unknown"
	}
	return remoteAddr
}

func (s *LocalServer) isAuthRateLimited(key string) bool {
	cutoff := time.Now().UTC().Add(-authFailureWindow)
	s.authMu.Lock()
	defer s.authMu.Unlock()
	recent := pruneOldTimes(s.authFails[key], cutoff)
	if len(recent) == 0 {
		delete(s.authFails, key)
		return false
	}
	s.authFails[key] = recent
	return len(recent) >= maxAuthFailures
}

func (s *LocalServer) recordAuthFailure(key, path string) {
	now := time.Now().UTC()
	cutoff := now.Add(-authFailureWindow)
	s.authMu.Lock()
	if _, ok := s.authFails[key]; !ok && len(s.authFails) >= maxTrackedAuthIPs {
		for k, times := range s.authFails {
			if len(pruneOldTimes(times, cutoff)) == 0 || len(s.authFails) >= maxTrackedAuthIPs {
				delete(s.authFails, k)
				if len(s.authFails) < maxTrackedAuthIPs {
					break
				}
			}
		}
	}
	recent := append(pruneOldTimes(s.authFails[key], cutoff), now)
	s.authFails[key] = recent
	count := len(recent)
	s.authMu.Unlock()

	s.logger.Warn("api authentication failed", "client", key, "path", path, "failures_in_window", count)
}

func pruneOldTimes(times []time.Time, cutoff time.Time) []time.Time {
	idx := 0
	for idx < len(times) && times[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return times
	}
	return times[idx:]
}

func (s *LocalServer) requireMutable(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.deps.Config.API.ReadOnly {
			writeJSONError(w, http.StatusForbidden, "api is configured in read_only mode")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *LocalServer) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	raw, err := dashboard.FS.ReadFile("index.html")
	if err != nil {
		http.Error(w, "dashboard unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *LocalServer) handleStaticAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := dashboard.FS.ReadFile(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}
}

func (s *LocalServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	var colHealth collector.HealthStatus
	var selfMetrics metrics.SelfMetrics
	if s.deps.HealthProvider != nil {
		colHealth, selfMetrics = s.deps.HealthProvider()
	}
	var supStats *detection.SuppressionStats
	if s.deps.SuppressionProvider != nil {
		st := s.deps.SuppressionProvider()
		supStats = &st
	}
	var predStats *prediction.ErrorStats
	if s.deps.PredictionStatsProvider != nil {
		ps := s.deps.PredictionStatsProvider()
		predStats = &ps
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":                 "ok",
		"approval_mode":          s.deps.Config.Approval.Mode,
		"api_read_only":          s.deps.Config.API.ReadOnly,
		"local_only":             s.deps.Config.Privacy.LocalOnly,
		"collector_health":       colHealth,
		"self_metrics":           selfMetrics,
		"suppression_stats":      supStats,
		"prediction_error_stats": predStats,
	})
}

func (s *LocalServer) handleSnapshot(w http.ResponseWriter, _ *http.Request) {
	if s.deps.SnapshotProvider == nil {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	snap, ok := s.deps.SnapshotProvider()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *LocalServer) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	if s.deps.AlertManager == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	items, err := s.deps.AlertManager.ListActive(r.Context())
	if err != nil {
		s.logger.Error("list active alerts failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *LocalServer) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	if s.deps.IncidentStore == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	includeDismissed := r.URL.Query().Get("include_dismissed") == "true"
	limit := parseLimit(r.URL.Query().Get("limit"), 50)
	items, err := s.deps.IncidentStore.ListIncidents(r.Context(), includeDismissed, limit)
	if err != nil {
		s.logger.Error("list incidents failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type activeApprovalLister interface {
	ListActive(ctx context.Context) ([]approval.ActionProposal, error)
}

func (s *LocalServer) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	if s.deps.Gateway == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	var (
		items []approval.ActionProposal
		err   error
	)
	if lister, ok := s.deps.Gateway.(activeApprovalLister); ok {
		items, err = lister.ListActive(r.Context())
	} else {
		items, err = s.deps.Gateway.ListPending(r.Context())
	}
	if err != nil {
		s.logger.Error("list active approvals failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if items == nil {
		items = []approval.ActionProposal{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *LocalServer) handleListAudit(w http.ResponseWriter, r *http.Request) {
	if s.deps.AuditLogger == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	limit := parseLimit(r.URL.Query().Get("limit"), 100)
	items, err := s.deps.AuditLogger.Query(r.Context(), time.Time{}, limit)
	if err != nil {
		s.logger.Error("query audit log failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type dismissRequest struct {
	Reason string `json:"reason"`
}

func (s *LocalServer) handleDismissAlert(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || s.deps.AlertManager == nil {
		writeJSONError(w, http.StatusBadRequest, "invalid alert id")
		return
	}
	var req dismissRequest
	if err := decodeJSONStrict(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Reason) == "" {
		writeJSONError(w, http.StatusBadRequest, "reason is required")
		return
	}
	if err := s.deps.AlertManager.Dismiss(r.Context(), id, req.Reason); err != nil {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dismissed": id})
}

type decideRequest struct {
	Status     approval.DecisionStatus `json:"status"`
	ApprovedBy string                  `json:"approved_by"`
	Reason     string                  `json:"reason"`
}

func (s *LocalServer) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || s.deps.Gateway == nil {
		writeJSONError(w, http.StatusBadRequest, "invalid proposal id")
		return
	}
	var req decideRequest
	if err := decodeJSONStrict(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.ApprovedBy) == "" {
		writeJSONError(w, http.StatusBadRequest, "approved_by is required")
		return
	}
	if req.Status != approval.StatusApproved && req.Status != approval.StatusRejected && req.Status != approval.StatusDismissed {
		writeJSONError(w, http.StatusBadRequest, "status must be approved, rejected, or dismissed")
		return
	}
	err := s.deps.Gateway.Decide(r.Context(), approval.ApprovalDecision{
		ProposalID: id,
		Status:     req.Status,
		ApprovedBy: req.ApprovedBy,
		Reason:     req.Reason,
	})
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposal_id": id, "status": req.Status})
}

type executeRequest struct{}

func (s *LocalServer) handleExecuteApproval(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || s.deps.Gateway == nil {
		writeJSONError(w, http.StatusBadRequest, "invalid proposal id")
		return
	}
	if r.Body != nil {
		var req executeRequest
		if err := decodeJSONStrict(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	res, err := s.deps.Gateway.ExecuteApproved(r.Context(), id)
	if err != nil {
		status := http.StatusConflict
		if errors.Is(err, approval.ErrReadOnlyMode) || errors.Is(err, approval.ErrTerminationDisabled) {
			status = http.StatusForbidden
		} else if errors.Is(err, approval.ErrProposalNotFound) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type deleteHistoryRequest struct {
	Confirm bool   `json:"confirm"`
	Actor   string `json:"actor"`
}

func (s *LocalServer) handleDeleteHistory(w http.ResponseWriter, r *http.Request) {
	var req deleteHistoryRequest
	if err := decodeJSONStrict(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !req.Confirm || strings.TrimSpace(req.Actor) == "" {
		writeJSONError(w, http.StatusBadRequest, "confirm=true and non-empty actor are required")
		return
	}
	if s.deps.Retention == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "retention manager unavailable")
		return
	}
	if err := s.deps.Retention.DeleteAllHistory(r.Context()); err != nil {
		s.logger.Error("delete all history failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if s.deps.AuditLogger != nil {
		_ = s.deps.AuditLogger.Record(r.Context(), audit.Record{
			Type:    audit.EventHistoryDeleted,
			Actor:   req.Actor,
			Summary: "Operator deleted stored metrics, baselines, and incident history",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func decodeJSONStrict(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid json payload: %w", err)
	}
	if dec.More() {
		return errors.New("unexpected trailing json content")
	}
	return nil
}

func parseLimit(raw string, def int) int {
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return def
	}
	if v > 500 {
		return 500
	}
	return v
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
