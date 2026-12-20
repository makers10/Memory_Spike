// Package app wires configuration, structured logging, bounded scheduling,
// snapshot collection, local SQLite persistence, baseline learning, and spike detection.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/memory-spike/memguard/internal/alerting"
	"github.com/memory-spike/memguard/internal/analyzer"
	"github.com/memory-spike/memguard/internal/api"
	"github.com/memory-spike/memguard/internal/approval"
	"github.com/memory-spike/memguard/internal/audit"
	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/fssec"
	"github.com/memory-spike/memguard/internal/investigation"
	"github.com/memory-spike/memguard/internal/logging"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/prediction"
	"github.com/memory-spike/memguard/internal/privacy"
	"github.com/memory-spike/memguard/internal/process"
	"github.com/memory-spike/memguard/internal/recommendation"
	"github.com/memory-spike/memguard/internal/scheduler"
	"github.com/memory-spike/memguard/internal/storage"
)

// Run executes the MemGuard monitoring lifecycle until ctx is cancelled or -once completes.
func Run(
	ctx context.Context,
	args []string,
	plat collector.PlatformCollector,
	selfProbe collector.SelfProcessProbe,
	stdout io.Writer,
	stderr io.Writer,
	serviceName string,
) error {
	fs := flag.NewFlagSet(serviceName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to JSON configuration file")
	once := fs.Bool("once", false, "collect a single system snapshot and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := config.DefaultConfig()
	if *configPath != "" {
		loaded, err := config.LoadFromFile(*configPath)
		if err != nil {
			return err
		}
		cfg = loaded
	} else if err := cfg.Validate(); err != nil {
		return fmt.Errorf("default config invalid: %w", err)
	}

	redactor := privacy.NewStrictRedactor(cfg.Privacy)
	logger := logging.NewLoggerWithRedactor(cfg.Logging, stdout, redactor.RedactText).With("run_id", newRunID())
	selfCol := collector.NewRuntimeSelfCollector(selfProbe)
	selfFilter := process.NewSelfProcessFilter(0)
	appGrouper := process.NewPrivacySafeAppGrouper()
	snapCol, err := collector.NewSnapshotCollector(plat, selfCol, logger, collector.SnapshotOptions{
		ExcludeSelf:         cfg.Agent.ExcludeSelf,
		MaxTrackedProcesses: cfg.Detection.MaxTrackedProcesses,
		IsSelf:              selfFilter.IsSelf,
		ResolveAppKey:       appGrouper.ResolveAppKey,
	})
	if err != nil {
		return err
	}

	store, err := storage.NewSQLiteStore(cfg.Storage)
	if err != nil {
		return fmt.Errorf("init local sqlite storage: %w", err)
	}
	defer func() {
		if cerr := store.Close(); cerr != nil {
			logger.Warn("sqlite close warning", "error", cerr)
		}
	}()

	batcher := storage.NewBatchWriter(store, storage.BatchWriterOptions{
		BatchSize:     cfg.Storage.BatchSize,
		FlushInterval: cfg.Storage.FlushInterval,
		Logger:        logger,
		OnLatency:     selfCol.RecordDBWriteLatency,
		OnError:       selfCol.IncStorageErrors,
	})
	learner := baseline.NewStatisticalLearner(cfg.Baseline, store)
	guardCfg := detection.DefaultGuardConfig(cfg.Detection)
	rawDetector := detection.NewStatisticalDetector(cfg.Detection, detection.Options{
		BaselineLookup:     learner.GetBaseline,
		MinLeakObservation: guardCfg.MinObservationDurationForLeak,
		OnLatency:          selfCol.RecordDetectionLatency,
	})
	detector := detection.NewFalsePositiveGuard(rawDetector, guardCfg)
	investigator := investigation.NewEvidenceInvestigator(investigation.Options{
		HistoryLookup: store.QueryProcessHistory,
		HighPressure:  cfg.Detection.SystemPressureThresholdPct,
	})
	leakAnalyzer := analyzer.NewTrendLeakAnalyzer(analyzer.DefaultConfig())
	recommender := recommendation.NewBuilder(cfg.Approval.Mode, cfg.Detection.SystemPressureThresholdPct)
	auditLog, err := audit.NewFileLogger(cfg.Approval.AuditLogPath)
	if err != nil {
		return fmt.Errorf("init append-only audit log: %w", err)
	}
	idValidator := process.NewLiveIdentityValidator(plat)
	gateway := approval.NewSafeGateway(cfg.Approval, idValidator, auditLog, approval.DefaultReadOnlyExecutors(plat), nil)
	logNotifier := alerting.NewLogNotifier(logger)
	alertMgr := alerting.NewLifecycleManager(alerting.ManagerOptions{
		Cooldown:  cfg.Detection.AlertCooldown,
		Notifiers: []alerting.Notifier{logNotifier},
		OnDismiss: func(dCtx context.Context, incidentID, reason string, at time.Time) error {
			if err := store.MarkDismissed(dCtx, incidentID, reason, at); err != nil {
				return err
			}
			return auditLog.Record(dCtx, audit.Record{
				Timestamp:  at,
				Type:       audit.EventIncidentDismissed,
				Actor:      "user",
				IncidentID: incidentID,
				Summary:    fmt.Sprintf("Incident dismissed by user: %s", reason),
			})
		},
		Logger: logger,
	})

	var stateMu sync.Mutex
	var snapMu sync.RWMutex
	var latestSnap metrics.MetricSnapshot
	var hasSnap bool

	privacyPolicy := privacy.NewPolicy(cfg.Privacy)
	predictor := prediction.NewTrendPredictor(prediction.DefaultConfig())
	retentionMgr := &historyRetentionResetter{
		store: store,
		mu:    &stateMu,
		onReset: func() {
			batcher.Reset()
			learner.Reset()
			detector.Reset()
			predictor.Reset()
			alertMgr.Reset()
			snapMu.Lock()
			latestSnap = metrics.MetricSnapshot{}
			hasSnap = false
			snapMu.Unlock()
		},
	}
	if !privacyPolicy.IsLocalOnly() {
		logger.Warn("privacy local_only is disabled; external features remain advisory only")
	}
	var aiClient privacy.AIExplanationClient
	if cfg.Privacy.CloudAIEnabled && cfg.Privacy.CloudAIEndpoint != "" {
		httpClient, aiErr := privacy.NewHTTPExplanationClient(privacy.HTTPClientOptions{
			Endpoint:  cfg.Privacy.CloudAIEndpoint,
			Model:     cfg.Privacy.CloudAIModel,
			APIKeyEnv: cfg.Privacy.CloudAIAPIKeyEnv,
			Timeout:   cfg.Privacy.CloudAITimeout,
		})
		if aiErr != nil {
			logger.Warn("cloud AI explanation client disabled due to configuration error", "error", aiErr)
		} else {
			aiClient = privacy.NewGuardedAIClient(privacyPolicy, redactor, httpClient)
			logger.Info("cloud AI advisory client configured", "provider", cfg.Privacy.CloudAIProvider)
		}
	}
	var aiDispatcher *aiAdvisoryDispatcher

	processSnapshot := func(runCtx context.Context) error {
		gen := retentionMgr.Gen()
		snap, err := snapCol.CollectSnapshot(runCtx)
		if err != nil {
			return err
		}
		stateMu.Lock()
		defer stateMu.Unlock()
		if retentionMgr.Gen() != gen {
			logger.Info("discarding in-flight snapshot collected before history wipe")
			return nil
		}

		snapMu.Lock()
		latestSnap = snap
		hasSnap = true
		snapMu.Unlock()
		for _, p := range snap.Processes {
			if obsErr := learner.Observe(runCtx, p); obsErr != nil && runCtx.Err() == nil {
				logger.Warn("baseline observe warning", "error", obsErr)
			}
		}
		if predObsErr := predictor.ObserveSnapshot(runCtx, snap); predObsErr != nil && runCtx.Err() == nil {
			logger.Warn("prediction observe warning", "error", predObsErr)
		} else if evalRecs, evalErr := predictor.EvaluatePending(runCtx, snap); evalErr != nil && runCtx.Err() == nil {
			logger.Warn("prediction evaluation warning", "error", evalErr)
		} else {
			for _, er := range evalRecs {
				logger.Info("prediction outcome evaluated",
					"service", serviceName,
					"prediction_id", er.PredictionID,
					"predicted_bytes", er.PredictedBytes,
					"actual_bytes", er.ActualBytes,
					"abs_error_bytes", er.AbsErrorBytes,
					"relative_error", er.RelativeError,
				)
			}
		}
		if eqErr := batcher.Enqueue(runCtx, snap); eqErr != nil {
			logger.Warn("storage enqueue flush warning", "error", eqErr)
		}
		if sigs, detErr := detector.Evaluate(runCtx, snap); detErr != nil {
			logger.Warn("detection evaluation warning", "error", detErr)
		} else if len(sigs) > 0 {
			logDetectionSignals(logger, serviceName, sigs)
			_ = batcher.Flush(runCtx)
			investigateRecommendAndAlert(runCtx, logger, serviceName, sigs, snap, store, investigator, leakAnalyzer, predictor, recommender, alertMgr, gateway, cfg.Approval.ApprovalTTL, redactor, aiDispatcher)
		}
		logSnapshot(logger, cfg, serviceName, snap)
		return nil
	}

	if *once {
		if aiClient != nil {
			aiDispatcher = newAIAdvisoryDispatcher(ctx, aiClient, logger, serviceName)
		}
		if err := processSnapshot(ctx); err != nil {
			if aiDispatcher != nil {
				closeCtx, cCancel := context.WithTimeout(context.Background(), cfg.Agent.ShutdownTimeout)
				aiDispatcher.Close(closeCtx)
				cCancel()
			}
			return err
		}
		flushCtx, cancel := context.WithTimeout(context.Background(), cfg.Agent.ShutdownTimeout)
		defer cancel()
		if err := batcher.Close(flushCtx); err != nil {
			logger.Warn("final batch flush warning", "error", err)
		}
		if err := learner.Flush(flushCtx); err != nil {
			logger.Warn("final baseline flush warning", "error", err)
		}
		if aiDispatcher != nil {
			aiCtx, aiCancel := context.WithTimeout(context.Background(), cfg.Agent.ShutdownTimeout)
			aiDispatcher.Close(aiCtx)
			aiCancel()
		}
		return nil
	}

	sched, err := scheduler.NewBoundedScheduler(cfg.Agent.MaxConcurrentWorkers, logger)
	if err != nil {
		return err
	}
	if err := sched.Register("system_snapshot", cfg.Agent.SamplingInterval, processSnapshot); err != nil {
		return err
	}
	if err := sched.Register("storage_flush_and_prune", cfg.Storage.FlushInterval, func(jobCtx context.Context) error {
		stateMu.Lock()
		defer stateMu.Unlock()
		if err := batcher.Flush(jobCtx); err != nil {
			return err
		}
		if err := learner.Flush(jobCtx); err != nil {
			return err
		}
		cutoff := time.Now().UTC().AddDate(0, 0, -cfg.Storage.RetentionDays)
		if _, err := store.PruneOlderThan(jobCtx, cutoff); err != nil {
			return err
		}
		if cfg.Storage.MaxDatabaseSizeMB > 0 {
			maxBytes := int64(cfg.Storage.MaxDatabaseSizeMB) * 1024 * 1024
			if _, err := store.EnforceMaxSize(jobCtx, maxBytes); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}

	if cfg.Observability.SelfMetricsEnabled {
		if err := sched.Register("self_monitor", cfg.Agent.SelfMonitorInterval, func(jobCtx context.Context) error {
			sm, err := selfCol.CollectSelf(jobCtx)
			if err != nil {
				return err
			}
			checkSelfBudget(logger, cfg.Observability, sm)
			return nil
		}); err != nil {
			return err
		}
	}

	var apiServer *api.LocalServer
	var apiWG sync.WaitGroup
	var apiCancel context.CancelFunc
	apiErrCh := make(chan error, 1)
	if cfg.API.Enabled {
		var err error
		apiServer, err = api.NewLocalServer(api.Dependencies{
			Config: cfg,
			SnapshotProvider: func() (metrics.MetricSnapshot, bool) {
				snapMu.RLock()
				defer snapMu.RUnlock()
				return latestSnap, hasSnap
			},
			HealthProvider: func() (collector.HealthStatus, metrics.SelfMetrics) {
				hCtx, hCancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer hCancel()
				sm, sErr := selfCol.CollectSelf(hCtx)
				if sErr != nil {
					logger.Warn("self metrics collection warning", "error", sErr)
				}
				return snapCol.Health(), sm
			},
			SuppressionProvider:     detector.Stats,
			PredictionStatsProvider: predictor.Stats,
			AlertManager:            alertMgr,
			IncidentStore:           store,
			Retention:               retentionMgr,
			Gateway:                 gateway,
			AuditLogger:             auditLog,
			Logger:                  logger,
		})
		if err != nil {
			return fmt.Errorf("init local api server: %w", err)
		}
		var apiCtx context.Context
		apiCtx, apiCancel = context.WithCancel(ctx)
		if cfg.API.RequireAuthToken && cfg.API.AuthToken == "" {
			tokenPath := filepath.Join(filepath.Dir(cfg.Approval.AuditLogPath), "api.token")
			tok := apiServer.AuthToken()
			if err := writeTokenFileAtomically(tokenPath, tok); err != nil {
				logger.Warn("failed to write ephemeral api token file", "path", tokenPath, "error", err)
				fmt.Fprintf(stderr, "MemGuard local dashboard listening on http://%s (ephemeral bearer token generated)\n", apiServer.ListenAddress())
			} else {
				defer removeTokenFileIfMatches(tokenPath, tok)
				fmt.Fprintf(stderr, "MemGuard local dashboard listening on http://%s (ephemeral bearer token written with 0600 permissions to %s)\n", apiServer.ListenAddress(), tokenPath)
			}
		}
		apiWG.Add(1)
		go func() {
			defer apiWG.Done()
			if err := apiServer.Start(apiCtx); err != nil {
				logger.Warn("local api server stopped with error", "error", err)
				apiErrCh <- err
			}
		}()
	}

	logger.Info("starting monitoring loop",
		"service", serviceName,
		"platform", plat.Platform(),
		"mode", cfg.Approval.Mode,
		"local_only", cfg.Privacy.LocalOnly,
		"sampling_interval", cfg.Agent.SamplingInterval.String(),
	)

	if aiClient != nil {
		aiDispatcher = newAIAdvisoryDispatcher(ctx, aiClient, logger, serviceName)
	}
	if err := sched.Start(ctx); err != nil {
		if aiDispatcher != nil {
			aiStopCtx, aiStopCancel := context.WithTimeout(context.Background(), cfg.Agent.ShutdownTimeout)
			aiDispatcher.Close(aiStopCtx)
			aiStopCancel()
		}
		if apiCancel != nil {
			apiCancel()
			apiWG.Wait()
		}
		return err
	}

	var apiStartErr error
	select {
	case <-ctx.Done():
	case apiStartErr = <-apiErrCh:
		logger.Error("local api server exited unexpectedly; shutting down", "error", apiStartErr)
	}

	if apiCancel != nil {
		apiCancel()
	}
	if apiServer != nil {
		apiStopCtx, apiStopCancel := context.WithTimeout(context.Background(), cfg.Agent.ShutdownTimeout)
		if err := apiServer.Shutdown(apiStopCtx); err != nil {
			logger.Warn("local api shutdown warning", "error", err)
		}
		apiStopCancel()
		apiWG.Wait()
	}
	schedStopCtx, schedStopCancel := context.WithTimeout(context.Background(), cfg.Agent.ShutdownTimeout)
	schedErr := sched.Stop(schedStopCtx)
	schedStopCancel()
	if aiDispatcher != nil {
		aiStopCtx, aiStopCancel := context.WithTimeout(context.Background(), cfg.Agent.ShutdownTimeout)
		aiDispatcher.Close(aiStopCtx)
		aiStopCancel()
	}
	flushCtx, flushCancel := context.WithTimeout(context.Background(), cfg.Agent.ShutdownTimeout)
	stateMu.Lock()
	if err := batcher.Close(flushCtx); err != nil {
		logger.Warn("shutdown batch flush warning", "error", err)
	}
	if err := learner.Flush(flushCtx); err != nil {
		logger.Warn("shutdown baseline flush warning", "error", err)
	}
	stateMu.Unlock()
	flushCancel()
	if schedErr != nil {
		return fmt.Errorf("graceful shutdown: %w", schedErr)
	}
	if apiStartErr != nil {
		return fmt.Errorf("local api server failed: %w", apiStartErr)
	}
	logger.Info("monitoring stopped cleanly", "service", serviceName)
	return nil
}

func investigateRecommendAndAlert(
	ctx context.Context,
	logger *slog.Logger,
	serviceName string,
	sigs []detection.Signal,
	snap metrics.MetricSnapshot,
	store *storage.SQLiteStore,
	inv investigation.Investigator,
	la analyzer.LeakAnalyzer,
	predEngine prediction.Predictor,
	recBuilder recommendation.Recommender,
	alertMgr alerting.Manager,
	gateway approval.Gateway,
	approvalTTL time.Duration,
	redactor *privacy.StrictRedactor,
	aiDispatcher *aiAdvisoryDispatcher,
) {
	for _, sig := range sigs {
		if sig.Recovered {
			if al, notify, err := alertMgr.Process(ctx, sig, recommendation.Recommendation{}); err != nil {
				logger.Warn("alert recovery warning", "pid", sig.Process.PID, "error", err)
			} else if notify {
				logger.Info("alert recovered",
					"service", serviceName,
					"alert_id", al.ID,
					"pid", sig.Process.PID,
					"app_key", sig.Process.AppKey,
				)
			}
			continue
		}
		rep, err := inv.Investigate(ctx, sig, snap)
		if err != nil {
			logger.Warn("investigation warning", "pid", sig.Process.PID, "error", err)
			continue
		}
		hist, histErr := store.QueryProcessHistory(ctx, sig.Process.AppKey, rep.CreatedAt.Add(-30*time.Minute), 500)
		if histErr != nil {
			logger.Warn("query process history warning", "incident_id", rep.IncidentID, "error", histErr)
		}
		assess, assessErr := la.Analyze(ctx, rep, hist)
		if assessErr != nil {
			logger.Warn("leak analysis warning", "incident_id", rep.IncidentID, "error", assessErr)
		}
		if saveErr := store.SaveInvestigation(ctx, rep); saveErr != nil {
			logger.Warn("save investigation warning", "incident_id", rep.IncidentID, "error", saveErr)
		}
		var predPtr *prediction.MemoryPrediction
		if predEngine != nil {
			if pVal, pErr := predEngine.PredictProcess(ctx, sig.Process, 15*time.Minute); pErr == nil {
				predPtr = &pVal
			}
		}
		rec, recErr := recBuilder.Build(ctx, rep, assess, predPtr)
		if recErr != nil {
			logger.Warn("recommendation build warning", "incident_id", rep.IncidentID, "error", recErr)
			continue
		}
		if saveRecErr := store.SaveRecommendation(ctx, rec); saveRecErr != nil {
			logger.Warn("save recommendation warning", "recommendation_id", rec.ID, "error", saveRecErr)
		}
		al, notify, alertErr := alertMgr.Process(ctx, sig, rec)
		if alertErr != nil {
			logger.Warn("alert manager warning", "incident_id", rep.IncidentID, "error", alertErr)
		}
		if notify && gateway != nil {
			for _, act := range rec.SuggestedActions {
				if act.Kind == "inspect_diagnostics" {
					now := time.Now().UTC()
					prop := approval.ActionProposal{
						ProposalID:     fmt.Sprintf("prop-%s-%s", rep.IncidentID, act.ActionID),
						IncidentID:     rep.IncidentID,
						ActionKind:     act.Kind,
						TargetProcess:  sig.Process,
						Summary:        act.Title,
						ExpectedImpact: act.ExpectedImpact,
						PossibleRisks:  act.Risks,
						ReadOnly:       act.ReadOnlySafe,
						CreatedAt:      now,
						ExpiresAt:      now.Add(approvalTTL),
					}
					if propErr := gateway.Propose(ctx, prop); propErr != nil {
						logger.Warn("approval proposal warning", "incident_id", rep.IncidentID, "error", propErr)
					}
					break
				}
			}
		}
		loggedSummary := rec.WhatHappened
		if redactor != nil {
			loggedSummary = redactor.RedactText(loggedSummary)
		}
		logger.Info("investigation and recommendation completed",
			"service", serviceName,
			"incident_id", rep.IncidentID,
			"recommendation_id", rec.ID,
			"alert_id", al.ID,
			"alert_notified", notify,
			"pid", sig.Process.PID,
			"app_key", sig.Process.AppKey,
			"leak_verdict", assess.Verdict,
			"what_happened", loggedSummary,
			"suggested_actions", len(rec.SuggestedActions),
		)
		if notify && aiDispatcher != nil {
			aiDispatcher.Enqueue(rep.IncidentID, rec)
		}
	}
}

func logDetectionSignals(logger *slog.Logger, serviceName string, sigs []detection.Signal) {
	for _, sig := range sigs {
		logger.Warn("memory detection signal",
			"service", serviceName,
			"pid", sig.Process.PID,
			"app_key", sig.Process.AppKey,
			"metric_kind", sig.MetricKind,
			"classification", sig.Classification,
			"recovered", sig.Recovered,
			"current_bytes", sig.CurrentBytes,
			"moving_avg_bytes", sig.MovingAvgBytes,
			"ewma_bytes", sig.EWMABytes,
			"growth_bytes_per_min", sig.GrowthBytesPerMin,
			"consecutive_hits", sig.ConsecutiveHits,
			"confidence", sig.Confidence,
		)
	}
}

func logSnapshot(logger *slog.Logger, cfg config.Config, serviceName string, snap metrics.MetricSnapshot) {
	logger.Info("snapshot collected",
		"service", serviceName,
		"platform", snap.System.Platform,
		"total_ram_bytes", snap.System.Memory.TotalRAMBytes,
		"used_ram_bytes", snap.System.Memory.UsedRAMBytes,
		"available_ram_bytes", snap.System.Memory.AvailableRAMBytes,
		"swap_used_bytes", snap.System.Memory.SwapUsedBytes,
		"cpu_percent", snap.System.CPUUsagePercent,
		"disk_used_percent", snap.System.DiskUsagePercent,
		"collect_duration_ms", snap.CollectDuration.Milliseconds(),
		"process_count", len(snap.Processes),
		"self_mem_bytes", snap.Self.MemoryBytes,
		"goroutines", snap.Self.Goroutines,
	)
	checkSelfBudget(logger, cfg.Observability, snap.Self)
}

func checkSelfBudget(logger *slog.Logger, obs config.ObservabilityConfig, sm metrics.SelfMetrics) {
	if !obs.SelfMetricsEnabled {
		return
	}
	maxBytes := uint64(obs.MaxSelfMemoryMB) * 1024 * 1024
	if maxBytes > 0 && sm.MemoryBytes > maxBytes {
		logger.Warn("memguard memory overhead exceeds configured budget",
			"memory_bytes", sm.MemoryBytes,
			"budget_bytes", maxBytes,
		)
	}
	if obs.MaxSelfCPUPercent > 0 && sm.CPUPercent > obs.MaxSelfCPUPercent {
		logger.Warn("memguard cpu overhead exceeds configured budget",
			"cpu_percent", sm.CPUPercent,
			"budget_percent", obs.MaxSelfCPUPercent,
		)
	}
}

// DefaultShutdownWait bounds test and runtime waits.
const DefaultShutdownWait = 5 * time.Second

type historyRetentionResetter struct {
	store    storage.RetentionManager
	mu       *sync.Mutex
	onReset  func()
	resetGen atomic.Uint64
}

func (r *historyRetentionResetter) Gen() uint64 {
	return r.resetGen.Load()
}

func (r *historyRetentionResetter) PruneOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.store.PruneOlderThan(ctx, cutoff)
}

func (r *historyRetentionResetter) DatabaseSizeBytes(ctx context.Context) (int64, error) {
	return r.store.DatabaseSizeBytes(ctx)
}

func (r *historyRetentionResetter) DeleteAllHistory(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.store.DeleteAllHistory(ctx); err != nil {
		return err
	}
	r.resetGen.Add(1)
	if r.onReset != nil {
		r.onReset()
	}
	return nil
}

type aiAdvisoryJob struct {
	incidentID string
	rec        recommendation.Recommendation
}

type aiAdvisoryDispatcher struct {
	ctx       context.Context
	client    privacy.AIExplanationClient
	logger    *slog.Logger
	svc       string
	queue     chan aiAdvisoryJob
	stopCh    chan struct{}
	doneCh    chan struct{}
	closeOnce sync.Once
	dropped   atomic.Int64
}

func newAIAdvisoryDispatcher(ctx context.Context, client privacy.AIExplanationClient, logger *slog.Logger, svc string) *aiAdvisoryDispatcher {
	d := &aiAdvisoryDispatcher{
		ctx:    ctx,
		client: client,
		logger: logger,
		svc:    svc,
		queue:  make(chan aiAdvisoryJob, 16),
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	go d.run()
	return d
}

func (d *aiAdvisoryDispatcher) run() {
	defer close(d.doneCh)
	defer func() {
		if r := recover(); r != nil {
			d.logger.Error("cloud AI advisory worker recovered from panic", "panic", fmt.Sprint(r))
		}
	}()
	for {
		select {
		case <-d.stopCh:
			return
		case job := <-d.queue:
			advisory, err := d.client.Explain(d.ctx, job.rec)
			if err != nil {
				if d.ctx.Err() == nil {
					d.logger.Warn("cloud AI advisory warning", "incident_id", job.incidentID, "error", err)
				}
				continue
			}
			d.logger.Info("ai_advisory_explanation",
				"service", d.svc,
				"incident_id", job.incidentID,
				"recommendation_id", job.rec.ID,
				"advisory_only", true,
				"untrusted_ai_output", true,
				"advisory", advisory,
			)
		}
	}
}

func (d *aiAdvisoryDispatcher) Enqueue(incidentID string, rec recommendation.Recommendation) {
	select {
	case <-d.stopCh:
		return
	default:
	}
	select {
	case d.queue <- aiAdvisoryJob{incidentID: incidentID, rec: rec}:
	default:
		total := d.dropped.Add(1)
		d.logger.Warn("cloud AI advisory queue full; dropping advisory request", "incident_id", incidentID, "total_dropped", total)
	}
}

func (d *aiAdvisoryDispatcher) Close(ctx context.Context) {
	d.closeOnce.Do(func() {
		close(d.stopCh)
	})
	if ctx == nil {
		<-d.doneCh
		return
	}
	select {
	case <-d.doneCh:
	case <-ctx.Done():
		d.logger.Warn("cloud AI advisory dispatcher shutdown timed out")
	}
}

func writeTokenFileAtomically(tokenPath, token string) error {
	if info, err := os.Lstat(tokenPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("refusing to overwrite symlink token file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(tokenPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".api.token.*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := io.WriteString(tmp, token+"\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, tokenPath); err != nil {
		return err
	}
	cleanup = false
	_ = fssec.RestrictOwnerOnly(tokenPath)
	return nil
}

func removeTokenFileIfMatches(tokenPath, expectedToken string) {
	data, err := os.ReadFile(tokenPath)
	if err != nil {
		return
	}
	if strings.TrimSpace(string(data)) == expectedToken {
		_ = os.Remove(tokenPath)
	}
}

func newRunID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("run-%d", time.Now().UTC().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
