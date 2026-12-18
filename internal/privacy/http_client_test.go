package privacy_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/analyzer"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/privacy"
	"github.com/memory-spike/memguard/internal/recommendation"
)

func sampleSensitiveRecommendation() recommendation.Recommendation {
	return recommendation.Recommendation{
		ID:           "rec-http-1",
		IncidentID:   "inc-http-1",
		CreatedAt:    time.Now().UTC(),
		WhatHappened: `Process opened C:\Users\alice\secrets.txt with token=supersecret123`,
		ProcessInvolved: metrics.ProcessIdentity{
			PID:    4321,
			Name:   "worker.exe",
			AppKey: "worker.exe",
		},
		MemoryConsumed:        "750.0 MiB Working Set",
		BaselineComparison:    "Above baseline p95 for /home/bob/data",
		WhyConsideredUnusual:  "Sustained growth across consecutive intervals",
		SupportingEvidence:    []string{"Authorization: Bearer mysecrettoken", "Growth +2 MiB/s"},
		WhatIsUncertain:       []string{"Allocator retention cannot be isolated from OS metrics alone"},
		ExpectedImpactAndRisk: "Inspecting diagnostics is read-only",
		LeakVerdict:           analyzer.VerdictPossibleLeak,
	}
}

func TestNewHTTPExplanationClientEndpointValidation(t *testing.T) {
	cases := []struct {
		name     string
		endpoint string
		wantErr  bool
	}{
		{name: "empty", endpoint: "", wantErr: true},
		{name: "invalid url", endpoint: "://bad-url", wantErr: true},
		{name: "ftp scheme", endpoint: "ftp://api.example.com/v1/chat/completions", wantErr: true},
		{name: "remote http rejected", endpoint: "http://api.example.com/v1/chat/completions", wantErr: true},
		{name: "remote https allowed", endpoint: "https://api.example.com/v1/chat/completions", wantErr: false},
		{name: "loopback http ipv4 allowed", endpoint: "http://127.0.0.1:8080/v1/chat/completions", wantErr: false},
		{name: "loopback http localhost allowed", endpoint: "http://localhost:11434/v1/chat/completions", wantErr: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := privacy.NewHTTPExplanationClient(privacy.HTTPClientOptions{
				Endpoint: tc.endpoint,
			})
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for endpoint %q", tc.endpoint)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for endpoint %q: %v", tc.endpoint, err)
			}
		})
	}
}

func TestGuardedHTTPClientBlocksLocalOnlyWithoutNetworkIO(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	httpClient, err := privacy.NewHTTPExplanationClient(privacy.HTTPClientOptions{
		Endpoint: srv.URL + "/v1/chat/completions",
	})
	if err != nil {
		t.Fatalf("NewHTTPExplanationClient failed: %v", err)
	}

	cfg := config.DefaultConfig().Privacy
	guarded := privacy.NewGuardedAIClient(privacy.NewPolicy(cfg), privacy.NewStrictRedactor(cfg), httpClient)

	_, err = guarded.Explain(context.Background(), sampleSensitiveRecommendation())
	if !errors.Is(err, privacy.ErrExternalNetworkBlocked) {
		t.Fatalf("expected ErrExternalNetworkBlocked, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests while local_only=true, got %d", hits.Load())
	}
}

func TestGuardedHTTPClientRedactsSendsAuthAndSanitizesResponse(t *testing.T) {
	const envVar = "MEMGUARD_TEST_AI_KEY"
	t.Setenv(envVar, "test-bearer-key-xyz")

	var capturedAuth string
	var capturedBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		capturedBody = string(raw)

		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"Worker memory grew\u0000 steadily.\nInspect heap metrics."}}]}`)
	}))
	defer srv.Close()

	httpClient, err := privacy.NewHTTPExplanationClient(privacy.HTTPClientOptions{
		Endpoint:  srv.URL + "/v1/chat/completions",
		Model:     "test-model",
		APIKeyEnv: envVar,
		Timeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPExplanationClient failed: %v", err)
	}

	cfg := config.PrivacyConfig{
		LocalOnly:       false,
		RedactUsernames: true,
		CloudAIEnabled:  true,
		CloudAIProvider: "openai",
	}
	guarded := privacy.NewGuardedAIClient(privacy.NewPolicy(cfg), privacy.NewStrictRedactor(cfg), httpClient)

	got, err := guarded.Explain(context.Background(), sampleSensitiveRecommendation())
	if err != nil {
		t.Fatalf("Explain failed: %v", err)
	}
	if capturedAuth != "Bearer test-bearer-key-xyz" {
		t.Fatalf("unexpected Authorization header: %q", capturedAuth)
	}
	for _, forbidden := range []string{"alice", "bob", "supersecret123", "mysecrettoken"} {
		if strings.Contains(capturedBody, forbidden) {
			t.Fatalf("sensitive string %q leaked in AI request body: %s", forbidden, capturedBody)
		}
	}
	if !strings.Contains(capturedBody, `"model":"test-model"`) {
		t.Fatalf("expected model test-model in request payload, got %s", capturedBody)
	}
	if strings.ContainsRune(got, '\x00') {
		t.Fatalf("expected control chars stripped from advisory output, got %q", got)
	}
	if got != "Worker memory grew steadily.\nInspect heap metrics." {
		t.Fatalf("unexpected cleaned advisory output: %q", got)
	}
}

func TestHTTPExplanationClientRejectsRedirectsAndErrors(t *testing.T) {
	t.Setenv("MEMGUARD_TEST_REDIRECT_KEY", "secret-token")

	var redirected atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redir.Close()

	client, err := privacy.NewHTTPExplanationClient(privacy.HTTPClientOptions{
		Endpoint:  redir.URL + "/v1/chat/completions",
		APIKeyEnv: "MEMGUARD_TEST_REDIRECT_KEY",
	})
	if err != nil {
		t.Fatalf("NewHTTPExplanationClient failed: %v", err)
	}

	_, err = client.Explain(context.Background(), sampleSensitiveRecommendation())
	if err == nil {
		t.Fatalf("expected HTTP 302 redirect to fail without forwarding")
	}
	if redirected.Load() {
		t.Fatalf("redirect target must never be contacted")
	}

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, `{"error":{"message":"upstream down"}}`)
	}))
	defer errSrv.Close()

	errClient, err := privacy.NewHTTPExplanationClient(privacy.HTTPClientOptions{
		Endpoint: errSrv.URL,
	})
	if err != nil {
		t.Fatalf("NewHTTPExplanationClient failed: %v", err)
	}
	if _, err := errClient.Explain(context.Background(), sampleSensitiveRecommendation()); err == nil {
		t.Fatalf("expected non-200 HTTP response to return error")
	}

	emptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{}})
	}))
	defer emptySrv.Close()

	emptyClient, err := privacy.NewHTTPExplanationClient(privacy.HTTPClientOptions{
		Endpoint: emptySrv.URL,
	})
	if err != nil {
		t.Fatalf("NewHTTPExplanationClient failed: %v", err)
	}
	if _, err := emptyClient.Explain(context.Background(), sampleSensitiveRecommendation()); err == nil {
		t.Fatalf("expected empty choices to return error")
	}
}

func TestHTTPExplanationClientSizeCapsAndOutputBounds(t *testing.T) {
	// 1. Oversized (>128 KiB) response body must be rejected safely.
	oversizedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"`+strings.Repeat("x", 140*1024)+`"}}]}`)
	}))
	defer oversizedSrv.Close()

	client, err := privacy.NewHTTPExplanationClient(privacy.HTTPClientOptions{Endpoint: oversizedSrv.URL})
	if err != nil {
		t.Fatalf("NewHTTPExplanationClient: %v", err)
	}
	if _, err := client.Explain(context.Background(), sampleSensitiveRecommendation()); err == nil {
		t.Fatalf("expected error on response > 128 KiB")
	}

	// 2. Large valid JSON within 128 KiB caps advisory output at 4096 chars.
	largeTextSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"`+strings.Repeat("A", 6000)+`"}}]}`)
	}))
	defer largeTextSrv.Close()

	capClient, err := privacy.NewHTTPExplanationClient(privacy.HTTPClientOptions{Endpoint: largeTextSrv.URL})
	if err != nil {
		t.Fatalf("NewHTTPExplanationClient: %v", err)
	}
	out, err := capClient.Explain(context.Background(), sampleSensitiveRecommendation())
	if err != nil {
		t.Fatalf("Explain failed: %v", err)
	}
	if len([]rune(out)) != 4096 {
		t.Fatalf("expected output capped at 4096 runes, got %d", len([]rune(out)))
	}

	// 3. Verify GuardedAIClient never mutates SuggestedActions on the caller's Recommendation.
	rec := sampleSensitiveRecommendation()
	origActions := len(rec.SuggestedActions)
	cfg := config.PrivacyConfig{LocalOnly: false, RedactUsernames: true, CloudAIEnabled: true, CloudAIProvider: "openai"}
	guarded := privacy.NewGuardedAIClient(privacy.NewPolicy(cfg), privacy.NewStrictRedactor(cfg), capClient)
	if _, err := guarded.Explain(context.Background(), rec); err != nil {
		t.Fatalf("Guarded Explain failed: %v", err)
	}
	if len(rec.SuggestedActions) != origActions {
		t.Fatalf("AI explain must never modify SuggestedActions")
	}
}
