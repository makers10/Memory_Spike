package privacy_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/privacy"
	"github.com/memory-spike/memguard/internal/recommendation"
)

type spyAIClient struct {
	called bool
	last   recommendation.Recommendation
}

func (s *spyAIClient) Explain(_ context.Context, rec recommendation.Recommendation) (string, error) {
	s.called = true
	s.last = rec
	return "advisory explanation only", nil
}

func TestPrivacyPolicyBlocksExternalAIInLocalOnlyMode(t *testing.T) {
	cfg := config.DefaultConfig().Privacy // LocalOnly=true
	pol := privacy.NewPolicy(cfg)
	if !pol.IsLocalOnly() {
		t.Fatalf("expected default policy IsLocalOnly=true")
	}
	if err := pol.AllowExternalAI(); !errors.Is(err, privacy.ErrExternalNetworkBlocked) {
		t.Fatalf("expected ErrExternalNetworkBlocked, got %v", err)
	}

	spy := &spyAIClient{}
	guarded := privacy.NewGuardedAIClient(pol, privacy.NewStrictRedactor(cfg), spy)
	if _, err := guarded.Explain(context.Background(), recommendation.Recommendation{WhatHappened: "spike"}); !errors.Is(err, privacy.ErrExternalNetworkBlocked) {
		t.Fatalf("expected external AI call blocked, got %v", err)
	}
	if spy.called {
		t.Fatalf("underlying external AI client must never be called in local_only mode")
	}
}

func TestStrictRedactorScrubsPathsAndTokensBeforeOptInAI(t *testing.T) {
	cfg := config.DefaultConfig().Privacy
	cfg.LocalOnly = false
	cfg.CloudAIEnabled = true
	cfg.CloudAIProvider = "local-llm"

	pol := privacy.NewPolicy(cfg)
	red := privacy.NewStrictRedactor(cfg)
	spy := &spyAIClient{}
	guarded := privacy.NewGuardedAIClient(pol, red, spy)

	rec := recommendation.Recommendation{
		WhatHappened: `Worker C:\Users\alice\app.exe and /home/bob/svc leaked token=supersecret123`,
		SupportingEvidence: []string{
			"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
		},
	}
	out, err := guarded.Explain(context.Background(), rec)
	if err != nil || out == "" || !spy.called {
		t.Fatalf("expected guarded opt-in explain to succeed, out=%q err=%v called=%v", out, err, spy.called)
	}
	if strings.Contains(spy.last.WhatHappened, "alice") ||
		strings.Contains(spy.last.WhatHappened, "bob") ||
		strings.Contains(spy.last.WhatHappened, "supersecret123") {
		t.Fatalf("expected usernames and secret token redacted, got %q", spy.last.WhatHappened)
	}
	if strings.Contains(spy.last.SupportingEvidence[0], "eyJhbGciOi") {
		t.Fatalf("expected bearer token redacted, got %q", spy.last.SupportingEvidence[0])
	}
}

func TestStrictRedactorScrubsQuotedSecretsURLCredentialsAndSpacedPaths(t *testing.T) {
	cfg := config.DefaultConfig().Privacy
	cfg.RedactUsernames = true
	red := privacy.NewStrictRedactor(cfg)

	raw := `App C:\Users\John Doe\bin\app.exe called https://admin:s3cr3tPass@db.internal/v1 with password="my secret pass" api_key: 'sk-live-999' client_secret=cs_12345`
	got := red.RedactText(raw)
	for _, leaked := range []string{"John", "Doe", "admin", "s3cr3tPass", "my secret pass", "sk-live-999", "cs_12345"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("expected %q to be redacted, got %q", leaked, got)
		}
	}
	if !strings.Contains(got, `C:\Users\<REDACTED>\bin\app.exe`) {
		t.Fatalf("expected spaced Windows path redacted cleanly, got %q", got)
	}
}
