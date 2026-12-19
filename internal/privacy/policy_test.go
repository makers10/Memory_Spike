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

func TestStrictRedactorExpandedPatternsAndFailClosed(t *testing.T) {
	cfg := config.DefaultConfig().Privacy
	cfg.LocalOnly = false
	cfg.CloudAIEnabled = true
	cfg.CloudAIProvider = "openai"
	cfg.RedactUsernames = false // even when false, outbound GuardedAIClient must redact
	cfg.CollectSensitivePaths = true

	red := privacy.NewStrictRedactor(config.PrivacyConfig{RedactUsernames: true})
	samples := []struct {
		raw    string
		secret []string
	}{
		{
			raw:    `{"api_key":"sk-proj-1234567890abcdef1234","password":"with \"escaped\" quote"}`,
			secret: []string{"sk-proj-1234567890abcdef1234", "escaped"},
		},
		{
			raw:    `postgres://dbuser:dbpass99@db.local:5432/prod redis://:rpass@cache:6379/0`,
			secret: []string{"dbuser", "dbpass99", "rpass"},
		},
		{
			raw:    `Authorization: Basic dXNlcjpzZWNyZXQ=`,
			secret: []string{"dXNlcjpzZWNyZXQ="},
		},
		{
			raw:    `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig1234`,
			secret: []string{"eyJzdWIiOiIxMjM0NTY3ODkwIn0"},
		},
		{
			raw:    `aws=AKIAIOSFODNN7EXAMPLE gh=ghp_1234567890abcdefghij123456`,
			secret: []string{"AKIAIOSFODNN7EXAMPLE", "ghp_1234567890abcdefghij123456"},
		},
		{
			raw:    `--access-token=cliSecretVal`,
			secret: []string{"cliSecretVal"},
		},
		{
			raw:    `path="C:\\Users\\Jane Smith Jr\\secret.txt" enc=C:%5CUsers%5CBob%5Cfile.log`,
			secret: []string{"Jane", "Smith", "Bob"},
		},
		{
			raw:    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecret\n-----END RSA PRIVATE KEY-----",
			secret: []string{"MIIEowIBAAKCAQEAsecret"},
		},
	}

	for _, tc := range samples {
		got := red.RedactText(tc.raw)
		for _, s := range tc.secret {
			if strings.Contains(got, s) {
				t.Fatalf("expected %q redacted from %q, got %q", s, tc.raw, got)
			}
		}
	}

	// GuardedAIClient must fail closed if redactor is nil.
	spy := &spyAIClient{}
	nilRed := privacy.NewGuardedAIClient(privacy.NewPolicy(cfg), nil, spy)
	if _, err := nilRed.Explain(context.Background(), recommendation.Recommendation{}); !errors.Is(err, privacy.ErrRedactorRequired) {
		t.Fatalf("expected ErrRedactorRequired, got %v", err)
	}
	if spy.called {
		t.Fatalf("AI client must not be called without redactor")
	}

	// GuardedAIClient must redact ProcessInvolved fields and force username redaction.
	guarded := privacy.NewGuardedAIClient(privacy.NewPolicy(cfg), privacy.NewStrictRedactor(cfg), spy)
	rec := recommendation.Recommendation{
		ID:         "rec-token=idsecret",
		IncidentID: "inc-token=incsecret",
	}
	rec.ProcessInvolved.Name = `C:\Users\alice\svc.exe`
	rec.ProcessInvolved.AppKey = `/home/charlie/worker`
	if _, err := guarded.Explain(context.Background(), rec); err != nil {
		t.Fatalf("guarded.Explain: %v", err)
	}
	if strings.Contains(spy.last.ID, "idsecret") ||
		strings.Contains(spy.last.IncidentID, "incsecret") ||
		strings.Contains(spy.last.ProcessInvolved.Name, "alice") ||
		strings.Contains(spy.last.ProcessInvolved.AppKey, "charlie") {
		t.Fatalf("expected recommendation identifiers and process fields redacted, got %+v", spy.last)
	}
}

func FuzzStrictRedactor(f *testing.F) {
	seeds := []string{
		`C:\Users\alice\app.exe`,
		`postgres://user:pass@host/db`,
		`{"api_key":"sk-1234567890abcdef1234"}`,
		`Authorization: Bearer tok.tok.tok`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	red := privacy.NewStrictRedactor(config.PrivacyConfig{RedactUsernames: true})
	f.Fuzz(func(t *testing.T, input string) {
		out := red.RedactText(input)
		if input == "" && out != "" {
			t.Fatalf("expected empty output for empty input, got %q", out)
		}
	})
}
