package privacy

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/recommendation"
)

var (
	ErrExternalNetworkBlocked = errors.New("external network calls blocked in privacy local_only mode")
	ErrCloudAIDisabled        = errors.New("cloud AI integration is disabled")
)

var (
	winUserPathWithDirRe = regexp.MustCompile(`(?i)([A-Za-z]:\\Users\\)([^\\/:*?"<>|\r\n\s]+(?: [^\s\\/:*?"<>|\r\n]+){0,2})\\`)
	winUserPathRe        = regexp.MustCompile(`(?i)([A-Za-z]:\\Users\\)([^\\\s"']+)`)
	posixUserPathDirRe   = regexp.MustCompile(`(/(?:home|Users)/)([^/\s"']+(?: [^\s/"']+){0,2})/`)
	posixUserPathRe      = regexp.MustCompile(`(/(?:home|Users)/)([^/\s"']+)`)
	urlCredRe            = regexp.MustCompile(`(?i)(https?://)([^:@/\s"']+):([^@/\s"']+)@`)
	bearerTokenRe        = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]+`)
	secretQuotedRe       = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api_key|apikey|client_secret|access_token|refresh_token|private_key|aws_secret_access_key)\s*([=:])\s*(?:"[^"]*"|'[^']*')`)
	secretParamRe        = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api_key|apikey|client_secret|access_token|refresh_token|private_key|aws_secret_access_key)\s*([=:])\s*([^\s"',;]+)`)
)

// Policy enforces local-only privacy boundaries over network and AI integrations.
type Policy struct {
	cfg config.PrivacyConfig
}

// NewPolicy creates a PolicyEnforcer from PrivacyConfig.
func NewPolicy(cfg config.PrivacyConfig) *Policy {
	return &Policy{cfg: cfg}
}

// IsLocalOnly returns true when MemGuard must operate strictly offline/local-only.
func (p *Policy) IsLocalOnly() bool {
	return p.cfg.LocalOnly
}

// AllowExternalAI succeeds only when LocalOnly is explicitly false and CloudAIEnabled is true.
func (p *Policy) AllowExternalAI() error {
	if p.cfg.LocalOnly {
		return ErrExternalNetworkBlocked
	}
	if !p.cfg.CloudAIEnabled || strings.TrimSpace(p.cfg.CloudAIProvider) == "" {
		return ErrCloudAIDisabled
	}
	return nil
}

// StrictRedactor scrubs user identifiers, sensitive home paths, and secret tokens.
type StrictRedactor struct {
	redactUsernames bool
}

// NewStrictRedactor creates a Redactor from PrivacyConfig.
func NewStrictRedactor(cfg config.PrivacyConfig) *StrictRedactor {
	return &StrictRedactor{redactUsernames: cfg.RedactUsernames || !cfg.CollectSensitivePaths}
}

// RedactPath replaces OS user directory names with <REDACTED>.
func (r *StrictRedactor) RedactPath(path string) string {
	if path == "" || !r.redactUsernames {
		return path
	}
	out := winUserPathWithDirRe.ReplaceAllString(path, `${1}<REDACTED>\`)
	out = winUserPathRe.ReplaceAllString(out, `${1}<REDACTED>`)
	out = posixUserPathDirRe.ReplaceAllString(out, `${1}<REDACTED>/`)
	out = posixUserPathRe.ReplaceAllString(out, `${1}<REDACTED>`)
	return out
}

// RedactText strips embedded user paths, URL credentials, bearer tokens, and secret key-value patterns.
func (r *StrictRedactor) RedactText(input string) string {
	if input == "" {
		return ""
	}
	out := r.RedactPath(input)
	out = urlCredRe.ReplaceAllString(out, `${1}<REDACTED>:<REDACTED>@`)
	out = bearerTokenRe.ReplaceAllString(out, `${1}<REDACTED>`)
	out = secretQuotedRe.ReplaceAllString(out, `${1}${2}"<REDACTED>"`)
	out = secretParamRe.ReplaceAllString(out, `${1}${2}<REDACTED>`)
	return out
}

// RedactRecommendation returns a sanitized copy of rec safe for external advisory explanation.
func (r *StrictRedactor) RedactRecommendation(rec recommendation.Recommendation) recommendation.Recommendation {
	out := rec
	out.WhatHappened = r.RedactText(rec.WhatHappened)
	out.MemoryConsumed = r.RedactText(rec.MemoryConsumed)
	out.BaselineComparison = r.RedactText(rec.BaselineComparison)
	out.WhyConsideredUnusual = r.RedactText(rec.WhyConsideredUnusual)
	out.ExpectedImpactAndRisk = r.RedactText(rec.ExpectedImpactAndRisk)

	out.SupportingEvidence = make([]string, len(rec.SupportingEvidence))
	for i, s := range rec.SupportingEvidence {
		out.SupportingEvidence[i] = r.RedactText(s)
	}
	out.WhatIsUncertain = make([]string, len(rec.WhatIsUncertain))
	for i, s := range rec.WhatIsUncertain {
		out.WhatIsUncertain[i] = r.RedactText(s)
	}
	out.SuggestedActions = make([]recommendation.SuggestedAction, len(rec.SuggestedActions))
	for i, a := range rec.SuggestedActions {
		a.Title = r.RedactText(a.Title)
		a.Description = r.RedactText(a.Description)
		a.ExpectedImpact = r.RedactText(a.ExpectedImpact)
		a.Risks = r.RedactText(a.Risks)
		out.SuggestedActions[i] = a
	}
	return out
}

// GuardedAIClient enforces PolicyEnforcer and Redactor before calling any external AI provider.
type GuardedAIClient struct {
	policy   PolicyEnforcer
	redactor *StrictRedactor
	inner    AIExplanationClient
}

// NewGuardedAIClient wraps an optional AIExplanationClient with strict privacy gating.
func NewGuardedAIClient(policy PolicyEnforcer, redactor *StrictRedactor, inner AIExplanationClient) *GuardedAIClient {
	return &GuardedAIClient{
		policy:   policy,
		redactor: redactor,
		inner:    inner,
	}
}

// Explain checks local-only policy, redacts rec, and returns advisory text without executing actions.
func (g *GuardedAIClient) Explain(ctx context.Context, rec recommendation.Recommendation) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if g.policy == nil {
		return "", ErrExternalNetworkBlocked
	}
	if err := g.policy.AllowExternalAI(); err != nil {
		return "", err
	}
	if g.inner == nil {
		return "", ErrCloudAIDisabled
	}
	sanitized := rec
	if g.redactor != nil {
		sanitized = g.redactor.RedactRecommendation(rec)
	}
	return g.inner.Explain(ctx, sanitized)
}
