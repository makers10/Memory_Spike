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
	ErrRedactorRequired       = errors.New("strict redactor is required before external AI calls")
)

var (
	winUserPathWithDirRe = regexp.MustCompile(`(?i)([A-Za-z]:(?:\\\\|\\)Users(?:\\\\|\\))([^\\/:*?"<>|\r\n\s]+(?:[\s\p{Z}]+[^\s\\/:*?"<>|\r\n]+){0,4})(\\\\|\\)`)
	winUserPathRe        = regexp.MustCompile(`(?i)([A-Za-z]:(?:\\\\|\\)Users(?:\\\\|\\))([^\\\s"']+(?:[\s\p{Z}]+[^\s\\/:*?"<>|\r\n"']+){0,3})`)
	winUserPathURLEncRe  = regexp.MustCompile(`(?i)([A-Za-z]:%5CUsers%5C)([^%/\\"\r\n']+)`)
	posixUserPathDirRe   = regexp.MustCompile(`(/(?:home|Users)/)([^/\s"']+(?:[\s\p{Z}]+[^\s/"']+){0,4})/`)
	posixUserPathRe      = regexp.MustCompile(`(/(?:home|Users)/)([^/\s"']+)`)
	posixUserPathEncRe   = regexp.MustCompile(`(?i)(%2F(?:home|Users)%2F)([^%/\\"\r\n']+)`)
	urlCredRe            = regexp.MustCompile(`(?i)([a-z][a-z0-9+.\-]*://)([^:@/\s"']*):([^@/\s"']+)@`)
	authHeaderRe         = regexp.MustCompile(`(?i)((?:Bearer|Basic)[\s\p{Z}]+)[A-Za-z0-9._\-+/=]+`)
	pemPrivateKeyRe      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	rawJWTRe             = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	rawAWSKeyRe          = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	rawGitHubTokenRe     = regexp.MustCompile(`\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)
	rawSKTokenRe         = regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{16,}\b`)
	secretQuotedRe       = regexp.MustCompile(`(?i)((?:--)?["']?(?:password|passwd|pwd|secret|token|api[-_]?key|apikey|client[-_]?secret|access[-_]?token|refresh[-_]?token|private[-_]?key|aws[-_]?secret[-_]?access[-_]?key|auth[-_]?token|session[-_]?id)["']?[\s\p{Z}]*[=:][\s\p{Z}]*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`)
	secretParamRe        = regexp.MustCompile(`(?i)((?:--)?["']?(?:password|passwd|pwd|secret|token|api[-_]?key|apikey|client[-_]?secret|access[-_]?token|refresh[-_]?token|private[-_]?key|aws[-_]?secret[-_]?access[-_]?key|auth[-_]?token|session[-_]?id)["']?[\s\p{Z}]*[=:][\s\p{Z}]*)([^\s"',;}\]]+)`)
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
	out := winUserPathWithDirRe.ReplaceAllString(path, `${1}<REDACTED>${3}`)
	out = winUserPathRe.ReplaceAllString(out, `${1}<REDACTED>`)
	out = winUserPathURLEncRe.ReplaceAllString(out, `${1}<REDACTED>`)
	out = posixUserPathDirRe.ReplaceAllString(out, `${1}<REDACTED>/`)
	out = posixUserPathRe.ReplaceAllString(out, `${1}<REDACTED>`)
	out = posixUserPathEncRe.ReplaceAllString(out, `${1}<REDACTED>`)
	return out
}

// RedactText strips embedded user paths, URI credentials, auth headers, private keys,
// raw API/JWT tokens, and secret key-value patterns (including JSON-quoted and CLI flags).
func (r *StrictRedactor) RedactText(input string) string {
	if input == "" {
		return ""
	}
	out := r.RedactPath(input)
	out = pemPrivateKeyRe.ReplaceAllString(out, "<REDACTED_PRIVATE_KEY>")
	out = urlCredRe.ReplaceAllString(out, `${1}<REDACTED>:<REDACTED>@`)
	out = authHeaderRe.ReplaceAllString(out, `${1}<REDACTED>`)
	out = secretQuotedRe.ReplaceAllString(out, `${1}"<REDACTED>"`)
	out = secretParamRe.ReplaceAllString(out, `${1}<REDACTED>`)
	out = rawJWTRe.ReplaceAllString(out, "<REDACTED_JWT>")
	out = rawAWSKeyRe.ReplaceAllString(out, "<REDACTED_AWS_KEY>")
	out = rawGitHubTokenRe.ReplaceAllString(out, "<REDACTED_GITHUB_TOKEN>")
	out = rawSKTokenRe.ReplaceAllString(out, "<REDACTED_API_KEY>")
	return out
}

// RedactRecommendation returns a sanitized copy of rec safe for external advisory explanation.
func (r *StrictRedactor) RedactRecommendation(rec recommendation.Recommendation) recommendation.Recommendation {
	out := rec
	out.ID = r.RedactText(rec.ID)
	out.IncidentID = r.RedactText(rec.IncidentID)
	out.ProcessInvolved.Name = r.RedactText(rec.ProcessInvolved.Name)
	out.ProcessInvolved.AppKey = r.RedactText(rec.ProcessInvolved.AppKey)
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
		a.ActionID = r.RedactText(a.ActionID)
		a.Kind = r.RedactText(a.Kind)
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
	if g.redactor == nil {
		return "", ErrRedactorRequired
	}
	// Always force username/path redaction for outbound external AI requests.
	outbound := &StrictRedactor{redactUsernames: true}
	sanitized := outbound.RedactRecommendation(g.redactor.RedactRecommendation(rec))
	return g.inner.Explain(ctx, sanitized)
}
