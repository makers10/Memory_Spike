package privacy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/memory-spike/memguard/internal/recommendation"
)

const (
	defaultAIModel       = "gpt-4o-mini"
	defaultAITimeout     = 15 * time.Second
	maxAIResponseBytes   = 128 * 1024
	maxAIOutputChars     = 4096
	advisorySystemPrompt = "You are an advisory diagnostic assistant for MemGuard. Summarize the redacted memory incident concisely in plain text. State uncertainties explicitly. NEVER output shell commands, scripts, or instructions to bypass user approval."
)

// HTTPClientOptions configures the optional OpenAI-compatible HTTP explanation client.
type HTTPClientOptions struct {
	Endpoint   string
	Model      string
	APIKeyEnv  string
	Timeout    time.Duration
	HTTPClient *http.Client
}

// HTTPExplanationClient implements AIExplanationClient over an OpenAI-compatible chat completions API.
// Intended to be wrapped inside GuardedAIClient so local_only enforcement and redaction always run first.
type HTTPExplanationClient struct {
	endpoint  string
	model     string
	apiKeyEnv string
	timeout   time.Duration
	client    *http.Client
}

// NewHTTPExplanationClient validates options and constructs a hardened HTTPExplanationClient.
func NewHTTPExplanationClient(opts HTTPClientOptions) (*HTTPExplanationClient, error) {
	endpoint := strings.TrimSpace(opts.Endpoint)
	if endpoint == "" {
		return nil, errors.New("cloud AI endpoint cannot be empty")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return nil, errors.New("cloud AI endpoint must be a valid URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		// Remote and local TLS endpoints are permitted.
	case "http":
		if !isLoopbackHostname(u.Hostname()) {
			return nil, errors.New("cloud AI endpoint requires https for non-loopback hosts")
		}
	default:
		return nil, fmt.Errorf("unsupported cloud AI endpoint scheme %q", u.Scheme)
	}

	model := strings.TrimSpace(opts.Model)
	if model == "" {
		model = defaultAIModel
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultAITimeout
	}

	var clientCopy http.Client
	if opts.HTTPClient != nil {
		clientCopy = *opts.HTTPClient
	}
	if clientCopy.Timeout <= 0 {
		clientCopy.Timeout = timeout
	}
	// Never follow redirects automatically so Authorization headers cannot be forwarded cross-origin.
	clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return &HTTPExplanationClient{
		endpoint:  u.String(),
		model:     model,
		apiKeyEnv: strings.TrimSpace(opts.APIKeyEnv),
		timeout:   timeout,
		client:    &clientCopy,
	}, nil
}

type chatCompletionRequest struct {
	Model       string        `json:"model"`
	Temperature float64       `json:"temperature"`
	MaxTokens   int           `json:"max_tokens"`
	Messages    []chatMessage `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatCompletionResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type redactedPromptPayload struct {
	IncidentID           string   `json:"incident_id"`
	WhatHappened         string   `json:"what_happened"`
	ProcessName          string   `json:"process_name"`
	AppKey               string   `json:"app_key"`
	PID                  int32    `json:"pid"`
	MemoryConsumed       string   `json:"memory_consumed"`
	BaselineComparison   string   `json:"baseline_comparison"`
	WhyConsideredUnusual string   `json:"why_considered_unusual"`
	LeakVerdict          string   `json:"leak_verdict"`
	SupportingEvidence   []string `json:"supporting_evidence,omitempty"`
	WhatIsUncertain      []string `json:"what_is_uncertain,omitempty"`
	ExpectedImpactRisk   string   `json:"expected_impact_and_risk"`
}

// Explain sends an already-redacted recommendation to the configured chat-completions endpoint
// and returns sanitized plain-text advisory guidance.
func (c *HTTPExplanationClient) Explain(ctx context.Context, redactedRec recommendation.Recommendation) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	promptData := redactedPromptPayload{
		IncidentID:           redactedRec.IncidentID,
		WhatHappened:         redactedRec.WhatHappened,
		ProcessName:          redactedRec.ProcessInvolved.Name,
		AppKey:               redactedRec.ProcessInvolved.AppKey,
		PID:                  redactedRec.ProcessInvolved.PID,
		MemoryConsumed:       redactedRec.MemoryConsumed,
		BaselineComparison:   redactedRec.BaselineComparison,
		WhyConsideredUnusual: redactedRec.WhyConsideredUnusual,
		LeakVerdict:          string(redactedRec.LeakVerdict),
		SupportingEvidence:   redactedRec.SupportingEvidence,
		WhatIsUncertain:      redactedRec.WhatIsUncertain,
		ExpectedImpactRisk:   redactedRec.ExpectedImpactAndRisk,
	}
	userJSON, err := json.Marshal(promptData)
	if err != nil {
		return "", fmt.Errorf("marshal redacted recommendation: %w", err)
	}

	reqBody := chatCompletionRequest{
		Model:       c.model,
		Temperature: 0.2,
		MaxTokens:   512,
		Messages: []chatMessage{
			{Role: "system", Content: advisorySystemPrompt},
			{Role: "user", Content: "Provide a concise advisory summary for this redacted MemGuard finding:\n" + string(userJSON)},
		},
	}
	payloadBytes, err := json.Marshal(reqBody)
	if err != nil {
		return "", fmt.Errorf("marshal AI request: %w", err)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.endpoint, bytes.NewReader(payloadBytes))
	if err != nil {
		return "", fmt.Errorf("create AI request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.apiKeyEnv != "" {
		if token := strings.TrimSpace(os.Getenv(c.apiKeyEnv)); token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("cloud AI request failed: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxAIResponseBytes+1))
	if err != nil {
		return "", fmt.Errorf("read cloud AI response: %w", err)
	}
	if len(bodyBytes) > maxAIResponseBytes {
		return "", fmt.Errorf("cloud AI response exceeded %d bytes limit", maxAIResponseBytes)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("cloud AI endpoint returned HTTP %d", resp.StatusCode)
	}

	var parsed chatCompletionResponse
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		return "", fmt.Errorf("decode cloud AI response: %w", err)
	}
	if parsed.Error != nil && strings.TrimSpace(parsed.Error.Message) != "" {
		return "", fmt.Errorf("cloud AI API error: %s", sanitizeAdvisoryText(parsed.Error.Message, 256))
	}
	if len(parsed.Choices) == 0 {
		return "", errors.New("cloud AI response contained no choices")
	}
	cleaned := sanitizeAdvisoryText(parsed.Choices[0].Message.Content, maxAIOutputChars)
	if cleaned == "" {
		return "", errors.New("cloud AI response contained empty explanation")
	}
	return cleaned, nil
}

func sanitizeAdvisoryText(raw string, maxChars int) string {
	var b strings.Builder
	b.Grow(len(raw))
	count := 0
	for _, r := range raw {
		if !utf8.ValidRune(r) || r == utf8.RuneError {
			continue
		}
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7F {
			continue
		}
		b.WriteRune(r)
		count++
		if maxChars > 0 && count >= maxChars {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func isLoopbackHostname(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
