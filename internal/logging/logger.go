// Package logging constructs privacy-conscious structured slog loggers from config.
package logging

import (
	"io"
	"log/slog"
	"strings"

	"github.com/memory-spike/memguard/internal/config"
)

// NewLogger creates a structured slog.Logger configured according to LoggingConfig.
// If w is nil, io.Discard is used.
func NewLogger(cfg config.LoggingConfig, w io.Writer) *slog.Logger {
	return NewLoggerWithRedactor(cfg, w, nil)
}

// NewLoggerWithRedactor creates a structured slog.Logger that applies redact to all
// string attribute values when redact is non-nil.
func NewLoggerWithRedactor(cfg config.LoggingConfig, w io.Writer, redact func(string) string) *slog.Logger {
	if w == nil {
		w = io.Discard
	}
	opts := &slog.HandlerOptions{
		Level: parseLevel(cfg.Level),
	}
	if redact != nil {
		opts.ReplaceAttr = func(_ []string, a slog.Attr) slog.Attr {
			if a.Value.Kind() == slog.KindString {
				a.Value = slog.StringValue(redact(a.Value.String()))
			}
			return a
		}
	}
	if strings.EqualFold(cfg.Format, "text") {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

func parseLevel(level string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
