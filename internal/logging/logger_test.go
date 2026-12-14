package logging

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/memory-spike/memguard/internal/config"
)

func TestNewLoggerFormatsAndLevels(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(config.LoggingConfig{Level: "warn", Format: "json"}, &buf)
	l.Info("ignored info")
	if buf.Len() != 0 {
		t.Fatalf("expected info log to be suppressed at warn level, got %q", buf.String())
	}

	l.Warn("collector degraded", "fails", 2)
	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("expected valid json log line, got %q: %v", buf.String(), err)
	}
	if parsed["msg"] != "collector degraded" {
		t.Fatalf("unexpected msg field: %v", parsed["msg"])
	}

	var textBuf bytes.Buffer
	textLogger := NewLogger(config.LoggingConfig{Level: "debug", Format: "text"}, &textBuf)
	textLogger.Debug("debug message")
	if !strings.Contains(textBuf.String(), "debug message") {
		t.Fatalf("expected text log output, got %q", textBuf.String())
	}
}
