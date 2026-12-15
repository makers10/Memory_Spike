package audit_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/audit"
)

func TestFileLoggerAppendOnlyIntegrityAndQuery(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	fl, err := audit.NewFileLogger(logPath)
	if err != nil {
		t.Fatalf("NewFileLogger: %v", err)
	}

	ctx := context.Background()
	t0 := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)

	if err := fl.Record(ctx, audit.Record{
		Timestamp:  t0,
		Type:       audit.EventProposalCreated,
		Actor:      "memguard",
		IncidentID: "inc-1",
		ProposalID: "prop-1",
		Summary:    "proposed inspect_diagnostics",
	}); err != nil {
		t.Fatalf("Record 1: %v", err)
	}
	if err := fl.Record(ctx, audit.Record{
		Timestamp:  t0.Add(time.Minute),
		Type:       audit.EventActionApproved,
		Actor:      "operator",
		IncidentID: "inc-1",
		ProposalID: "prop-1",
		Summary:    "operator approved inspect_diagnostics",
	}); err != nil {
		t.Fatalf("Record 2: %v", err)
	}

	// Reopen logger to verify chain continuation across restarts.
	fl2, err := audit.NewFileLogger(logPath)
	if err != nil {
		t.Fatalf("reopen FileLogger: %v", err)
	}
	if err := fl2.Record(ctx, audit.Record{
		Timestamp:  t0.Add(2 * time.Minute),
		Type:       audit.EventActionExecuted,
		Actor:      "operator",
		IncidentID: "inc-1",
		ProposalID: "prop-1",
		Summary:    "executed read-only diagnostic",
	}); err != nil {
		t.Fatalf("Record 3: %v", err)
	}

	if err := fl2.VerifyIntegrity(ctx); err != nil {
		t.Fatalf("VerifyIntegrity failed: %v", err)
	}

	recs, err := fl2.Query(ctx, t0.Add(30*time.Second), 10)
	if err != nil || len(recs) != 2 {
		t.Fatalf("expected 2 records since t0+30s, got %d err=%v", len(recs), err)
	}

	// Tampering with the log must fail VerifyIntegrity.
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	tampered := strings.Replace(string(raw), "operator approved", "tampered approved", 1)
	if err := os.WriteFile(logPath, []byte(tampered), 0o600); err != nil {
		t.Fatalf("WriteFile tampered: %v", err)
	}
	if err := fl2.VerifyIntegrity(ctx); err == nil {
		t.Fatalf("expected VerifyIntegrity to detect tampered audit log")
	}
}
