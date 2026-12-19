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

func TestFileLoggerRotationPreservesFullHashChainIntegrity(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	fl, err := audit.NewFileLoggerWithOptions(logPath, 400)
	if err != nil {
		t.Fatalf("NewFileLoggerWithOptions: %v", err)
	}

	ctx := context.Background()
	t0 := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)
	for i := 0; i < 8; i++ {
		if err := fl.Record(ctx, audit.Record{
			Timestamp:  t0.Add(time.Duration(i) * time.Second),
			Type:       audit.EventProposalCreated,
			Actor:      "memguard",
			IncidentID: "inc-rot",
			ProposalID: "prop-rot",
			Summary:    "rotation entry with sufficient payload to cross 400-byte limit",
		}); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	// Reopen across rotated segments and continue writing.
	fl2, err := audit.NewFileLoggerWithOptions(logPath, 400)
	if err != nil {
		t.Fatalf("reopen FileLogger: %v", err)
	}
	if err := fl2.Record(ctx, audit.Record{
		Timestamp:  t0.Add(10 * time.Second),
		Type:       audit.EventActionApproved,
		Actor:      "operator",
		IncidentID: "inc-rot",
		ProposalID: "prop-rot",
		Summary:    "post-restart entry",
	}); err != nil {
		t.Fatalf("post-restart Record: %v", err)
	}

	if err := fl2.VerifyIntegrity(ctx); err != nil {
		t.Fatalf("VerifyIntegrity across rotated archives failed: %v", err)
	}

	recs, err := fl2.Query(ctx, time.Time{}, 50)
	if err != nil || len(recs) != 9 {
		t.Fatalf("expected all 9 records across rotated archives + active file, got %d err=%v", len(recs), err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var archiveCount int
	var firstArchive string
	for _, ent := range entries {
		if ent.Name() != "audit.jsonl" && strings.HasPrefix(ent.Name(), "audit.") {
			archiveCount++
			if firstArchive == "" {
				firstArchive = filepath.Join(dir, ent.Name())
			}
		}
	}
	if archiveCount < 2 {
		t.Fatalf("expected >= 2 rotated archive files, got %d", archiveCount)
	}

	// Tampering with an older archive file must also fail VerifyIntegrity.
	raw, err := os.ReadFile(firstArchive)
	if err != nil {
		t.Fatalf("ReadFile archive: %v", err)
	}
	tampered := strings.Replace(string(raw), "rotation entry", "tampered entry", 1)
	if err := os.WriteFile(firstArchive, []byte(tampered), 0o600); err != nil {
		t.Fatalf("WriteFile archive: %v", err)
	}
	if err := fl2.VerifyIntegrity(ctx); err == nil {
		t.Fatalf("expected VerifyIntegrity to catch tampered rotated archive")
	}
}

func TestFileLoggerQueryReturnsMostRecentAndIgnoresNonArchiveSiblingsAndCallerHash(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	// Unrelated sibling file matching prefix/suffix must be ignored.
	if err := os.WriteFile(filepath.Join(dir, "audit.backup.jsonl"), []byte("not json\n"), 0o600); err != nil {
		t.Fatalf("WriteFile sibling: %v", err)
	}

	fl, err := audit.NewFileLoggerWithOptions(logPath, 400)
	if err != nil {
		t.Fatalf("NewFileLoggerWithOptions: %v", err)
	}
	ctx := context.Background()
	t0 := time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)

	// ENT-05: Caller-provided "hash" metadata must not corrupt hash chain.
	for i := 0; i < 12; i++ {
		if err := fl.Record(ctx, audit.Record{
			EventID:   "evt-num-" + string(rune('a'+i)),
			Timestamp: t0.Add(time.Duration(i) * time.Second),
			Type:      audit.EventProposalCreated,
			Actor:     "op",
			Summary:   "recent query payload with enough bytes to trigger rotation",
			Metadata:  map[string]string{"hash": "caller-supplied", "prev_hash": "caller-prev"},
		}); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	if err := fl.VerifyIntegrity(ctx); err != nil {
		t.Fatalf("VerifyIntegrity failed with caller hash metadata & sibling file: %v", err)
	}

	// ENT-03: Query with limit=5 must return the newest 5 records (h, i, j, k, l).
	recent, err := fl.Query(ctx, time.Time{}, 5)
	if err != nil || len(recent) != 5 {
		t.Fatalf("expected 5 recent records, got %d err=%v", len(recent), err)
	}
	if recent[0].EventID != "evt-num-h" || recent[4].EventID != "evt-num-l" {
		t.Fatalf("expected evt-num-h..evt-num-l, got %s..%s", recent[0].EventID, recent[4].EventID)
	}

	// ENT-06: Future-dated archive timestamp across restart must still order monotonically.
	futureArchive := filepath.Join(dir, "audit.04000000000000000000.jsonl")
	if err := os.WriteFile(futureArchive, nil, 0o600); err != nil {
		t.Fatalf("WriteFile future archive: %v", err)
	}
	flReopen, err := audit.NewFileLoggerWithOptions(logPath, 100)
	if err != nil {
		t.Fatalf("reopen with future archive: %v", err)
	}
	if err := flReopen.Record(ctx, audit.Record{
		Timestamp: t0.Add(time.Minute),
		Type:      audit.EventActionApproved,
		Actor:     "op",
		Summary:   "post-restart entry after future archive timestamp",
	}); err != nil {
		t.Fatalf("Record after future archive: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.04000000000000000001.jsonl")); err != nil {
		t.Fatalf("expected rotated archive timestamp 04000000000000000001 after restart, got: %v", err)
	}
	// Oversized record (> 256 KiB) must be rejected before bricking bufio.Scanner.
	huge := strings.Repeat("x", 300*1024)
	if err := flReopen.Record(ctx, audit.Record{
		Timestamp: t0.Add(time.Minute),
		Type:      audit.EventActionApproved,
		Actor:     "op",
		Summary:   huge,
	}); err == nil {
		t.Fatalf("expected oversized audit record to be rejected")
	}
}
