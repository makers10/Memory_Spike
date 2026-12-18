package audit

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// FileLogger persists immutable audit entries to an append-only JSONL file
// with restrictive permissions (0600) and SHA-256 hash chaining.
type FileLogger struct {
	path string

	mu       sync.Mutex
	seq      uint64
	lastHash string
}

// NewFileLogger initializes an append-only FileLogger, loading existing chain state if present.
func NewFileLogger(path string) (*FileLogger, error) {
	if path == "" {
		return nil, errors.New("audit log path must be non-empty")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create audit dir %q: %w", dir, err)
	}

	fl := &FileLogger{
		path:     path,
		lastHash: "genesis",
	}
	if err := fl.loadChainTail(); err != nil {
		return nil, err
	}
	// Touch file with 0600 permissions if it doesn't exist yet.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log %q: %w", path, err)
	}
	_ = f.Close()
	_ = os.Chmod(path, 0o600)
	return fl, nil
}

// Record appends a tamper-evident audit entry to the JSONL log and syncs to disk.
func (l *FileLogger) Record(ctx context.Context, entry Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if entry.Type == "" {
		return errors.New("audit record requires non-empty Type")
	}
	if entry.Actor == "" {
		entry.Actor = "system"
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	l.seq++
	if entry.EventID == "" {
		entry.EventID = fmt.Sprintf("evt-%d-%d", entry.Timestamp.UTC().UnixNano(), l.seq)
	}

	meta := make(map[string]string, len(entry.Metadata)+2)
	for k, v := range entry.Metadata {
		meta[k] = v
	}
	meta["prev_hash"] = l.lastHash
	entry.Metadata = meta
	entryHash := computeRecordHash(entry)
	entry.Metadata["hash"] = entryHash

	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal audit record: %w", err)
	}

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log for append: %w", err)
	}
	defer f.Close()

	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write audit record: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync audit record: %w", err)
	}

	l.lastHash = entryHash
	return nil
}

// Query reads audit records at or after since, up to limit entries.
func (l *FileLogger) Query(ctx context.Context, since time.Time, limit int) ([]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 500
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open audit log for query: %w", err)
	}
	defer f.Close()

	var out []Record
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		text := scanner.Bytes()
		if len(text) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(text, &rec); err != nil {
			return nil, fmt.Errorf("decode audit record: %w", err)
		}
		if !since.IsZero() && rec.Timestamp.Before(since) {
			continue
		}
		out = append(out, rec)
		if len(out) >= limit {
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan audit log: %w", err)
	}
	return out, nil
}

// VerifyIntegrity streams the audit log line-by-line to validate the SHA-256 hash chain
// across all persisted entries in O(1) memory.
func (l *FileLogger) VerifyIntegrity(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open audit log for verify: %w", err)
	}
	defer f.Close()

	expectedPrev := "genesis"
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	idx := 0
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		text := scanner.Bytes()
		if len(text) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(text, &rec); err != nil {
			return fmt.Errorf("decode audit record at entry %d: %w", idx, err)
		}
		if rec.Metadata["prev_hash"] != expectedPrev {
			return fmt.Errorf("audit chain broken at entry %d (%s): prev_hash mismatch", idx, rec.EventID)
		}
		recordedHash := rec.Metadata["hash"]
		clone := rec
		cloneMeta := make(map[string]string, len(rec.Metadata))
		for k, v := range rec.Metadata {
			if k != "hash" {
				cloneMeta[k] = v
			}
		}
		clone.Metadata = cloneMeta
		computed := computeRecordHash(clone)
		if recordedHash != computed {
			return fmt.Errorf("audit hash mismatch at entry %d (%s)", idx, rec.EventID)
		}
		expectedPrev = recordedHash
		idx++
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan audit log for verify: %w", err)
	}
	return nil
}

func (l *FileLogger) loadChainTail() error {
	f, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read existing audit log: %w", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return fmt.Errorf("corrupt audit log line: %w", err)
		}
		l.seq++
		if h := rec.Metadata["hash"]; h != "" {
			l.lastHash = h
		}
	}
	return scanner.Err()
}

func computeRecordHash(entry Record) string {
	raw, _ := json.Marshal(entry)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
