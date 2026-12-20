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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/memory-spike/memguard/internal/fssec"
)

const (
	defaultMaxAuditFileBytes int64 = 50 * 1024 * 1024
	maxAuditRecordBytes            = 256 * 1024
)

// FileLogger persists immutable audit entries to an append-only JSONL file
// with restrictive permissions (0600), size-based rotation, and SHA-256 hash chaining.
type FileLogger struct {
	path         string
	maxFileBytes int64

	mu            sync.Mutex
	seq           uint64
	lastHash      string
	lastArchiveTS int64
}

// NewFileLogger initializes an append-only FileLogger with a default 50 MiB rotation limit.
func NewFileLogger(path string) (*FileLogger, error) {
	return NewFileLoggerWithOptions(path, defaultMaxAuditFileBytes)
}

// NewFileLoggerWithOptions initializes an append-only FileLogger with configurable rotation size.
func NewFileLoggerWithOptions(path string, maxFileBytes int64) (*FileLogger, error) {
	if path == "" {
		return nil, errors.New("audit log path must be non-empty")
	}
	if maxFileBytes <= 0 {
		maxFileBytes = defaultMaxAuditFileBytes
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create audit dir %q: %w", dir, err)
	}

	fl := &FileLogger{
		path:         path,
		maxFileBytes: maxFileBytes,
		lastHash:     "genesis",
	}
	if err := fl.loadChainTail(); err != nil {
		return nil, err
	}
	// Reject symlink active log path to prevent redirection/chmod attacks.
	if err := rejectSymlink(path); err != nil {
		return nil, err
	}
	// Touch file with 0600 permissions if it doesn't exist yet.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log %q: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("close audit log %q: %w", path, err)
	}
	_ = fssec.RestrictOwnerOnly(path)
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
	delete(meta, "hash")
	meta["prev_hash"] = l.lastHash
	entry.Metadata = meta
	entryHash := computeRecordHash(entry)
	entry.Metadata["hash"] = entryHash

	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal audit record: %w", err)
	}
	if len(line)+1 > maxAuditRecordBytes {
		return fmt.Errorf("audit record exceeds maximum size of %d bytes", maxAuditRecordBytes)
	}

	if err := l.rotateIfNeededLocked(); err != nil {
		return err
	}
	if err := rejectSymlink(l.path); err != nil {
		return err
	}

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log for append: %w", err)
	}

	prevSize := int64(0)
	if info, statErr := f.Stat(); statErr == nil {
		prevSize = info.Size()
	}
	payload := append(line, '\n')
	if n, err := f.Write(payload); err != nil || n != len(payload) {
		_ = f.Truncate(prevSize)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("write audit record: %w", err)
		}
		return fmt.Errorf("short write on audit record: wrote %d of %d bytes", n, len(payload))
	}
	// Record is now durably in the file stream; advance lastHash even if Sync returns an error
	// so subsequent appends keep a valid chain instead of forking from the old prev_hash.
	l.lastHash = entryHash
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return fmt.Errorf("sync audit record: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close audit record: %w", closeErr)
	}
	return nil
}

// Query returns up to the most recent limit audit records at or after since
// in chronological (oldest-to-newest) order.
func (l *FileLogger) Query(ctx context.Context, since time.Time, limit int) ([]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 500
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	ring := make([]Record, 0, min(limit, 64))
	ringFull := false
	head := 0
	for _, seg := range l.orderedSegmentsLocked() {
		f, err := os.Open(seg)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("open audit log for query: %w", err)
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			if err := ctx.Err(); err != nil {
				_ = f.Close()
				return nil, err
			}
			text := scanner.Bytes()
			if len(text) == 0 {
				continue
			}
			var rec Record
			if err := json.Unmarshal(text, &rec); err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("decode audit record: %w", err)
			}
			if !since.IsZero() && rec.Timestamp.Before(since) {
				continue
			}
			if !ringFull {
				ring = append(ring, rec)
				if len(ring) == limit {
					ringFull = true
				}
			} else {
				ring[head] = rec
				head = (head + 1) % limit
			}
		}
		scanErr := scanner.Err()
		_ = f.Close()
		if scanErr != nil {
			return nil, fmt.Errorf("scan audit log: %w", scanErr)
		}
	}
	if !ringFull || head == 0 {
		return ring, nil
	}
	out := make([]Record, len(ring))
	n := copy(out, ring[head:])
	copy(out[n:], ring[:head])
	return out, nil
}

// VerifyIntegrity streams all audit segments (archives + active log) line-by-line
// to validate the SHA-256 hash chain in O(1) memory.
func (l *FileLogger) VerifyIntegrity(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	expectedPrev := "genesis"
	idx := 0
	for _, seg := range l.orderedSegmentsLocked() {
		f, err := os.Open(seg)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("open audit log for verify: %w", err)
		}

		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			if err := ctx.Err(); err != nil {
				_ = f.Close()
				return err
			}
			text := scanner.Bytes()
			if len(text) == 0 {
				continue
			}
			var rec Record
			if err := json.Unmarshal(text, &rec); err != nil {
				_ = f.Close()
				return fmt.Errorf("decode audit record at entry %d: %w", idx, err)
			}
			if rec.Metadata["prev_hash"] != expectedPrev {
				_ = f.Close()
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
				_ = f.Close()
				return fmt.Errorf("audit hash mismatch at entry %d (%s)", idx, rec.EventID)
			}
			expectedPrev = recordedHash
			idx++
		}
		scanErr := scanner.Err()
		_ = f.Close()
		if scanErr != nil {
			return fmt.Errorf("scan audit log for verify: %w", scanErr)
		}
	}
	return nil
}

func (l *FileLogger) loadChainTail() error {
	segs, maxTS := l.orderedSegmentsWithMaxTSLocked()
	if maxTS > l.lastArchiveTS {
		l.lastArchiveTS = maxTS
	}
	// Check active log first, falling back to latest non-empty archive if active log is freshly rotated.
	for i := len(segs) - 1; i >= 0; i-- {
		f, err := os.Open(segs[i])
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read existing audit log: %w", err)
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		found := false
		for scanner.Scan() {
			line := scanner.Bytes()
			if len(line) == 0 {
				continue
			}
			var rec Record
			if err := json.Unmarshal(line, &rec); err != nil {
				_ = f.Close()
				return fmt.Errorf("corrupt audit log line: %w", err)
			}
			l.seq++
			if h := rec.Metadata["hash"]; h != "" {
				l.lastHash = h
			}
			found = true
		}
		scanErr := scanner.Err()
		_ = f.Close()
		if scanErr != nil {
			return scanErr
		}
		if found {
			return nil
		}
	}
	return nil
}

func (l *FileLogger) rotateIfNeededLocked() error {
	if l.maxFileBytes <= 0 {
		return nil
	}
	info, err := os.Lstat(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat audit log for rotation: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to rotate symlinked audit log")
	}
	if info.Size() < l.maxFileBytes {
		return nil
	}
	ext := filepath.Ext(l.path)
	stem := strings.TrimSuffix(l.path, ext)
	if ext == "" {
		ext = ".jsonl"
	}
	ts := time.Now().UTC().UnixNano()
	if ts <= l.lastArchiveTS {
		ts = l.lastArchiveTS + 1
	}
	var archivePath string
	for offset := int64(0); offset < 1000; offset++ {
		candidate := fmt.Sprintf("%s.%020d%s", stem, ts+offset, ext)
		if _, statErr := os.Lstat(candidate); errors.Is(statErr, os.ErrNotExist) {
			archivePath = candidate
			l.lastArchiveTS = ts + offset
			break
		}
	}
	if archivePath == "" {
		return errors.New("failed to allocate unique audit archive filename")
	}
	if err := os.Rename(l.path, archivePath); err != nil {
		return fmt.Errorf("rotate audit log: %w", err)
	}
	_ = fssec.RestrictOwnerOnly(archivePath)
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("reopen active audit log: %w", err)
	}
	_ = f.Close()
	_ = fssec.RestrictOwnerOnly(l.path)
	return nil
}

func (l *FileLogger) orderedSegmentsLocked() []string {
	segs, _ := l.orderedSegmentsWithMaxTSLocked()
	return segs
}

func (l *FileLogger) orderedSegmentsWithMaxTSLocked() ([]string, int64) {
	dir := filepath.Dir(l.path)
	base := filepath.Base(l.path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if ext == "" {
		ext = ".jsonl"
	}
	prefix := stem + "."

	entries, err := os.ReadDir(dir)
	var archives []string
	var maxTS int64
	if err == nil {
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			name := ent.Name()
			if name == base || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ext) {
				continue
			}
			mid := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ext)
			if len(mid) != 20 {
				continue
			}
			tsVal, parseErr := strconv.ParseInt(mid, 10, 64)
			if parseErr != nil || tsVal < 0 {
				continue
			}
			if tsVal > maxTS {
				maxTS = tsVal
			}
			archives = append(archives, filepath.Join(dir, name))
		}
	}
	sort.Strings(archives)
	return append(archives, l.path), maxTS
}

func rejectSymlink(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("lstat audit path %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to follow symlinked audit log %q", path)
	}
	return nil
}

func computeRecordHash(entry Record) string {
	raw, _ := json.Marshal(entry)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
