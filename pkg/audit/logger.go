package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Logger writes hash-chained JSONL audit events to daily log files.
type Logger struct {
	dir      string
	mu       sync.Mutex
	prevHash string
	curFile  *os.File
	curDate  string // "20060102"
	nowFunc  func() time.Time // for testing
}

// NewLogger creates an audit Logger writing to dir.
// If dir is empty, it defaults to $ZOIDBERG_AUDIT_DIR or ~/.zoidberg/audit/.
// Creates the directory if it does not exist. Recovers the prev_hash
// from the sidecar file for chain continuity.
func NewLogger(dir string) (*Logger, error) {
	if dir == "" {
		dir = os.Getenv("ZOIDBERG_AUDIT_DIR")
	}
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("audit: home dir: %w", err)
		}
		dir = filepath.Join(home, ".zoidberg", "audit")
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("audit: mkdir %s: %w", dir, err)
	}

	l := &Logger{
		dir:     dir,
		nowFunc: time.Now,
	}

	// Recover prev_hash from sidecar file.
	sidecar := filepath.Join(dir, ".prev_hash")
	if data, err := os.ReadFile(sidecar); err == nil {
		l.prevHash = strings.TrimSpace(string(data))
	}

	return l, nil
}

// Append writes an event to the current day's audit log.
// It sets PrevHash, computes Hash, marshals to JSON, and appends.
// Thread-safe.
func (l *Logger) Append(ctx context.Context, e Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFunc()
	if e.Timestamp.IsZero() {
		e.Timestamp = now
	}

	// Rotate file if day changed.
	date := now.Format("20060102")
	if date != l.curDate || l.curFile == nil {
		if err := l.rotateLocked(date); err != nil {
			return err
		}
	}

	// Set chain fields and compute hash.
	e.PrevHash = l.prevHash
	e.Hash = computeHash(e)

	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit: marshal: %w", err)
	}
	line = append(line, '\n')

	if _, err := l.curFile.Write(line); err != nil {
		return fmt.Errorf("audit: write: %w", err)
	}

	l.prevHash = e.Hash

	// Update sidecar atomically.
	sidecar := filepath.Join(l.dir, ".prev_hash")
	_ = os.WriteFile(sidecar, []byte(e.Hash+"\n"), 0o644)

	return nil
}

// Close flushes and closes the current log file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.curFile != nil {
		err := l.curFile.Close()
		l.curFile = nil
		return err
	}
	return nil
}

func (l *Logger) rotateLocked(date string) error {
	if l.curFile != nil {
		l.curFile.Close()
		l.curFile = nil
	}

	path := filepath.Join(l.dir, fmt.Sprintf("audit-%s.jsonl", date))

	// If the file already exists, recover prev_hash from the sidecar
	// (already done on startup). If this is a brand-new day file,
	// start a fresh chain so each daily file is independently verifiable.
	if _, err := os.Stat(path); os.IsNotExist(err) {
		l.prevHash = ""
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("audit: open %s: %w", path, err)
	}

	l.curFile = f
	l.curDate = date
	return nil
}
