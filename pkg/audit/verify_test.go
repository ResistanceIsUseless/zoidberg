package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerifyEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Verify(path); err != nil {
		t.Errorf("Verify empty file should pass: %v", err)
	}
}

func TestVerifyTampered(t *testing.T) {
	dir := t.TempDir()
	l, err := NewLogger(dir)
	if err != nil {
		t.Fatal(err)
	}
	l.nowFunc = func() time.Time {
		return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	}

	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := l.Append(ctx, Event{
			SessionID: "sess-001",
			Actor:     "zoidberg",
			EventType: "tool_call",
			Tool:      "nuclei",
		}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()

	logPath := filepath.Join(dir, "audit-20260501.jsonl")

	// Tamper with line 2 by replacing the tool name.
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 3 {
		t.Fatalf("expected 3 lines, got %d", len(lines))
	}
	lines[1] = strings.Replace(lines[1], "nuclei", "tampered", 1)
	tampered := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := Verify(logPath); err == nil {
		t.Error("Verify should detect tampered event")
	}
}

func TestVerifyBrokenChain(t *testing.T) {
	dir := t.TempDir()
	l, err := NewLogger(dir)
	if err != nil {
		t.Fatal(err)
	}
	l.nowFunc = func() time.Time {
		return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	}

	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := l.Append(ctx, Event{
			SessionID: "sess-001",
			Actor:     "zoidberg",
			EventType: "tool_call",
		}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()

	logPath := filepath.Join(dir, "audit-20260501.jsonl")

	// Remove line 2 to break the chain.
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	broken := lines[0] + "\n" + lines[2] + "\n"
	if err := os.WriteFile(logPath, []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := Verify(logPath); err == nil {
		t.Error("Verify should detect broken chain")
	}
}

func TestVerifyMissing(t *testing.T) {
	if err := Verify("/nonexistent/file.jsonl"); err == nil {
		t.Error("Verify should fail for missing file")
	}
}
