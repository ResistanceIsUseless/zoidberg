package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAppendAndChain(t *testing.T) {
	dir := t.TempDir()
	l, err := NewLogger(dir)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer l.Close()

	ctx := context.Background()
	exitZero := 0

	for i := 0; i < 5; i++ {
		e := Event{
			SessionID: "sess-001",
			Actor:     "zoidberg",
			EventType: "tool_call",
			Tool:      "subfinder",
			Target:    "example.com",
			ExitCode:  &exitZero,
		}
		if err := l.Append(ctx, e); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}

	l.Close()

	// Verify the chain.
	date := time.Now().Format("20060102")
	logPath := filepath.Join(dir, "audit-"+date+".jsonl")
	if err := Verify(logPath); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestChainRecovery(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()

	// Write 3 events, close logger.
	l1, err := NewLogger(dir)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	for i := 0; i < 3; i++ {
		e := Event{
			SessionID: "sess-001",
			Actor:     "zoidberg",
			EventType: "tool_call",
			Tool:      "httpx",
		}
		if err := l1.Append(ctx, e); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	l1.Close()

	// Reopen and write 2 more events.
	l2, err := NewLogger(dir)
	if err != nil {
		t.Fatalf("NewLogger reopen: %v", err)
	}
	for i := 0; i < 2; i++ {
		e := Event{
			SessionID: "sess-001",
			Actor:     "autotron",
			EventType: "chain_step",
			Tool:      "dnsx",
		}
		if err := l2.Append(ctx, e); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	l2.Close()

	// Verify all 5 events form a valid chain.
	date := time.Now().Format("20060102")
	logPath := filepath.Join(dir, "audit-"+date+".jsonl")
	if err := Verify(logPath); err != nil {
		t.Fatalf("Verify after recovery: %v", err)
	}
}

func TestDayRotation(t *testing.T) {
	dir := t.TempDir()
	l, err := NewLogger(dir)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer l.Close()

	ctx := context.Background()
	day1 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	day2 := time.Date(2026, 5, 2, 12, 0, 0, 0, time.UTC)

	// Write events on day 1.
	l.nowFunc = func() time.Time { return day1 }
	for i := 0; i < 2; i++ {
		if err := l.Append(ctx, Event{
			SessionID: "sess-001",
			Actor:     "zoidberg",
			EventType: "tool_call",
		}); err != nil {
			t.Fatalf("Append day1: %v", err)
		}
	}

	// Switch to day 2.
	l.nowFunc = func() time.Time { return day2 }
	for i := 0; i < 2; i++ {
		if err := l.Append(ctx, Event{
			SessionID: "sess-001",
			Actor:     "zoidberg",
			EventType: "tool_call",
		}); err != nil {
			t.Fatalf("Append day2: %v", err)
		}
	}

	// Both files should exist and verify independently.
	for _, date := range []string{"20260501", "20260502"} {
		logPath := filepath.Join(dir, "audit-"+date+".jsonl")
		if _, err := os.Stat(logPath); err != nil {
			t.Errorf("expected file for %s: %v", date, err)
			continue
		}
		if err := Verify(logPath); err != nil {
			t.Errorf("Verify %s: %v", date, err)
		}
	}
}

func TestCancelledContext(t *testing.T) {
	dir := t.TempDir()
	l, err := NewLogger(dir)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer l.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := l.Append(ctx, Event{
		SessionID: "sess-001",
		Actor:     "zoidberg",
		EventType: "tool_call",
	}); err == nil {
		t.Error("Append with cancelled context should return error")
	}
}

func TestHashArgs(t *testing.T) {
	h := HashArgs([]string{"--target", "example.com"})
	if h == "" {
		t.Fatal("HashArgs returned empty string")
	}
	if len(h) < 10 {
		t.Errorf("HashArgs too short: %q", h)
	}

	// Same input should produce same hash.
	h2 := HashArgs([]string{"--target", "example.com"})
	if h != h2 {
		t.Errorf("HashArgs not deterministic: %q != %q", h, h2)
	}

	// Different input should produce different hash.
	h3 := HashArgs([]string{"--target", "other.com"})
	if h == h3 {
		t.Error("HashArgs should differ for different input")
	}
}
