package dispatcher

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
)

// TestChainForMode pins the mode→chain mapping that the dispatcher
// exposes to chat-mode. Changing these strings without updating the
// chains directory will silently break engagements (LoadChain fails
// with a confusing path error), so we lock them down here.
func TestChainForMode(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	cases := []struct{ mode, want string }{
		{"pentest", "recon-and-scan"}, // chainForMode returns first chain
		{"PENTEST", "recon-and-scan"},
		{" pentest ", "recon-and-scan"},
		{"scan", "scan-nuclei"},
		{"recon", "recon-basic"},
		{"", "recon-basic"},
		{"weird-unknown-mode", "recon-basic"}, // falls back, logs warning
	}
	for _, c := range cases {
		if got := chainForMode(c.mode, logger); got != c.want {
			t.Errorf("chainForMode(%q) = %q, want %q", c.mode, got, c.want)
		}
	}
}

// TestChainsForMode covers the multi-chain composition path. Pentest
// mode runs recon-and-scan + scan-portscan + recon-urlfinder in
// parallel; other modes stay single-chain. This locks down the
// composition so a refactor can't silently drop parallelism for the
// headline engagement type.
func TestChainsForMode(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	cases := []struct {
		mode string
		want []string
	}{
		{"pentest", []string{"recon-and-scan", "scan-portscan", "recon-urlfinder", "recon-uncover"}},
		{"PENTEST", []string{"recon-and-scan", "scan-portscan", "recon-urlfinder", "recon-uncover"}},
		{"pentest-deep", []string{"recon-and-scan", "scan-portscan", "recon-urlfinder", "recon-uncover", "recon-deep", "recon-deep-crawl"}},
		{"PENTEST-DEEP", []string{"recon-and-scan", "scan-portscan", "recon-urlfinder", "recon-uncover", "recon-deep", "recon-deep-crawl"}},
		{"scan", []string{"scan-nuclei"}},
		{"recon", []string{"recon-basic"}},
		{"", []string{"recon-basic"}},
		{"unknown", []string{"recon-basic"}}, // fallback
	}
	for _, c := range cases {
		got := chainsForMode(c.mode, logger)
		if len(got) != len(c.want) {
			t.Errorf("chainsForMode(%q) length = %d, want %d (got=%v)", c.mode, len(got), len(c.want), got)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("chainsForMode(%q)[%d] = %q, want %q", c.mode, i, got[i], c.want[i])
			}
		}
	}
}

// TestEnvEnabled covers the rollout-gate toggle. We restore the env
// after each subtest so parallel test runs in the same package don't
// observe leaks.
func TestEnvEnabled(t *testing.T) {
	prev, hadPrev := os.LookupEnv("ZOIDBERG_DISPATCHER")
	t.Cleanup(func() {
		if hadPrev {
			os.Setenv("ZOIDBERG_DISPATCHER", prev)
		} else {
			os.Unsetenv("ZOIDBERG_DISPATCHER")
		}
	})

	cases := []struct {
		val  string
		want bool
	}{
		{"1", true},
		{"true", true},
		{"yes", true},
		{"on", true},
		{"True", true},
		{" 1 ", true},
		{"0", false},
		{"", false},
		{"no", false},
		{"false", false},
	}
	for _, c := range cases {
		os.Setenv("ZOIDBERG_DISPATCHER", c.val)
		if got := Enabled(); got != c.want {
			t.Errorf("Enabled() with ZOIDBERG_DISPATCHER=%q = %v, want %v", c.val, got, c.want)
		}
	}

	os.Unsetenv("ZOIDBERG_DISPATCHER")
	if Enabled() {
		t.Errorf("Enabled() with unset ZOIDBERG_DISPATCHER = true, want false")
	}
}

// TestRun_RejectsEmptyTarget catches the operator-error path before we
// open a Neo4j connection or load a chain file. The check is cheap and
// the error has to be specific enough that the caller (solverrunner)
// can map it to a user-facing message without parsing.
func TestRun_RejectsEmptyTarget(t *testing.T) {
	err := Run(context.Background(), Config{ChainsDir: "/tmp"})
	if err == nil {
		t.Fatal("Run with empty target should fail")
	}
	if !strings.Contains(err.Error(), "target") {
		t.Errorf("expected error to mention 'target', got: %v", err)
	}
}

// TestRun_RejectsEmptyChainsDir prevents the dispatcher from silently
// loading from cwd. The chains directory is required because the
// composition logic assumes well-known YAML filenames (recon-basic,
// scan-nuclei, etc.) live there.
func TestRun_RejectsEmptyChainsDir(t *testing.T) {
	err := Run(context.Background(), Config{Target: "example.com"})
	if err == nil {
		t.Fatal("Run with empty chains dir should fail")
	}
	if !strings.Contains(err.Error(), "chains") {
		t.Errorf("expected error to mention 'chains', got: %v", err)
	}
}

// TestRun_EmitsErrorEventOnLoadFailure verifies the caller-facing
// failure signal path. solverrunner relies on dispatcher.Run pushing an
// agent.Event{Type:"error"} so relayEvents can surface the cause to
// chat — without this, the user sees a silent "session ended" with no
// explanation when a chain YAML is missing or malformed.
func TestRun_EmitsErrorEventOnLoadFailure(t *testing.T) {
	tmp := t.TempDir() // empty dir → LoadChain will fail
	var events []agent.Event
	err := Run(context.Background(), Config{
		Target:    "example.com",
		Mode:      "pentest",
		ChainsDir: tmp,
		OnEvent:   func(ev agent.Event) { events = append(events, ev) },
	})
	if err == nil {
		t.Fatal("Run with missing chain YAML should fail")
	}
	var sawError bool
	for _, ev := range events {
		if ev.Type == "error" {
			sawError = true
			break
		}
	}
	if !sawError {
		t.Errorf("expected at least one error event, got: %+v", events)
	}
}
