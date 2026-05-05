package channel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
)

// writeTestChain writes a minimal autotron chain YAML to dir/name.yaml.
// The schema mirrors what autotron.LoadChain expects; if the upstream
// schema changes, the failure surface here will be obvious.
func writeTestChain(t *testing.T, dir, name, description string, steps int) {
	t.Helper()
	var b strings.Builder
	b.WriteString("name: " + name + "\n")
	if description != "" {
		b.WriteString("description: " + description + "\n")
	}
	b.WriteString("steps:\n")
	for i := 0; i < steps; i++ {
		b.WriteString("  - id: step-")
		b.WriteString(itoa(i))
		b.WriteString("\n    tool: echo\n    args: [\"hello\"]\n")
	}
	path := filepath.Join(dir, name+".yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatalf("WriteFile %s: %v", path, err)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var out []byte
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		out = append([]byte{byte('0' + n%10)}, out...)
		n /= 10
	}
	if neg {
		out = append([]byte{'-'}, out...)
	}
	return string(out)
}

// TestLoadChainCatalog_Empty: empty/missing dir must return nil, never
// panic. Empty catalog must not break startup.
func TestLoadChainCatalog_Empty(t *testing.T) {
	if got := loadChainCatalog(""); got != nil {
		t.Errorf("empty dir: got %d entries, want nil", len(got))
	}
	if got := loadChainCatalog("/nonexistent/path/should-not-exist"); got != nil {
		t.Errorf("missing dir: got %d entries, want nil", len(got))
	}
}

// TestLoadChainCatalog_Sorted verifies catalog ordering (alpha by name)
// so the prompt injection and renderChains output are deterministic.
func TestLoadChainCatalog_Sorted(t *testing.T) {
	dir := t.TempDir()
	writeTestChain(t, dir, "zebra", "last alphabetically", 1)
	writeTestChain(t, dir, "alpha", "first alphabetically", 2)
	writeTestChain(t, dir, "middle", "", 3)

	got := loadChainCatalog(dir)
	if len(got) != 3 {
		t.Fatalf("got %d entries, want 3", len(got))
	}
	want := []string{"alpha", "middle", "zebra"}
	for i, w := range want {
		if got[i].Name != w {
			t.Errorf("position %d: got %q, want %q", i, got[i].Name, w)
		}
	}
	// Spot-check description and step count plumbing.
	if got[0].Description != "first alphabetically" {
		t.Errorf("alpha description: got %q", got[0].Description)
	}
	if got[2].StepCount != 1 {
		t.Errorf("zebra steps: got %d, want 1", got[2].StepCount)
	}
}

// TestSetChainsDir_FindChain: catalog should be reachable via
// findChain (case-insensitive) after SetChainsDir.
func TestSetChainsDir_FindChain(t *testing.T) {
	dir := t.TempDir()
	writeTestChain(t, dir, "subscope-quick", "fast subdomain enum", 4)

	sr := newRouterWithCfg(t, &config.Config{})
	sr.SetChainsDir(dir)

	if got := sr.findChain("subscope-quick"); got == nil {
		t.Errorf("findChain(exact): nil")
	}
	if got := sr.findChain("Subscope-Quick"); got == nil {
		t.Errorf("findChain(case-insensitive): nil")
	}
	if got := sr.findChain("nothing"); got != nil {
		t.Errorf("findChain(unknown): got %+v, want nil", got)
	}
}

// TestRenderChains covers all three branches: configured-empty,
// configured-with-chains, and unconfigured. Each branch produces a
// distinct user-facing string; regressing any one of them silently
// degrades the chat UX.
func TestRenderChains(t *testing.T) {
	t.Run("unconfigured", func(t *testing.T) {
		sr := newRouterWithCfg(t, &config.Config{})
		out := sr.renderChains()
		if !strings.Contains(out, "--chains-dir") {
			t.Errorf("unconfigured: expected --chains-dir hint; got:\n%s", out)
		}
	})

	t.Run("configured empty", func(t *testing.T) {
		sr := newRouterWithCfg(t, &config.Config{})
		dir := t.TempDir() // exists but empty
		sr.SetChainsDir(dir)
		out := sr.renderChains()
		if !strings.Contains(out, "No chains found") {
			t.Errorf("configured empty: expected 'No chains found'; got:\n%s", out)
		}
	})

	t.Run("populated", func(t *testing.T) {
		sr := newRouterWithCfg(t, &config.Config{})
		dir := t.TempDir()
		writeTestChain(t, dir, "recon-fast", "quick recon pipeline", 5)
		writeTestChain(t, dir, "subscope-quick", "fast subdomain enum", 3)
		sr.SetChainsDir(dir)

		out := sr.renderChains()
		for _, want := range []string{"recon-fast", "subscope-quick", "5 steps", "3 steps"} {
			if !strings.Contains(out, want) {
				t.Errorf("populated: missing %q in:\n%s", want, out)
			}
		}
	})
}

// TestChainsBlock_PromptInjection: empty catalog must produce empty
// output (so the classifier doesn't see a confusing empty bullet list);
// populated catalog must surface every chain by name so the LLM can
// match the user's free-form chain reference.
func TestChainsBlock_PromptInjection(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})
	if got := sr.chainsBlock(); got != "" {
		t.Errorf("empty catalog: got %q, want empty", got)
	}

	dir := t.TempDir()
	writeTestChain(t, dir, "alpha", "alpha desc", 2)
	writeTestChain(t, dir, "beta", "", 1)
	sr.SetChainsDir(dir)

	out := sr.chainsBlock()
	for _, want := range []string{"alpha", "beta", "alpha desc", "(no description)", "Available autotron chains"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in chainsBlock:\n%s", want, out)
		}
	}
}

// TestChainNamesList covers the "did you mean" hint surface used by
// handleChain when chain_name is empty or unknown.
func TestChainNamesList(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})
	if got := sr.chainNamesList(); !strings.Contains(got, "none configured") {
		t.Errorf("empty: expected 'none configured'; got %q", got)
	}

	dir := t.TempDir()
	writeTestChain(t, dir, "x", "", 1)
	writeTestChain(t, dir, "y", "", 1)
	sr.SetChainsDir(dir)

	got := sr.chainNamesList()
	if !strings.Contains(got, "`x`") || !strings.Contains(got, "`y`") {
		t.Errorf("populated: expected both names; got %q", got)
	}
}
