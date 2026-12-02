// Package launcher spawns Claude Code as a subprocess with fieldkit-mcp
// registered as an MCP server and engagement scope injected.
package launcher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"

	"github.com/ResistanceIsUseless/zoidberg/internal/budget"
)

// mcpConfig is the JSON structure Claude Code expects for --mcp-config.
type mcpConfig struct {
	MCPServers map[string]mcpServer `json:"mcpServers"`
}

type mcpServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

// Launcher spawns Claude Code with fieldkit-mcp registered and engagement
// scope injected as initial context.
type Launcher struct {
	// FieldkitBin is the path to the fieldkit-mcp binary.
	// If empty, "fieldkit-mcp" is looked up on PATH.
	FieldkitBin string

	// ScopePath is the path to the engagement scope YAML file.
	// Injected as FIELDKIT_SCOPE_FILE env var for fieldkit-mcp.
	ScopePath string

	// AuditDir is the directory for audit JSONL files.
	// Injected as FIELDKIT_AUDIT_DIR env var for fieldkit-mcp.
	AuditDir string

	// LootSeedPath is an optional pre-flight roster JSONL produced by
	// internal/preflight. Injected as FIELDKIT_LOOT_SEED so fieldkit-mcp
	// pre-populates the loot table at startup, before the LLM's first
	// loot_list call.
	LootSeedPath string

	// Skills are skill markdown contents to inject as system context.
	// When using progressive disclosure, this should contain only the
	// bodies of specifically-requested skills (not all skills).
	Skills []string

	// SkillsIndex is a formatted list of all available skills (name +
	// description). Injected into the prompt so the LLM knows what skills
	// exist without paying the token cost of every body.
	SkillsIndex string

	// Budget tracks token/cost/call consumption. Optional.
	Budget *budget.Tracker

	// BaseURL, when non-empty, is exported as ANTHROPIC_BASE_URL in the
	// claude subprocess environment. Used to route Claude Code at an
	// Anthropic-compatible endpoint (Azure AI Foundry, Bedrock proxy,
	// etc.) instead of the default api.anthropic.com. Pairs with APIKey.
	BaseURL string

	// APIKey, when non-empty, is exported as ANTHROPIC_API_KEY in the
	// claude subprocess environment, overriding whatever the parent
	// shell has set. Use this to scope a Claude Code launch to a
	// specific key (e.g. an Azure Anthropic resource key) without
	// mutating the operator's shell. Leave empty to inherit from the
	// parent environment.
	APIKey string

	// StreamCallbacks receives parsed stream events. Optional.
	StreamCallbacks *StreamParser

	// Stdout and Stderr for the Claude process. Default to os.Stdout/Stderr.
	Stdout io.Writer
	Stderr io.Writer
}

// Run spawns `claude` with the given prompt and waits for completion.
func (l *Launcher) Run(ctx context.Context, prompt string) error {
	// Pre-flight: verify required binaries are on PATH.
	if err := l.preflight(); err != nil {
		return err
	}

	// Build MCP config with fieldkit-mcp.
	bin := l.FieldkitBin
	if bin == "" {
		bin = "fieldkit-mcp"
	}

	env := map[string]string{}
	if l.ScopePath != "" {
		env["FIELDKIT_SCOPE_FILE"] = l.ScopePath
	}
	if l.AuditDir != "" {
		env["FIELDKIT_AUDIT_DIR"] = l.AuditDir
	}
	if l.LootSeedPath != "" {
		env["FIELDKIT_LOOT_SEED"] = l.LootSeedPath
	}

	cfg := mcpConfig{
		MCPServers: map[string]mcpServer{
			"fieldkit": {
				Command: bin,
				Env:     env,
			},
		},
	}

	// Write temp MCP config file.
	tmpDir, err := os.MkdirTemp("", "zoidberg-mcp-*")
	if err != nil {
		return fmt.Errorf("launcher: create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	cfgPath := filepath.Join(tmpDir, "mcp.json")
	cfgData, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("launcher: marshal mcp config: %w", err)
	}
	if err := os.WriteFile(cfgPath, cfgData, 0644); err != nil {
		return fmt.Errorf("launcher: write mcp config: %w", err)
	}

	// Build the full prompt with skills and scope context.
	fullPrompt := l.buildPrompt(prompt)

	// Spawn claude CLI.
	// --output-format=stream-json requires --verbose when combined
	// with -p (claude refuses otherwise: "When using --print,
	// --output-format=stream-json requires --verbose").
	//
	// --permission-mode bypassPermissions disables claude's interactive
	// approval prompts for tool calls. Required for headless solver
	// runs: without it the model has to ask the operator before every
	// MCP tool, Read, or Bash invocation and the session deadlocks
	// (no stdin handler). The audit log + scope policy enforce
	// engagement boundaries; claude's own permission UI is redundant
	// in this mode.
	args := []string{
		"-p", fullPrompt,
		"--mcp-config", cfgPath,
		"--output-format", "stream-json",
		"--verbose",
		"--permission-mode", "bypassPermissions",
	}

	cmd := exec.CommandContext(ctx, "claude", args...)
	cmd.Stderr = l.stderr()

	// Override claude's auth env if the launcher was configured with an
	// alternate endpoint or key. We must inherit the parent env first
	// (claude needs PATH, HOME, etc.) and then layer our overrides last
	// — Go's exec semantics use the last-wins value for duplicate keys
	// (`os/exec.Cmd.Env` is passed verbatim to execve which takes
	// last-wins on linux/darwin libc; we rely on that here).
	if l.BaseURL != "" || l.APIKey != "" {
		env := os.Environ()
		if l.BaseURL != "" {
			env = append(env, "ANTHROPIC_BASE_URL="+l.BaseURL)
		}
		if l.APIKey != "" {
			env = append(env, "ANTHROPIC_API_KEY="+l.APIKey)
		}
		cmd.Env = env
	}

	// Tap claude's stdout for synthetic auth/quota errors. Claude Code
	// reports these in its stream-json output (NOT stderr) as an
	// assistant turn with model="<synthetic>" and a top-level
	// "error":"<code>" field, then exits non-zero. Without this tap
	// the operator-facing diagnostic only shows "exit status 1" with no
	// useful text — see the "Invalid API key · Fix external API key"
	// repro that motivated this code. The tap is a streaming scanner
	// that holds at most the last error line; we read it from the
	// diagnostic emitter below.
	errTap := newSynthErrorTap()

	// On any claude exit failure below we emit a diagnostic block to
	// the configured stderr writer (= the ring buffer in solver-mode).
	// This guarantees the operator-facing error never degrades to the
	// bare "claude exited: exit status 1 (no stderr captured)" message
	// — even if claude itself wrote nothing to stderr (e.g. instant
	// arg-parse error logged to its own ~/.claude/logs/ file). The
	// block is intentionally compact and excludes the full prompt
	// (could be tens of KB of skills+goal); we log the prompt size
	// instead so a "prompt too large" failure is at least visible.
	emitDiagnostic := func(failure error) {
		var b []byte
		claudePath, lookErr := exec.LookPath("claude")
		if lookErr != nil {
			claudePath = fmt.Sprintf("not found on PATH (%v)", lookErr)
		}
		cwd, _ := os.Getwd()
		// Auth env presence (NO values — just whether they're set).
		authEnv := []string{}
		for _, k := range []string{"ANTHROPIC_API_KEY", "CLAUDE_API_KEY", "AWS_PROFILE", "AWS_BEARER_TOKEN_BEDROCK"} {
			if v := os.Getenv(k); v != "" {
				authEnv = append(authEnv, k+"=<set>")
			} else {
				authEnv = append(authEnv, k+"=<unset>")
			}
		}
		b = fmt.Appendf(b, "\n[zoidberg launcher diagnostic on claude exit]\n")
		b = fmt.Appendf(b, "  failure:       %v\n", failure)
		b = fmt.Appendf(b, "  claude path:   %s\n", claudePath)
		b = fmt.Appendf(b, "  cwd:           %s\n", cwd)
		b = fmt.Appendf(b, "  mcp config:    %s\n", cfgPath)
		b = fmt.Appendf(b, "  scope file:    %s\n", l.ScopePath)
		b = fmt.Appendf(b, "  audit dir:     %s\n", l.AuditDir)
		b = fmt.Appendf(b, "  prompt bytes:  %d (full prompt elided to keep diagnostic compact)\n", len(fullPrompt))
		b = fmt.Appendf(b, "  cmd args:      [-p <prompt> --mcp-config %s --output-format stream-json --verbose]\n", cfgPath)
		b = fmt.Appendf(b, "  skills count:  %d\n", len(l.Skills))
		b = fmt.Appendf(b, "  auth env:      %v\n", authEnv)
		if l.BaseURL != "" || l.APIKey != "" {
			b = fmt.Appendf(b, "  launcher override: base_url=%q api_key=%s\n",
				l.BaseURL, ternary(l.APIKey != "", "<set>", "<unset>"))
		}
		if synth := errTap.last(); synth != "" {
			// Claude emits its real error (auth, quota, model not
			// found, …) in stream-json on stdout, not stderr. Without
			// this line the operator only saw "exit status 1".
			b = fmt.Appendf(b, "  claude error:  %s\n", synth)
		}
		b = fmt.Appendf(b, "  hint:          if stderr above is empty, check ~/.claude/logs/ for the actual error (claude logs there on startup failures)\n")
		_, _ = l.stderr().Write(b)
	}

	// If budget tracking or stream callbacks are configured, pipe stdout
	// through the stream parser while still forwarding to the output writer.
	if l.Budget != nil || l.StreamCallbacks != nil {
		pr, pw := io.Pipe()
		// Tee stdout to: configured output writer, parser pipe, error tap.
		cmd.Stdout = io.MultiWriter(l.stdout(), pw, errTap)

		parser := l.streamParser()

		// Parse in background goroutine.
		parserDone := make(chan error, 1)
		go func() {
			parserDone <- parser.Parse(pr)
			pr.Close()
		}()

		if err := cmd.Run(); err != nil {
			pw.Close()
			<-parserDone
			emitDiagnostic(err)
			return fmt.Errorf("launcher: claude exited: %w%s", err, errTap.suffix())
		}
		pw.Close()
		if err := <-parserDone; err != nil {
			emitDiagnostic(err)
			return fmt.Errorf("launcher: stream parser: %w", err)
		}
	} else {
		cmd.Stdout = io.MultiWriter(l.stdout(), errTap)
		if err := cmd.Run(); err != nil {
			emitDiagnostic(err)
			return fmt.Errorf("launcher: claude exited: %w%s", err, errTap.suffix())
		}
	}

	return nil
}

// ternary is a tiny string-only conditional helper.
func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// synthErrorTap is an io.Writer that scans claude's stream-json stdout
// for synthetic auth/quota errors (model="<synthetic>" + top-level
// "error" field) and remembers the most recent human-readable text.
// Thread-safe; safe to compose with io.MultiWriter.
type synthErrorTap struct {
	mu      sync.Mutex
	pending []byte // current incomplete line
	latest  string // last detected error text
}

func newSynthErrorTap() *synthErrorTap { return &synthErrorTap{} }

func (t *synthErrorTap) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pending = append(t.pending, p...)
	for {
		i := bytes.IndexByte(t.pending, '\n')
		if i < 0 {
			break
		}
		line := t.pending[:i]
		t.pending = t.pending[i+1:]
		t.scanLine(line)
	}
	// Cap pending buffer at 1 MiB to bound memory if claude streams a
	// massive line without newlines (shouldn't happen with stream-json
	// but defensive).
	if len(t.pending) > 1<<20 {
		t.pending = t.pending[len(t.pending)-(1<<20):]
	}
	return len(p), nil
}

// scanLine inspects one stream-json line for the synthetic-error
// signature and updates `latest` when found.
func (t *synthErrorTap) scanLine(line []byte) {
	if len(line) == 0 || line[0] != '{' {
		return
	}
	// Cheap pre-filter: avoid JSON parse cost on lines that can't match.
	hasSynth := bytes.Contains(line, []byte(`"<synthetic>"`))
	hasErr := bytes.Contains(line, []byte(`"is_error":true`)) ||
		bytes.Contains(line, []byte(`"error":"`))
	if !hasSynth && !hasErr {
		return
	}
	var ev struct {
		Type    string `json:"type"`
		Error   string `json:"error,omitempty"`
		IsError bool   `json:"is_error,omitempty"`
		Result  string `json:"result,omitempty"`
		Message *struct {
			Model   string `json:"model"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"message,omitempty"`
	}
	if err := json.Unmarshal(line, &ev); err != nil {
		return
	}
	switch ev.Type {
	case "assistant":
		if ev.Message == nil || ev.Message.Model != "<synthetic>" {
			return
		}
		var text string
		for _, b := range ev.Message.Content {
			if b.Type == "text" && b.Text != "" {
				text = b.Text
				break
			}
		}
		if text == "" {
			text = ev.Error
		}
		if text != "" {
			t.latest = text
			if ev.Error != "" && ev.Error != text {
				t.latest = ev.Error + ": " + text
			}
		}
	case "result":
		if ev.IsError && ev.Result != "" {
			// Don't overwrite a more-specific assistant-turn error
			// already captured for the same session.
			if t.latest == "" {
				t.latest = ev.Result
			}
		}
	}
}

// last returns the most recent synthetic error text, or "" if none seen.
func (t *synthErrorTap) last() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.latest
}

// suffix returns a `" (claude: <text>)"` fragment suitable for appending
// to error wrappers, or "" if no synthetic error was captured. Used by
// Run() so the top-level error string carries the real reason — not
// just "exit status 1" — even when callers don't read the diagnostic
// block on stderr.
func (t *synthErrorTap) suffix() string {
	s := t.last()
	if s == "" {
		return ""
	}
	return " (claude: " + s + ")"
}

// streamParser returns a StreamParser wired to the budget tracker and any user callbacks.
func (l *Launcher) streamParser() *StreamParser {
	base := l.StreamCallbacks
	if base == nil {
		base = &StreamParser{}
	}

	// Wrap callbacks to also feed the budget tracker.
	if l.Budget != nil {
		origCost := base.OnCost
		base.OnCost = func(cu CostUpdate) {
			if cu.InputTokens > 0 || cu.OutputTokens > 0 {
				l.Budget.RecordTokens(cu.InputTokens + cu.OutputTokens)
			}
			if cu.CostUSD > 0 {
				l.Budget.RecordUSD(cu.CostUSD)
			}
			if origCost != nil {
				origCost(cu)
			}
		}

		origTool := base.OnToolCall
		base.OnToolCall = func(tc ToolCall) {
			l.Budget.RecordToolCall()
			if origTool != nil {
				origTool(tc)
			}
		}
	}

	return base
}

func (l *Launcher) buildPrompt(prompt string) string {
	var full string

	// Inject scope context if available.
	if l.ScopePath != "" {
		full += fmt.Sprintf("IMPORTANT: All tool calls must respect the engagement scope defined in %s. "+
			"Validate targets before any external calls.\n\n", l.ScopePath)
	}

	// Inject skills index (lightweight: names + descriptions only).
	if l.SkillsIndex != "" {
		full += l.SkillsIndex + "\n\n"
	}

	// Inject specific skill bodies (only the ones relevant to this invocation).
	for _, skill := range l.Skills {
		full += skill + "\n\n"
	}

	full += prompt
	return full
}

// preflight checks that required binaries (claude CLI, fieldkit-mcp) are
// available on PATH before attempting to launch. Returns an actionable error
// if anything is missing.
func (l *Launcher) preflight() error {
	var errs []error

	if _, err := exec.LookPath("claude"); err != nil {
		errs = append(errs, fmt.Errorf(
			"\"claude\" CLI not found on PATH\n"+
				"  Install: npm install -g @anthropic-ai/claude-code\n"+
				"  Docs:    https://docs.anthropic.com/en/docs/claude-code"))
	}

	bin := l.FieldkitBin
	if bin == "" {
		bin = "fieldkit-mcp"
	}
	if _, err := exec.LookPath(bin); err != nil {
		errs = append(errs, fmt.Errorf(
			"%q not found on PATH\n"+
				"  Install: go install github.com/resistanceisuseless/fieldkit-mcp@latest", bin))
	}

	if len(errs) > 0 {
		return fmt.Errorf("launcher: missing prerequisites:\n\n%w", errors.Join(errs...))
	}
	return nil
}

func (l *Launcher) stdout() io.Writer {
	if l.Stdout != nil {
		return l.Stdout
	}
	return os.Stdout
}

func (l *Launcher) stderr() io.Writer {
	if l.Stderr != nil {
		return l.Stderr
	}
	return os.Stderr
}
