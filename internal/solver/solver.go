// Package solver implements a supervised goal-directed agent loop.
// The operator sets a goal, Claude Code investigates, zoidberg enforces
// budget/scope, and the solver evaluates goal completion.
package solver

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/budget"
	"github.com/ResistanceIsUseless/zoidberg/internal/launcher"
	"github.com/ResistanceIsUseless/zoidberg/internal/skills"
)

// Config holds solver session parameters.
type Config struct {
	Goal      string
	Target    string
	ScopePath string

	// Budget limits for this solver session.
	BudgetLimit budget.Limit

	// Skills to inject into the Claude Code session.
	Skills []skills.Skill

	// FieldkitBin path (optional, defaults to PATH lookup).
	FieldkitBin string

	// AuditDir for audit logging (optional).
	AuditDir string

	// LootSeedPath is the pre-flight roster JSONL forwarded to
	// fieldkit-mcp via FIELDKIT_LOOT_SEED. Optional; empty disables
	// pre-seeded loot.
	LootSeedPath string

	// ChainsDir is the directory containing validator chains.
	// When set, the solver auto-validates findings after completion.
	ChainsDir string

	// Findings to validate after the solver session completes.
	// Can be populated by stream parsing or passed in directly.
	Findings []Finding

	// StreamCallbacks receives parsed Claude Code stream events
	// (tool calls, turns, cost updates, final result) as they arrive.
	// Used by chat-mode (internal/channel) to translate solver events
	// into the agent.Event shape so the existing Discord relay and
	// WebUI sink keep working without knowing the underlying mechanism.
	// Optional — when nil, no events are forwarded.
	StreamCallbacks *launcher.StreamParser

	// Stdout and Stderr override the launcher's default os.Stdout/
	// os.Stderr destinations for Claude Code's process output. Chat-mode
	// sets these to a discard or log writer so subprocess output doesn't
	// leak into the Discord bot's terminal. Optional.
	Stdout io.Writer
	Stderr io.Writer

	// ClaudeBaseURL, when non-empty, is exported as ANTHROPIC_BASE_URL in
	// the claude subprocess environment so Claude Code targets an
	// Anthropic-compatible endpoint (Azure AI Foundry, Bedrock proxy, …)
	// instead of api.anthropic.com. Pairs with ClaudeAPIKey. Sourced
	// from config.yaml `solver.claude.base_url`.
	ClaudeBaseURL string

	// ClaudeAPIKey, when non-empty, overrides ANTHROPIC_API_KEY for the
	// claude subprocess only. Lets a deployment scope Claude Code at a
	// specific key (e.g. the Azure resource key) without mutating the
	// operator's shell. Resolved upstream from
	// config.yaml `solver.claude.api_key_env` (env-var indirection so
	// secrets stay out of the YAML).
	ClaudeAPIKey string

	// Logger (optional, defaults to slog.Default).
	Logger *slog.Logger
}

// Result captures the outcome of a solver session.
type Result struct {
	Goal             string
	Target           string
	Completed        bool
	Summary          string
	TokensUsed       int
	CostUSD          float64
	ToolCalls        int
	Elapsed          time.Duration
	BudgetStatus     budget.Status
	ValidatorResults []ValidatorResult // populated if validator hook ran
}

// Run executes a supervised solver session with automatic context compression
// and restart limits.
func Run(ctx context.Context, cfg Config) (Result, error) {
	return RunWithRestart(ctx, cfg, RestartConfig{
		MaxTurnsPerSession:     15,
		MaxTokensBeforeRestart: 100_000,
	})
}

// runSingleSession executes one Claude Code session without restart handling.
func runSingleSession(ctx context.Context, cfg Config) (Result, error) {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}

	result := Result{
		Goal:   cfg.Goal,
		Target: cfg.Target,
	}

	if cfg.Goal == "" {
		return result, fmt.Errorf("solver: goal is required")
	}
	if cfg.Target == "" {
		return result, fmt.Errorf("solver: target is required")
	}

	goalSkills, err := loadRequiredGoalSkills(cfg.Skills)
	if err != nil {
		return result, err
	}

	// Initialize budget tracker.
	tracker := budget.NewTracker(cfg.BudgetLimit)

	// Cancel context on budget exceeded.
	solverCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	tracker.OnStatusChange(func(old, new budget.Status) {
		log.Info("budget status change",
			"from", old.String(),
			"to", new.String(),
		)
		if new == budget.Exceeded {
			log.Warn("budget exceeded — cancelling solver session")
			cancel()
		}
	})

	// Build skills index for the prompt (progressive disclosure:
	// only names + descriptions, not full bodies).
	skillsIndex := skills.SkillsIndex(cfg.Skills)

	// Build goal-directed prompt.
	prompt := buildGoalPrompt(cfg.Goal, cfg.Target, goalSkills)

	// Choose stdout/stderr — chat-mode passes io.Discard or a log writer
	// to keep Claude Code's subprocess output off the bot's terminal.
	stdout := cfg.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	// Configure launcher with budget tracking and optional stream callbacks.
	// When StreamCallbacks is set, chat-mode receives live tool/cost/result
	// events and translates them into agent.Event for Discord + WebUI relay.
	l := &launcher.Launcher{
		FieldkitBin:     cfg.FieldkitBin,
		ScopePath:       cfg.ScopePath,
		AuditDir:        cfg.AuditDir,
		LootSeedPath:    cfg.LootSeedPath,
		SkillsIndex:     skillsIndex,
		Budget:          tracker,
		BaseURL:         cfg.ClaudeBaseURL,
		APIKey:          cfg.ClaudeAPIKey,
		StreamCallbacks: cfg.StreamCallbacks,
		Stdout:          stdout,
		Stderr:          stderr,
	}

	log.Info("solver starting",
		"goal", cfg.Goal,
		"target", cfg.Target,
		"budget_usd", cfg.BudgetLimit.MaxUSD,
		"budget_tokens", cfg.BudgetLimit.MaxTokens,
	)

	// Run Claude Code.
	runErr := l.Run(solverCtx, prompt)

	// Collect results.
	tokens, usd, toolCalls, elapsed := tracker.Snapshot()
	result.TokensUsed = tokens
	result.CostUSD = usd
	result.ToolCalls = toolCalls
	result.Elapsed = elapsed
	result.BudgetStatus = tracker.Check()

	if runErr != nil {
		if solverCtx.Err() != nil && result.BudgetStatus == budget.Exceeded {
			result.Summary = "Session terminated: budget exceeded"
			log.Warn("solver session ended by budget",
				"tokens", tokens, "usd", usd, "tool_calls", toolCalls)
			return result, nil // budget exceeded is not an error — it's expected behavior
		}
		return result, fmt.Errorf("solver: %w", runErr)
	}

	result.Completed = true
	result.Summary = "Session completed within budget"

	// Run validator hook if chains dir and findings are available.
	findings := cfg.Findings
	if cfg.ChainsDir != "" && len(findings) == 0 {
		findings = loadValidationFindings(cfg, log)
	}
	if cfg.ChainsDir != "" && len(findings) > 0 {
		log.Info("running validator hook", "findings", len(findings), "chains_dir", cfg.ChainsDir)
		vh := &ValidatorHook{
			ChainsDir: cfg.ChainsDir,
			ScopePath: cfg.ScopePath,
			Logger:    log,
		}
		// Use parent context (not solverCtx) since Claude Code is done.
		result.ValidatorResults = vh.Validate(ctx, findings, cfg.Target)

		confirmed := 0
		for _, vr := range result.ValidatorResults {
			if vr.Confirmed {
				confirmed++
			}
		}
		log.Info("validator hook complete",
			"tested", len(result.ValidatorResults),
			"confirmed", confirmed,
		)
	}

	log.Info("solver complete",
		"tokens", tokens,
		"usd", fmt.Sprintf("$%.4f", usd),
		"tool_calls", toolCalls,
		"elapsed", elapsed.Round(time.Second),
	)

	return result, nil
}

func loadRequiredGoalSkills(skillSet []skills.Skill) (string, error) {
	required := []string{
		"pentest-investigation-playbook",
		"scope-validate-before-action",
	}
	sections := make([]string, 0, len(required))
	for _, name := range required {
		skill := skills.FindSkill(skillSet, name)
		if skill == nil {
			return "", fmt.Errorf("solver: required skill %q is not available", name)
		}
		if err := skill.LoadBody(); err != nil {
			return "", fmt.Errorf("solver: load required skill %q: %w", name, err)
		}
		if strings.TrimSpace(skill.Content) == "" {
			return "", fmt.Errorf("solver: required skill %q has an empty body", name)
		}
		sections = append(sections, fmt.Sprintf("### %s\n\n%s", name, skill.Content))
	}
	return strings.Join(sections, "\n\n"), nil
}

func buildGoalPrompt(goal, target, skillBodies string) string {
	return fmt.Sprintf(`You are operating in GOAL mode. Your objective:

**Goal:** %s
**Target:** %s

## Standing investigation skills

Apply the following skill guidance throughout the session:

%s

## Required investigation discipline

%s

Begin investigation.`, goal, target, skillBodies, goalLoopDiscipline)
}

const goalLoopDiscipline = `- Treat the stated goal and its explicit success criteria as the done condition. Verify the evidence before claiming success; if the goal cannot be completed, stop and explain the blocker.
- Do not repeat the same tool with the same target and arguments when it produced no new information. Track unproductive actions and choose a different approach.
- Check $AUDIT_DIR/findings.jsonl after each investigation turn. If four consecutive turns append no new finding, stop and summarize the work instead of continuing until the budget is exhausted.
- For a hostname target, perform DNS enumeration before any other network action. Do not start HTTP or port scanning until the DNS step is complete.
- Never rewrite the user's target: do not replace a subdomain with its parent or a hostname with a resolved IP. If a tool cannot accept the target as provided, skip it or choose a compatible tool.
- Web/HTTP tools must use DNS hostnames, never bare IPs. Never use curl against a bare IP; preserve the hostname for Host and SNI routing.
- Validate every target against the engagement scope before using a tool. For IP or repository targets, skip the hostname-specific DNS workflow.`

// WriteResultMarkdown writes a solver result to a markdown file in the given directory.
func WriteResultMarkdown(dir string, r Result) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	path := filepath.Join(dir, fmt.Sprintf("solver-%s.md", time.Now().Format("20060102-150405")))
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	fmt.Fprintf(f, "# Solver Session Result\n\n")
	fmt.Fprintf(f, "**Goal:** %s  \n", r.Goal)
	fmt.Fprintf(f, "**Target:** %s  \n", r.Target)
	fmt.Fprintf(f, "**Completed:** %v  \n", r.Completed)
	fmt.Fprintf(f, "**Budget Status:** %s  \n\n", r.BudgetStatus.String())
	fmt.Fprintf(f, "## Resource Usage\n\n")
	fmt.Fprintf(f, "| Metric | Value |\n|--------|-------|\n")
	fmt.Fprintf(f, "| Tokens | %d |\n", r.TokensUsed)
	fmt.Fprintf(f, "| Cost | $%.4f |\n", r.CostUSD)
	fmt.Fprintf(f, "| Tool Calls | %d |\n", r.ToolCalls)
	fmt.Fprintf(f, "| Elapsed | %s |\n", r.Elapsed.Round(time.Second))
	fmt.Fprintf(f, "\n## Summary\n\n%s\n", r.Summary)

	return nil
}
