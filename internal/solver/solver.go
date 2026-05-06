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

	// Logger (optional, defaults to slog.Default).
	Logger *slog.Logger
}

// Result captures the outcome of a solver session.
type Result struct {
	Goal              string
	Target            string
	Completed         bool
	Summary           string
	TokensUsed        int
	CostUSD           float64
	ToolCalls         int
	Elapsed           time.Duration
	BudgetStatus      budget.Status
	ValidatorResults  []ValidatorResult // populated if validator hook ran
}

// Run executes a supervised solver session. It:
// 1. Builds a goal-directed prompt with scope and skills
// 2. Launches Claude Code with budget tracking
// 3. Monitors budget, cancels on exceeded
// 4. Returns results with goal completion assessment
func Run(ctx context.Context, cfg Config) (Result, error) {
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
	prompt := buildGoalPrompt(cfg.Goal, cfg.Target)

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
		SkillsIndex:     skillsIndex,
		Budget:          tracker,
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
	if cfg.ChainsDir != "" && len(cfg.Findings) > 0 {
		log.Info("running validator hook", "findings", len(cfg.Findings), "chains_dir", cfg.ChainsDir)
		vh := &ValidatorHook{
			ChainsDir: cfg.ChainsDir,
			ScopePath: cfg.ScopePath,
			Logger:    log,
		}
		// Use parent context (not solverCtx) since Claude Code is done.
		result.ValidatorResults = vh.Validate(ctx, cfg.Findings, cfg.Target)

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

func buildGoalPrompt(goal, target string) string {
	return fmt.Sprintf(`You are operating in GOAL mode. Your objective:

**Goal:** %s
**Target:** %s

Instructions:
1. Investigate the target methodically toward the stated goal.
2. Use available tools (fieldkit-mcp) to gather information.
3. Stay within the engagement scope — all targets must be validated.
4. Document findings clearly as you go.
5. When you believe the goal is achieved or cannot be achieved with available information, state your conclusion.

Begin investigation.`, goal, target)
}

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
