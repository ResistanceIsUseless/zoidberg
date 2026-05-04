package solver

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/budget"
	"github.com/ResistanceIsUseless/zoidberg/internal/launcher"
)

// RestartConfig controls when and how the solver restarts Claude Code sessions.
type RestartConfig struct {
	// MaxTurnsPerSession limits turns before compressing and restarting.
	// 0 = no restart (default for simple sessions).
	MaxTurnsPerSession int

	// MaxTokensBeforeRestart triggers restart when cumulative tokens reach this.
	// This prevents context window exhaustion.
	MaxTokensBeforeRestart int
}

// SessionState tracks the current solver session for restart decisions.
type SessionState struct {
	Iteration     int
	TurnCount     int
	TokensUsed    int
	Findings      []Finding
	ConversationLog []string // summary of key events/findings per turn
}

// ShouldRestart returns true if the session should be compressed and restarted.
func (rc RestartConfig) ShouldRestart(state SessionState) bool {
	if rc.MaxTurnsPerSession > 0 && state.TurnCount >= rc.MaxTurnsPerSession {
		return true
	}
	if rc.MaxTokensBeforeRestart > 0 && state.TokensUsed >= rc.MaxTokensBeforeRestart {
		return true
	}
	return false
}

// RunWithRestart executes a solver session with automatic restart support.
// When the session reaches restart thresholds, it compresses context and
// spawns a fresh Claude Code session with the compressed history.
func RunWithRestart(ctx context.Context, cfg Config, restartCfg RestartConfig) (Result, error) {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}

	if restartCfg.MaxTurnsPerSession == 0 && restartCfg.MaxTokensBeforeRestart == 0 {
		// No restart configured — run single session.
		return Run(ctx, cfg)
	}

	// Track state across restart iterations.
	state := SessionState{
		Findings: cfg.Findings,
	}
	var allResults []Result

	tracker := budget.NewTracker(cfg.BudgetLimit)
	maxIterations := 10 // safety cap on restarts

	for i := 0; i < maxIterations; i++ {
		state.Iteration = i

		// Build prompt with compressed context from prior iterations.
		var prompt string
		if i == 0 {
			prompt = buildGoalPrompt(cfg.Goal, cfg.Target)
		} else {
			prompt = buildRestartPrompt(cfg.Goal, cfg.Target, state)
		}

		// Check remaining budget.
		if tracker.Check() == budget.Exceeded {
			log.Info("budget exceeded — stopping restart loop")
			break
		}

		log.Info("solver session starting",
			"iteration", i,
			"prior_turns", state.TurnCount,
			"prior_tokens", state.TokensUsed,
		)

		// Build skill contents.
		var skillContents []string
		for _, s := range cfg.Skills {
			skillContents = append(skillContents, s.Content)
		}

		// Track turns in this session via stream callbacks.
		sessionTurns := 0
		sessionTokens := 0

		l := &launcher.Launcher{
			FieldkitBin: cfg.FieldkitBin,
			ScopePath:   cfg.ScopePath,
			AuditDir:    cfg.AuditDir,
			Skills:      skillContents,
			Budget:      tracker,
			StreamCallbacks: &launcher.StreamParser{
				OnTurn: func(t launcher.Turn) {
					sessionTurns++
					summary := summarizeTurn(t)
					if summary != "" {
						state.ConversationLog = append(state.ConversationLog, summary)
					}
				},
				OnCost: func(cu launcher.CostUpdate) {
					sessionTokens += cu.InputTokens + cu.OutputTokens
				},
			},
		}

		runErr := l.Run(ctx, prompt)

		state.TurnCount += sessionTurns
		state.TokensUsed += sessionTokens

		// Capture partial result.
		tokens, usd, toolCalls, elapsed := tracker.Snapshot()
		partialResult := Result{
			Goal:         cfg.Goal,
			Target:       cfg.Target,
			TokensUsed:   tokens,
			CostUSD:      usd,
			ToolCalls:    toolCalls,
			Elapsed:      elapsed,
			BudgetStatus: tracker.Check(),
		}

		if runErr != nil {
			if ctx.Err() != nil {
				partialResult.Summary = "Session cancelled"
				allResults = append(allResults, partialResult)
				break
			}
			if tracker.Check() == budget.Exceeded {
				partialResult.Summary = "Session terminated: budget exceeded"
				allResults = append(allResults, partialResult)
				break
			}
			partialResult.Summary = fmt.Sprintf("Session error: %v", runErr)
			allResults = append(allResults, partialResult)
			break
		}

		partialResult.Completed = true
		allResults = append(allResults, partialResult)

		// Check if we should restart.
		if !restartCfg.ShouldRestart(state) {
			log.Info("session completed without needing restart")
			break
		}

		log.Info("restarting solver session",
			"iteration", i+1,
			"turns_so_far", state.TurnCount,
			"tokens_so_far", state.TokensUsed,
		)
	}

	// Merge results.
	if len(allResults) == 0 {
		return Result{Goal: cfg.Goal, Target: cfg.Target}, fmt.Errorf("solver: no sessions completed")
	}

	final := allResults[len(allResults)-1]
	final.Summary = fmt.Sprintf("Completed after %d session(s): %s", len(allResults), final.Summary)

	// Run validator hook on accumulated findings.
	if cfg.ChainsDir != "" && len(state.Findings) > 0 {
		vh := &ValidatorHook{
			ChainsDir: cfg.ChainsDir,
			ScopePath: cfg.ScopePath,
			Logger:    log,
		}
		final.ValidatorResults = vh.Validate(ctx, state.Findings, cfg.Target)
	}

	return final, nil
}

// buildRestartPrompt creates a continuation prompt with compressed context.
func buildRestartPrompt(goal, target string, state SessionState) string {
	var b strings.Builder

	fmt.Fprintf(&b, `You are continuing a GOAL mode investigation. This is session restart #%d.

**Goal:** %s
**Target:** %s

## Prior Session Summary

The previous session(s) covered %d turns and used %d tokens.
`, state.Iteration, goal, target, state.TurnCount, state.TokensUsed)

	if len(state.ConversationLog) > 0 {
		b.WriteString("\n### Key Events\n\n")
		// Include last N events to stay within reasonable context.
		events := state.ConversationLog
		if len(events) > 20 {
			events = events[len(events)-20:]
		}
		for _, ev := range events {
			fmt.Fprintf(&b, "- %s\n", ev)
		}
	}

	if len(state.Findings) > 0 {
		b.WriteString("\n### Findings So Far\n\n")
		for _, f := range state.Findings {
			fmt.Fprintf(&b, "- [%s] %s param=%s\n", f.Class, f.URL, f.Param)
		}
	}

	b.WriteString(`
## Instructions

Continue investigating from where the previous session left off.
Do not repeat work already done. Focus on unexplored areas.
Document any new findings clearly.
`)

	return b.String()
}

// summarizeTurn extracts a brief summary from a turn's content.
func summarizeTurn(t launcher.Turn) string {
	for _, block := range t.Content {
		if block.Type == "text" && len(block.Text) > 0 {
			text := block.Text
			if len(text) > 200 {
				text = text[:197] + "..."
			}
			return text
		}
		if block.Type == "tool_use" {
			return fmt.Sprintf("Called tool: %s", block.Name)
		}
	}
	return ""
}
