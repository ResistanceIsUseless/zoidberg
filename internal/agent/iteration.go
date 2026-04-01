package agent

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// IterationResult captures the outcome of a single iteration (select → run → parse → store).
// Both the legacy Run() loop and future sub-agents use this.
type IterationResult struct {
	Tool           string         // tool that was selected and run
	Inserted       int            // new findings stored (post-dedup)
	FindingsByType map[string]int // entity_type → count
	Skipped        bool           // true if the iteration was skipped (guardrail block, no tools, etc.)
	SkipReason     string         // human-readable reason for skip
	Error          error          // non-nil if a fatal error occurred
}

// executeIteration runs a single tool iteration: select → guardrails → run → parse → store.
// It operates on the provided gap and agent context. This is the core reusable unit
// extracted from Agent.Run() so that both the legacy loop and sub-agents can call it.
//
// The caller is responsible for:
//   - building the AgentContext
//   - identifying the gap
//   - incrementing the iteration counter
//   - emitting cost_update events
//   - persisting session cost
func (a *Agent) executeIteration(
	ctx context.Context,
	sessionID string,
	agentCtx *AgentContext,
	gap *GapAnalysis,
) *IterationResult {
	result := &IterationResult{
		FindingsByType: make(map[string]int),
	}

	// ── 1. LLM selects tool ───────────────────────────────────────────
	decision, err := a.selectTool(ctx, agentCtx, gap)
	if err != nil {
		a.emit("error", EventError{Message: fmt.Sprintf("tool selection failed: %v", err)})
		log.Printf("[agent] Tool selection failed: %v", err)

		// Penalise hallucination lightly; count real failures toward abort.
		if isHallucination(err) {
			a.failTracker.RecordFailure("_llm_hallucination_"+gap.GapType, err.Error())
		} else {
			a.failTracker.RecordFailure("_llm_select", err.Error())
		}

		result.Skipped = true
		result.SkipReason = fmt.Sprintf("tool selection: %v", err)
		return result
	}

	result.Tool = decision.Tool
	log.Printf("[agent] Selected: %s — %s", decision.Tool, decision.Reason)

	// ── 2. Guardrail checks ───────────────────────────────────────────
	guardrails := defaultGuardrails()
	guardResult := ApplyGuardrails(decision, guardrails, agentCtx)
	if guardResult.Blocked {
		a.emit("error", EventError{
			Tool:    decision.Tool,
			Message: fmt.Sprintf("guardrail blocked: %s", guardResult.BlockedBy),
		})
		log.Printf("[agent] Guardrail BLOCKED tool %s: %s", decision.Tool, guardResult.BlockedBy)
		a.failTracker.RecordFailure(decision.Tool, "guardrail_blocked")
		result.Skipped = true
		result.SkipReason = fmt.Sprintf("guardrail blocked: %s", guardResult.BlockedBy)
		return result
	}
	for _, w := range guardResult.Warnings {
		a.emit("warning", EventWarning{Tool: decision.Tool, Message: w})
		log.Printf("[agent] Guardrail warning: %s", w)
	}

	// ── 3. Load manifest ──────────────────────────────────────────────
	manifest, err := a.registry.GetTool(decision.Tool)
	if err != nil {
		a.emit("error", EventError{
			Tool:    decision.Tool,
			Message: fmt.Sprintf("unknown tool: %v", err),
		})
		log.Printf("[agent] Unknown tool %s: %v", decision.Tool, err)
		result.Skipped = true
		result.SkipReason = fmt.Sprintf("unknown tool: %v", err)
		return result
	}

	// Emit tool_selected after manifest load so we can include the timeout budget.
	a.emit("tool_selected", EventToolSelected{
		Tool:       decision.Tool,
		Args:       decision.Args,
		Reason:     decision.Reason,
		TimeoutSec: manifest.Timeout,
	})

	// Ensure target is set.
	if decision.Args == nil {
		decision.Args = make(map[string]string)
	}
	if _, ok := decision.Args["target"]; !ok {
		decision.Args["target"] = agentCtx.Target
	}

	// Smart target resolution (IP/endpoint substitution from findings).
	a.resolveTargetForTool(sessionID, manifest, decision.Args)

	// ── 4. Execute tool (with optional target splitting) ──────────────
	// If the manifest has splitting enabled and the target is large enough,
	// fan out into parallel shards. Otherwise, fall through to normal retry.
	var runResult *tools.RunResult
	if splitResult := a.splitAndExecute(ctx, sessionID, manifest, decision); splitResult != nil {
		runResult = splitResult
	} else {
		runResult = a.executeToolWithRetry(ctx, sessionID, manifest, decision)
	}

	a.emit("tool_complete", EventToolComplete{
		Tool:       decision.Tool,
		DurationMs: runResult.Duration.Milliseconds(),
		ExitCode:   runResult.ExitCode,
	})

	if runResult.Error != nil {
		a.failTracker.RecordFailure(decision.Tool, runResult.Error.Error())
		a.yieldTracker.RecordZeroYield(decision.Tool, gap.GapType)

		// Emit a specific timeout event with actionable context, or a generic error.
		if isTimeout(runResult) {
			a.emit("tool_timeout", EventToolTimeout{
				Tool:       decision.Tool,
				Args:       decision.Args,
				TimeoutSec: int(runResult.Duration.Seconds()),
				Manifest:   manifest.Name,
			})
		} else {
			a.emit("error", EventError{
				Tool:    decision.Tool,
				Message: runResult.Error.Error(),
			})
		}

		log.Printf("[agent] Tool %s failed after retries: %v", decision.Tool, runResult.Error)
		a.saveToolRun(sessionID, decision, runResult, 0)
		result.Error = runResult.Error
		return result
	}

	// Tool succeeded — reset failure tracking.
	a.failTracker.RecordSuccess(decision.Tool)

	log.Printf("[agent] %s completed in %dms (exit=%d, stdout=%d bytes)",
		decision.Tool, runResult.Duration.Milliseconds(),
		runResult.ExitCode, len(runResult.Stdout))

	// ── 5. Parse + store ──────────────────────────────────────────────
	parsed := a.parser.Extract(manifest, runResult)
	findings := convertFindings(sessionID, decision.Tool, parsed)

	// ── 5a. Layer 1: Intelligence signal analysis ─────────────────────
	// Runs on every tool completion (cheap tier). Detects signals that
	// structural parsers missed — source exposure, auth surfaces, etc.
	// Replaces the conditional llm_review system with always-on analysis.
	signals, sigErr := a.analyzeOutputSignals(ctx, manifest, runResult, findings)
	if sigErr != nil {
		log.Printf("[intelligence] Signal analysis failed for %s: %v", decision.Tool, sigErr)
	} else if len(signals) > 0 {
		logSignals(decision.Tool, signals)
		signalFindings := signalsToFindings(sessionID, decision.Tool, signals)
		findings = append(findings, signalFindings...)

		a.emit("signals_detected", EventSignalsDetected{
			Tool:    decision.Tool,
			Count:   len(signals),
			Signals: signals,
		})
	}

	// ── 5b. Layer 2: Discovery engine ────────────────────────────────
	// Runs only when high-priority signals are detected. Recommends
	// objective-focused follow-up actions that get queued for selectTool().
	// Cost: ~$0.01 per invocation, only 1-5 times per session.
	if len(signals) > 0 {
		actions, discErr := a.evaluateDiscovery(ctx, signals, agentCtx)
		if discErr != nil {
			log.Printf("[discovery] Discovery engine failed for %s: %v", decision.Tool, discErr)
		} else if len(actions) > 0 {
			a.actionQueue.Push(actions...)
			log.Printf("[discovery] Queued %d follow-up actions (queue size: %d)",
				len(actions), a.actionQueue.Len())

			a.emit("discovery_actions", EventDiscoveryActions{
				Count:   len(actions),
				Actions: actions,
			})
		}
	}

	// Legacy LLM raw review — runs only if Layer 1 is disabled.
	// When intelligence is enabled, Layer 1 replaces this entirely.
	if !a.config.Intelligence.Enabled || !a.config.Intelligence.OutputProfiles {
		if manifest.Parsing.LLMReview != nil && manifest.Parsing.LLMReview.Enabled {
			if a.shouldReviewRaw(manifest, agentCtx) {
				extras, err := a.reviewRaw(ctx, manifest, runResult)
				if err != nil {
					log.Printf("[agent] Raw review failed for %s: %v", decision.Tool, err)
				} else {
					findings = append(findings, extras...)
				}
			}
		}
	}

	inserted, err := a.store.SaveFindings(sessionID, findings)
	if err != nil {
		log.Printf("[agent] Failed to save findings: %v", err)
	}

	// Ingest findings into the recon tree (hierarchical overlay).
	if len(findings) > 0 {
		if treeErr := a.store.IngestFindingsToTree(sessionID, findings, decision.Tool); treeErr != nil {
			log.Printf("[agent] Failed to ingest findings to recon tree: %v", treeErr)
		}
	}

	// ── 6. Yield tracking ─────────────────────────────────────────────
	if inserted == 0 {
		a.yieldTracker.RecordZeroYield(decision.Tool, gap.GapType)
		log.Printf("[agent] %s produced 0 new findings for gap %q", decision.Tool, gap.GapType)
	} else {
		a.yieldTracker.RecordYield(decision.Tool, gap.GapType, inserted)
		if a.yieldTracker.IsExhausted(decision.Tool, gap.GapType) {
			log.Printf("[agent] %s exhausted for gap %q (diminishing returns)", decision.Tool, gap.GapType)
		}
	}

	// Store tool run + raw output.
	runID := a.saveToolRun(sessionID, decision, runResult, inserted)
	if err := a.store.SaveRawOutput(runID, runResult.Stdout, runResult.Stderr); err != nil {
		log.Printf("[agent] Failed to save raw output: %v", err)
	}

	// ── 7. Reflection (self-evaluation) ──────────────────────────────
	// Reflect on failed or zero-yield runs to learn from mistakes.
	// Each reflection is a cheap-tier LLM call (~$0.001), so we only
	// invoke it when something went wrong to save costs.
	if runID > 0 && (inserted == 0 || runResult.ExitCode != 0) {
		entityCounts, ecErr := a.store.GetEntityCounts(sessionID)
		if ecErr != nil {
			log.Printf("[agent] Failed to get entity counts for reflection: %v", ecErr)
		} else {
			reflection, refErr := a.ReflectOnResult(ctx, decision, runResult, inserted, entityCounts)
			if refErr != nil {
				log.Printf("[agent] Reflection failed (non-fatal): %v", refErr)
			} else {
				if saveErr := a.store.SaveReflection(
					sessionID, runID, decision.Tool,
					reflection.QualityScore,
					reflection.Issues, reflection.Suggestions,
					reflection.ShouldRetry, reflection.YieldEstimate,
				); saveErr != nil {
					log.Printf("[agent] Failed to save reflection: %v", saveErr)
				} else {
					log.Printf("[agent] Reflection saved for %s (quality=%.2f, retry=%v)",
						decision.Tool, reflection.QualityScore, reflection.ShouldRetry)
				}
			}
		}
	}

	// Populate result.
	result.Inserted = inserted
	result.FindingsByType = countByType(findings)

	a.emit("findings_new", EventFindingsNew{
		Count: inserted,
		Types: result.FindingsByType,
	})

	return result
}

// executeToolWithRetry runs a tool with the configured retry count.
// Extracted so both executeIteration and executeSingleTool (concurrent.go) can share it.
func (a *Agent) executeToolWithRetry(
	ctx context.Context,
	sessionID string,
	manifest *tools.ToolManifest,
	decision *ToolDecision,
) *tools.RunResult {
	var result *tools.RunResult
	maxAttempts := a.failTracker.MaxRetries() + 1

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		result = a.runTool(ctx, sessionID, manifest, decision.Args)

		if result.Error == nil || ctx.Err() != nil {
			break
		}

		// Don't retry timeouts — repeating the same command will just timeout again.
		if isTimeout(result) {
			break
		}

		if attempt < maxAttempts {
			log.Printf("[agent] Tool %s failed (attempt %d/%d): %v — retrying in 2s",
				decision.Tool, attempt, maxAttempts, result.Error)
			a.emit("error", EventError{
				Tool:    decision.Tool,
				Message: fmt.Sprintf("attempt %d/%d failed: %v (retrying)", attempt, maxAttempts, result.Error),
			})
			select {
			case <-time.After(2 * time.Second):
			case <-ctx.Done():
				return result
			}
		}
	}

	return result
}

// isHallucination checks if a tool selection error is an LLM hallucination
// (picked a tool not in the available set) vs a real API/LLM failure.
func isHallucination(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "not in the available set") ||
		strings.Contains(msg, "not available") ||
		strings.Contains(msg, "which is not available")
}

// isTimeout checks if a tool run result represents a timeout.
func isTimeout(result *tools.RunResult) bool {
	if result == nil || result.Error == nil {
		return false
	}
	return result.ExitCode == -1 && strings.Contains(result.Error.Error(), "timeout")
}
