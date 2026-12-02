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
	RawOutput      []byte         // raw tool stdout (for AI review — Change 7)
	OutputSummary  string         // LLM-compressed digest of tool output for context injection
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
			a.failTracker.RecordFailure("_llm_hallucination", err.Error())
		} else {
			a.failTracker.RecordFailure("_llm_select", err.Error())
		}

		result.Skipped = true
		result.SkipReason = fmt.Sprintf("tool selection: %v", err)
		return result
	}

	return a.executeWithDecision(ctx, sessionID, agentCtx, gap, decision)
}

// executePlanIteration runs a single plan-guided iteration with a pre-selected
// tool decision. Skips the LLM tool selection step (step 1) and goes straight
// to guardrails → run → parse → store. Used by the plan-guided execution path
// in the main agent loop.
//
// When the plan step has a TargetFilter, it resolves matching findings from
// the store and narrows the decision's target arg accordingly.
func (a *Agent) executePlanIteration(
	ctx context.Context,
	sessionID string,
	agentCtx *AgentContext,
	gap *GapAnalysis,
	decision *ToolDecision,
	step *PlanStep,
) *IterationResult {
	// Apply target filter from the plan step if set.
	if step != nil && step.TargetFilter != "" {
		filtered, err := a.store.FindingsMatching(sessionID, []string{step.TargetFilter})
		if err != nil {
			log.Printf("[planner] target filter query failed: %v", err)
		} else if len(filtered) > 0 {
			// Replace target with comma-separated filtered values.
			if decision.Args == nil {
				decision.Args = make(map[string]string)
			}
			decision.Args["target"] = strings.Join(filtered, ",")
			log.Printf("[planner] Step %q: filtered %d targets matching %q",
				step.Phase, len(filtered), step.TargetFilter)
		} else {
			log.Printf("[planner] Step %q: no findings match filter %q — using session target",
				step.Phase, step.TargetFilter)
		}
	}
	return a.executeWithDecision(ctx, sessionID, agentCtx, gap, decision)
}

// executeWithDecision runs steps 2-7 of the iteration pipeline with a known
// tool decision. This is the shared core for both gap-heuristic iterations
// (where selectTool provides the decision) and plan-guided iterations
// (where selectToolForStep provides it).
func (a *Agent) executeWithDecision(
	ctx context.Context,
	sessionID string,
	agentCtx *AgentContext,
	gap *GapAnalysis,
	decision *ToolDecision,
) *IterationResult {
	result := &IterationResult{
		FindingsByType: make(map[string]int),
	}

	result.Tool = decision.Tool

	// ── 2. Guardrail checks ───────────────────────────────────────────
	guardrails := defaultGuardrails()
	guardResult := ApplyGuardrails(decision, guardrails, agentCtx)
	if guardResult.Blocked {
		a.emit("error", EventError{
			Tool:    decision.Tool,
			Message: fmt.Sprintf("guardrail blocked: %s", guardResult.BlockedBy),
		})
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

	if reason := subdomainEnumeratorTargetError(agentCtx.Target, decision.Args["target"], manifest); reason != "" {
		a.emit("error", EventError{Tool: decision.Tool, Message: reason})
		a.failTracker.RecordFailure(decision.Tool, "subdomain_target_blocked")
		a.recordBadDecision(sessionID, decision, reason)
		result.Skipped = true
		result.SkipReason = reason
		return result
	}

	// Smart target resolution (IP/endpoint substitution from findings).
	a.resolveTargetForTool(sessionID, manifest, decision.Args)

	// ── 3a. Input type validation ─────────────────────────────────────
	// Generalised check: does the target type match what the tool requires?
	// This supersedes the old isSubdomainTool/looksLikeIP special case.
	if target := decision.Args["target"]; target != "" {
		if valErr := tools.ValidateToolInput(manifest, target); valErr != nil {
			a.emit("error", EventError{
				Tool:    decision.Tool,
				Message: fmt.Sprintf("input validation: %v", valErr),
			})
			a.failTracker.RecordFailure(decision.Tool, "input_type_mismatch")
			// Record bad decision for cheap-LLM feedback loop (Change 0.5).
			a.recordBadDecision(sessionID, decision, valErr.Error())
			result.Skipped = true
			result.SkipReason = fmt.Sprintf("input validation: %v", valErr)
			return result
		}
	}

	// ── 3b. Scope guardrails (Change 4) ──────────────────────────────
	// Validate that all targets are within the defined scope and that
	// destructive tools are allowed before executing.
	if a.scope != nil {
		if scopeErr := a.scope.CheckDecision(decision, manifest); scopeErr != nil {
			a.emit("error", EventError{
				Tool:    decision.Tool,
				Message: fmt.Sprintf("scope blocked: %v", scopeErr),
			})
			a.failTracker.RecordFailure(decision.Tool, "scope_blocked")
			a.recordBadDecision(sessionID, decision, scopeErr.Error())
			result.Skipped = true
			result.SkipReason = fmt.Sprintf("scope blocked: %v", scopeErr)
			return result
		}
	}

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
				Tool:        decision.Tool,
				Args:        decision.Args,
				TimeoutSec:  int(runResult.Duration.Seconds()),
				Manifest:    manifest.Name,
				TimeoutTips: manifest.TimeoutTips,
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

	// ── 5. Parse + store ──────────────────────────────────────────────
	parsed := a.parser.Extract(manifest, runResult)
	findings := convertFindings(sessionID, decision.Tool, parsed)

	// ── 5a0. Pattern scanner (pre-filter) ────────────────────────────
	// Runs compiled regexes against raw output for fast, deterministic
	// detection of known secrets, error messages, and infrastructure.
	// Zero LLM cost. Signals merge into the same pipeline as Layer 1.
	var signals []Signal
	if a.patternScanner != nil && len(runResult.Stdout) > 0 {
		patternSignals := a.patternScanner.ScanOutput(runResult.Stdout, patternScanMaxBytes)
		if len(patternSignals) > 0 {
			signals = append(signals, patternSignals...)
			log.Printf("[patterns] %s: %d pattern matches detected", decision.Tool, len(patternSignals))
		}
	}

	// ── 5a. Layer 1: Intelligence signal analysis ─────────────────────
	// Runs on every tool completion (cheap tier). Detects signals that
	// structural parsers missed — source exposure, auth surfaces, etc.
	// Replaces the conditional llm_review system with always-on analysis.
	llmSignals, sigErr := a.analyzeOutputSignals(ctx, manifest, runResult, findings)
	if sigErr != nil {
		log.Printf("[intelligence] Signal analysis failed for %s: %v", decision.Tool, sigErr)
	} else if len(llmSignals) > 0 {
		logSignals(decision.Tool, llmSignals)
		signals = append(signals, llmSignals...)
	}

	// Emit combined signals (pattern + LLM) and convert to findings.
	if len(signals) > 0 {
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

	// ── 5a1. Adversarial validation (Cloudflare VVS pattern) ─────────
	// Filters high/critical findings through an independent LLM (validate
	// tier, different provider) to reject false positives before storage.
	findings = a.adversarialValidate(ctx, findings, decision.Tool, runResult.Stdout)

	// ── 5. Graph emission (tool-specific emitter) ───────────────────
	// If a tool-specific emitter exists, emit raw output directly to the
	// graph. This produces richer data (cyclical triggers, unique headers,
	// proper stage assignment) than the generic mapper. When an emitter
	// runs, we skip the generic mapper in SaveFindings to avoid duplication.
	emitterRan := a.writer.EmitRawToGraph(sessionID, decision.Tool, runResult.Stdout)

	var inserted int
	if emitterRan {
		inserted, err = a.writer.SaveFindingsSkipGraph(sessionID, findings)
	} else {
		inserted, err = a.writer.SaveFindings(sessionID, findings)
	}
	if err != nil {
		log.Printf("[agent] Failed to save findings: %v", err)
	}

	// ── 5c. Entity synthesis (TLS endpoints + backward edges) ────────
	// Derives tls_endpoint entities from HTTPS services and subdomain
	// entities from PTR records, URL hostnames, and JS-referenced hosts.
	if len(findings) > 0 {
		existingSubs, existingTLS := a.loadExistingEntitySets(sessionID)
		synthetic := synthesizeEntities(sessionID, decision.Tool, findings, existingSubs, existingTLS, agentCtx.Target)
		if len(synthetic) > 0 {
			synthInserted, synthErr := a.writer.SaveFindings(sessionID, synthetic)
			if synthErr != nil {
				log.Printf("[agent] Failed to save synthetic entities: %v", synthErr)
			} else {
				inserted += synthInserted
			}
			// Include synthetic findings in tree ingestion below.
			findings = append(findings, synthetic...)
		}
	}

	// Ingest findings into the recon tree (hierarchical overlay).
	if len(findings) > 0 {
		if treeErr := a.writer.IngestFindingsToTree(sessionID, findings, decision.Tool); treeErr != nil {
			log.Printf("[agent] Failed to ingest findings to recon tree: %v", treeErr)
		}
	}

	// ── 5d. CVE-aware search routing ─────────────────────────────────
	// Scan findings for CVE identifiers and auto-queue verification
	// actions (nuclei CVE templates, NVD lookups) for any new CVEs.
	if len(findings) > 0 {
		if routed := a.routeCVEs(sessionID, findings, agentCtx.Target); routed > 0 {
			log.Printf("[cve-routing] %d new CVE(s) detected and queued for verification", routed)
		}
	}

	// ── 6. Yield tracking ─────────────────────────────────────────────
	if inserted == 0 {
		a.yieldTracker.RecordZeroYield(decision.Tool, gap.GapType)
	} else {
		a.yieldTracker.RecordYield(decision.Tool, gap.GapType, inserted)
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
				}
			}
		}
	}

	// ── 8. Output compression ─────────────────────────────────────────
	// Summarize the tool output for the next iteration's context window.
	// This gives the LLM a meaningful digest of what was found instead of
	// just a findings count, improving tool selection quality.
	result.OutputSummary = a.compressToolOutput(ctx, decision.Tool, runResult.Stdout, findings)

	// Populate result.
	result.Inserted = inserted
	result.FindingsByType = countByType(findings)
	result.RawOutput = runResult.Stdout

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
