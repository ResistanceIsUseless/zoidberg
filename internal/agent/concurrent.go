package agent

import (
	"context"
	"fmt"
	"log"
	"sync"

	"golang.org/x/sync/errgroup"

	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// concurrentResult captures the outcome of one concurrent tool run.
type concurrentResult struct {
	decision *ToolDecision
	manifest *tools.ToolManifest
	result   *tools.RunResult
	findings []store.Finding
	inserted int    // post-dedup count actually saved to store
	gapType  string // the gap this tool was selected for (for yield tracking)
}

// runConcurrent executes multiple tool decisions in parallel and returns
// all results. Each tool runs in its own goroutine with panic recovery.
// Failures are recorded but don't stop other tools from completing.
func (a *Agent) runConcurrent(
	ctx context.Context,
	sessionID string,
	decisions []*ToolDecision,
	agentCtx *AgentContext,
) []concurrentResult {
	if len(decisions) == 0 {
		return nil
	}

	// If only one decision, don't bother with errgroup overhead.
	if len(decisions) == 1 {
		cr := a.executeSingleTool(ctx, sessionID, decisions[0], agentCtx)
		if cr != nil {
			return []concurrentResult{*cr}
		}
		return nil
	}

	var (
		mu      sync.Mutex
		results []concurrentResult
	)

	g, gctx := errgroup.WithContext(ctx)

	for _, dec := range decisions {
		dec := dec // capture loop variable
		g.Go(func() (err error) {
			// Panic recovery — a panicking tool must not crash the process.
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[agent] PANIC in concurrent tool %s: %v", dec.Tool, r)
					a.emit("error", EventError{
						Tool:    dec.Tool,
						Message: fmt.Sprintf("panic: %v", r),
					})
					a.failTracker.RecordFailure(dec.Tool, fmt.Sprintf("panic: %v", r))
				}
			}()

			cr := a.executeSingleTool(gctx, sessionID, dec, agentCtx)
			if cr != nil {
				mu.Lock()
				results = append(results, *cr)
				mu.Unlock()
			}
			// Always return nil — we don't want one tool failure
			// to cancel others via errgroup.
			return nil
		})
	}

	_ = g.Wait() // errors are always nil per above
	return results
}

// executeSingleTool runs one tool through the full iteration pipeline and
// returns the result. Uses executeToolWithRetry (shared with the main agent
// loop) and runs all intelligence layers: pattern scanner, Layer 1 signal
// analysis, Layer 2 discovery engine, entity synthesis, and recon tree ingestion.
//
// Returns nil if the tool could not be loaded or execution failed.
func (a *Agent) executeSingleTool(
	ctx context.Context,
	sessionID string,
	decision *ToolDecision,
	agentCtx *AgentContext,
) *concurrentResult {
	manifest, err := a.registry.GetTool(decision.Tool)
	if err != nil {
		a.emit("error", EventError{
			Tool:    decision.Tool,
			Message: "unknown tool: " + err.Error(),
		})
		log.Printf("[agent] Unknown tool %s: %v", decision.Tool, err)
		return nil
	}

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
		return nil
	}

	// Smart target resolution (same as main iteration path).
	a.resolveTargetForTool(sessionID, manifest, decision.Args)

	if target := decision.Args["target"]; target != "" {
		if valErr := tools.ValidateToolInput(manifest, target); valErr != nil {
			a.emit("error", EventError{Tool: decision.Tool, Message: fmt.Sprintf("input validation: %v", valErr)})
			a.failTracker.RecordFailure(decision.Tool, "input_type_mismatch")
			a.recordBadDecision(sessionID, decision, valErr.Error())
			return nil
		}
	}

	// ── Execute tool with shared retry logic (includes timeout skip) ──
	runResult := a.executeToolWithRetry(ctx, sessionID, manifest, decision)

	a.emit("tool_complete", EventToolComplete{
		Tool:       decision.Tool,
		DurationMs: runResult.Duration.Milliseconds(),
		ExitCode:   runResult.ExitCode,
	})

	if runResult.Error != nil {
		a.failTracker.RecordFailure(decision.Tool, runResult.Error.Error())
		// Yield tracking for failures.
		if a.currentGap != "" {
			a.yieldTracker.RecordZeroYield(decision.Tool, a.currentGap)
		}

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

		log.Printf("[agent] Tool %s failed: %v", decision.Tool, runResult.Error)
		a.saveToolRun(sessionID, decision, runResult, 0)
		return nil
	}

	a.failTracker.RecordSuccess(decision.Tool)

	// ── Parse output ─────────────────────────────────────────────────
	parsed := a.parser.Extract(manifest, runResult)
	findings := convertFindings(sessionID, decision.Tool, parsed)

	// ── Pattern scanner (Layer 0) — fast deterministic regex pre-filter ──
	var signals []Signal
	if a.patternScanner != nil && len(runResult.Stdout) > 0 {
		patternSignals := a.patternScanner.ScanOutput(runResult.Stdout, patternScanMaxBytes)
		if len(patternSignals) > 0 {
			signals = append(signals, patternSignals...)
			log.Printf("[patterns] concurrent/%s: %d pattern matches", decision.Tool, len(patternSignals))
		}
	}

	// ── Layer 1: Intelligence signal analysis (cheap tier) ───────────
	llmSignals, sigErr := a.analyzeOutputSignals(ctx, manifest, runResult, findings)
	if sigErr != nil {
		log.Printf("[intelligence] concurrent signal analysis failed for %s: %v", decision.Tool, sigErr)
	} else if len(llmSignals) > 0 {
		logSignals(decision.Tool, llmSignals)
		signals = append(signals, llmSignals...)
	}

	// Emit combined signals and convert to findings.
	if len(signals) > 0 {
		signalFindings := signalsToFindings(sessionID, decision.Tool, signals)
		findings = append(findings, signalFindings...)

		a.emit("signals_detected", EventSignalsDetected{
			Tool:    decision.Tool,
			Count:   len(signals),
			Signals: signals,
		})
	}

	// ── Layer 2: Discovery engine — objective-focused follow-up ──────
	if len(signals) > 0 {
		actions, discErr := a.evaluateDiscovery(ctx, signals, agentCtx)
		if discErr != nil {
			log.Printf("[discovery] concurrent discovery failed for %s: %v", decision.Tool, discErr)
		} else if len(actions) > 0 {
			a.actionQueue.Push(actions...)
			a.emit("discovery_actions", EventDiscoveryActions{
				Count:   len(actions),
				Actions: actions,
			})
		}
	}

	// Legacy LLM raw review — only when intelligence layers are disabled.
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

	// ── Store findings ───────────────────────────────────────────────
	// Try tool-specific graph emitter first (richer Neo4j writes); fall
	// back to generic mapper when no emitter is registered.
	emitterRan := a.writer.EmitRawToGraph(sessionID, decision.Tool, runResult.Stdout)
	var inserted int
	if emitterRan {
		inserted, err = a.writer.SaveFindingsSkipGraph(sessionID, findings)
	} else {
		inserted, err = a.writer.SaveFindings(sessionID, findings)
	}
	if err != nil {
		log.Printf("[agent] Failed to save findings for %s: %v", decision.Tool, err)
	}

	// ── Entity synthesis ─────────────────────────────────────────────
	if len(findings) > 0 {
		existingSubs, existingTLS := a.loadExistingEntitySets(sessionID)
		synthetic := synthesizeEntities(sessionID, decision.Tool, findings, existingSubs, existingTLS, agentCtx.Target)
		if len(synthetic) > 0 {
			synthInserted, synthErr := a.writer.SaveFindings(sessionID, synthetic)
			if synthErr != nil {
				log.Printf("[agent] Failed to save synthetic entities for %s: %v", decision.Tool, synthErr)
			} else {
				inserted += synthInserted
			}
			findings = append(findings, synthetic...)
		}
	}

	// ── Recon tree ingestion ─────────────────────────────────────────
	if len(findings) > 0 {
		if treeErr := a.writer.IngestFindingsToTree(sessionID, findings, decision.Tool); treeErr != nil {
			log.Printf("[agent] Failed to ingest concurrent findings to recon tree: %v", treeErr)
		}
	}

	// ── Save tool run + raw output ───────────────────────────────────
	runID := a.saveToolRun(sessionID, decision, runResult, inserted)
	if err := a.store.SaveRawOutput(runID, runResult.Stdout, runResult.Stderr); err != nil {
		log.Printf("[agent] Failed to save raw output for %s: %v", decision.Tool, err)
	}

	return &concurrentResult{
		decision: decision,
		manifest: manifest,
		result:   runResult,
		findings: findings,
		inserted: inserted,
	}
}

// identifyConcurrentGaps finds multiple independent gaps that could be
// explored simultaneously. Returns up to maxConcurrent gap types that
// have no data dependency on each other. Skips gaps whose tools require
// entity types that haven't been gathered yet.
func identifyConcurrentGaps(agentCtx *AgentContext, registry *tools.Registry, maxConcurrent int) []*GapAnalysis {
	chain := chainsForContext(agentCtx)

	// The target itself implicitly satisfies the first entity type (e.g.,
	// a domain target already has 1 "domain"). Same logic as IdentifyGap.
	targetType := DetectTargetType(agentCtx.Target)
	implicitEntity := implicitEntityForTarget(targetType)

	var gaps []*GapAnalysis

	for _, entityType := range chain {
		if len(gaps) >= maxConcurrent {
			break
		}

		count := agentCtx.EntityCounts[entityType]
		if count == 0 && entityType == implicitEntity {
			count = 1
		}
		if count > 0 {
			continue // already have data for this type
		}

		available := registry.ToolsForGap(entityType)
		if len(available) == 0 {
			continue
		}

		// Filter out tools whose `requires` dependencies aren't satisfied.
		var eligible []tools.ToolSummary
		for _, t := range available {
			satisfied := true
			for _, req := range t.Requires {
				reqCount := agentCtx.EntityCounts[req]
				if reqCount == 0 && req == implicitEntity {
					reqCount = 1
				}
				if reqCount == 0 {
					satisfied = false
					break
				}
			}
			if satisfied {
				eligible = append(eligible, t)
			}
		}
		if len(eligible) == 0 {
			continue // all tools need unsatisfied prerequisites
		}

		toolNames := make([]string, len(eligible))
		for i, t := range eligible {
			toolNames[i] = t.Name
		}

		gaps = append(gaps, &GapAnalysis{
			GapType:      entityType,
			Reason:       "concurrent: no " + entityType + " discovered yet",
			Available:    toolNames,
			EntityCounts: agentCtx.EntityCounts,
		})
	}

	return gaps
}
