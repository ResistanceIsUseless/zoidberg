package agent

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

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

// executeSingleTool runs one tool with retry logic and returns the result.
// Returns nil if the tool could not be loaded.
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

	// Run with retry (with delay between attempts).
	var result *tools.RunResult
	maxAttempts := a.failTracker.MaxRetries() + 1
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		result = a.runTool(ctx, sessionID, manifest, decision.Args)
		if result.Error == nil || ctx.Err() != nil {
			break
		}
		if attempt < maxAttempts {
			log.Printf("[agent] Tool %s failed (attempt %d/%d): %v — retrying in 2s",
				decision.Tool, attempt, maxAttempts, result.Error)
			select {
			case <-time.After(2 * time.Second):
			case <-ctx.Done():
				return nil
			}
		}
	}

	a.emit("tool_complete", EventToolComplete{
		Tool:       decision.Tool,
		DurationMs: result.Duration.Milliseconds(),
		ExitCode:   result.ExitCode,
	})

	if result.Error != nil {
		a.failTracker.RecordFailure(decision.Tool, result.Error.Error())
		// Yield tracking for failures — treat as zero-yield for the current gap.
		if a.currentGap != "" {
			a.yieldTracker.RecordZeroYield(decision.Tool, a.currentGap)
		}
		a.emit("error", EventError{
			Tool:    decision.Tool,
			Message: result.Error.Error(),
		})
		log.Printf("[agent] Tool %s failed: %v", decision.Tool, result.Error)
		a.saveToolRun(sessionID, decision, result, 0)
		return nil
	}

	a.failTracker.RecordSuccess(decision.Tool)

	// Parse output.
	parsed := a.parser.Extract(manifest, result)
	findings := convertFindings(sessionID, decision.Tool, parsed)

	// Optional LLM raw review.
	if manifest.Parsing.LLMReview != nil && manifest.Parsing.LLMReview.Enabled {
		if a.shouldReviewRaw(manifest, agentCtx) {
			extras, err := a.reviewRaw(ctx, manifest, result)
			if err != nil {
				log.Printf("[agent] Raw review failed for %s: %v", decision.Tool, err)
			} else {
				findings = append(findings, extras...)
			}
		}
	}

	// Store tool run and raw output.
	inserted, err := a.store.SaveFindings(sessionID, findings)
	if err != nil {
		log.Printf("[agent] Failed to save findings for %s: %v", decision.Tool, err)
	}

	// Entity synthesis: derive tls_endpoint and backward-edge subdomain entities.
	if len(findings) > 0 {
		existingSubs, existingTLS := a.loadExistingEntitySets(sessionID)
		synthetic := synthesizeEntities(sessionID, decision.Tool, findings, existingSubs, existingTLS, agentCtx.Target)
		if len(synthetic) > 0 {
			synthInserted, synthErr := a.store.SaveFindings(sessionID, synthetic)
			if synthErr != nil {
				log.Printf("[agent] Failed to save synthetic entities for %s: %v", decision.Tool, synthErr)
			} else {
				inserted += synthInserted
			}
			findings = append(findings, synthetic...)
		}
	}

	runID := a.saveToolRun(sessionID, decision, result, inserted)
	if err := a.store.SaveRawOutput(runID, result.Stdout, result.Stderr); err != nil {
		log.Printf("[agent] Failed to save raw output for %s: %v", decision.Tool, err)
	}

	return &concurrentResult{
		decision: decision,
		manifest: manifest,
		result:   result,
		findings: findings,
		inserted: inserted,
	}
}

// identifyConcurrentGaps finds multiple independent gaps that could be
// explored simultaneously. Returns up to maxConcurrent gap types that
// have no data dependency on each other. Skips gaps whose tools require
// entity types that haven't been gathered yet.
func identifyConcurrentGaps(agentCtx *AgentContext, registry *tools.Registry, maxConcurrent int) []*GapAnalysis {
	targetType := DetectTargetType(agentCtx.Target)
	chain := chainsForMode(agentCtx.Mode)[targetType]

	var gaps []*GapAnalysis

	for _, entityType := range chain {
		if len(gaps) >= maxConcurrent {
			break
		}

		count := agentCtx.EntityCounts[entityType]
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
				if agentCtx.EntityCounts[req] == 0 {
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
