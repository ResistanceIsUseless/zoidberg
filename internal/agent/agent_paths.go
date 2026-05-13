package agent

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/pipeline"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// loopAction tells Run()'s main loop what to do after an execution path returns.
type loopAction int

const (
	loopContinue    loopAction = iota // continue → next iteration of the for loop
	loopReturn                        // return from Run() — err may be nil (done) or non-nil (fatal)
	loopFallthrough                   // this path didn't handle the iteration — try the next path
)

// ── Plan-guided execution path ────────────────────────────────────────────
//
// When a plan exists, tool selection is driven by plan steps instead of
// the gap heuristic. If the plan is fully complete, a done-evaluation
// runs and the plan may be revised. Returns loopFallthrough if no plan
// is active so the caller can try the next execution path.
func (a *Agent) runPlanIteration(
	ctx context.Context,
	sessionID string,
	agentCtx *AgentContext,
	session *store.Session,
) (loopAction, error) {
	if a.currentPlan == nil {
		return loopFallthrough, nil
	}

	step := a.currentPlan.nextPendingStep()
	if step == nil {
		// All plan steps complete — check if we're truly done.
		if a.currentPlan.allComplete() {
			analysis, analysisErr := a.evaluateDone(ctx, agentCtx)
			if analysisErr != nil {
				log.Printf("[agent] Done evaluation after plan completion failed: %v", analysisErr)
			} else if analysis.Done {
				a.emit("analysis", EventAnalysis{Done: true, Reason: analysis.Reason})
				a.emit("done", EventDone{Reason: analysis.Reason, Iterations: session.Iteration})
				a.store.CompletePlan(sessionID)
				a.store.UpdateSessionStatus(sessionID, "done")
				log.Printf("[agent] Plan complete, done: %s", analysis.Reason)
				return loopReturn, nil
			}
			// Not done yet — revise the plan to add more steps.
			revised, revErr := a.revisePlan(ctx, sessionID, a.currentPlan)
			if revErr != nil || revised == nil {
				log.Printf("[planner] Plan revision after completion failed: %v — falling back to gap-based", revErr)
				a.currentPlan = nil // fall through to gap-based path
				return loopFallthrough, nil
			}
			a.currentPlan = revised
			a.store.SavePlan(sessionID, revised.Revision, revised.toJSON())
			a.emit("plan_revised", EventPlanRevised{
				Revision: revised.Revision,
				Steps:    planStepSummaries(revised),
				Changes:  revised.Reasoning,
			})
			return loopContinue, nil // re-enter loop with revised plan
		}
		// Plan has non-complete steps but none are pending — shouldn't happen normally.
		return loopFallthrough, nil
	}

	// We have a pending step — execute it via the plan-guided path.
	a.currentStep = step
	a.currentPlan.markStepRunning(step.Phase)
	a.currentGap = step.Phase

	stepIdx := -1
	for i := range a.currentPlan.Steps {
		if a.currentPlan.Steps[i].Phase == step.Phase {
			stepIdx = i
			break
		}
	}

	a.emit("iteration_start", EventIterationStart{
		Iteration: session.Iteration,
		Gap:       step.Phase,
	})
	a.emit("plan_step_start", EventPlanStepStart{
		Phase:     step.Phase,
		Tool:      step.Tool,
		StepIndex: stepIdx,
	})

	// Select tool using plan-guided prompt.
	decision, selErr := a.selectToolForStep(ctx, sessionID, agentCtx, step)
	if selErr != nil {
		log.Printf("[agent] Plan-guided tool selection failed for step %q: %v", step.Phase, selErr)
		a.currentPlan.markStepFailed(step.Phase)
		a.emit("error", EventError{
			Message: fmt.Sprintf("plan step %q: tool selection failed: %v", step.Phase, selErr),
		})
		a.store.IncrementIteration(sessionID)
		a.persistSessionCost(sessionID)
		return loopContinue, nil
	}

	// Build a synthetic gap for the iteration pipeline.
	planGap := &GapAnalysis{
		GapType:      step.Phase,
		Reason:       fmt.Sprintf("plan step: %s", step.Phase),
		Available:    []string{decision.Tool},
		EntityCounts: agentCtx.EntityCounts,
	}

	// Execute using the standard iteration pipeline.
	iterResult := a.executePlanIteration(ctx, sessionID, agentCtx, planGap, decision, step)

	// ── Plan-aware reflection ──────────────────────────────────────
	if act, err := a.reflectOnPlanStepResult(ctx, sessionID, session, agentCtx, decision, iterResult, step); act != loopFallthrough {
		return act, err
	}

	// Update plan step status based on result.
	if iterResult.Error != nil || (iterResult.Skipped && iterResult.SkipReason != "") {
		step.retryCount++
		if step.retryCount >= 3 {
			a.currentPlan.markStepFailed(step.Phase)
			log.Printf("[planner] Step %q failed after %d attempts", step.Phase, step.retryCount)
		} else {
			a.currentPlan.markStepPending(step.Phase)
			log.Printf("[planner] Step %q failed (attempt %d/3) — will retry", step.Phase, step.retryCount)
		}
	} else {
		a.currentPlan.markStepComplete(step.Phase)
		a.emit("plan_step_complete", EventPlanStepComplete{
			Phase:         step.Phase,
			FindingsCount: iterResult.Inserted,
		})
	}

	// Check for plan revision triggers.
	if a.currentPlan != nil && a.shouldRevisePlan(session, a.currentPlan, agentCtx) {
		revised, revErr := a.revisePlan(ctx, sessionID, a.currentPlan)
		if revErr == nil && revised != nil {
			a.currentPlan = revised
			a.store.SavePlan(sessionID, revised.Revision, revised.toJSON())
			a.emit("plan_revised", EventPlanRevised{
				Revision: revised.Revision,
				Steps:    planStepSummaries(revised),
				Changes:  revised.Reasoning,
			})
		}
	}

	// Stash the compressed output summary for the next iteration's context.
	if iterResult.OutputSummary != "" {
		a.lastOutputSummary = iterResult.OutputSummary
	}

	// LLM backoff handling.
	if action, err := a.handleLLMFailure(ctx, sessionID, session.Iteration, iterResult); action == llmActionAbort {
		return loopReturn, err
	} else if action == llmActionContinue {
		return loopContinue, nil
	}

	a.emitCostAndPersist(sessionID)
	return loopContinue, nil
}

// reflectOnPlanStepResult runs the plan-aware reflection check after a tool
// execution. Returns loopFallthrough if reflection is disabled or produced no
// actionable result, so the caller continues with normal step completion.
func (a *Agent) reflectOnPlanStepResult(
	ctx context.Context,
	sessionID string,
	session *store.Session,
	agentCtx *AgentContext,
	decision *ToolDecision,
	iterResult *IterationResult,
	step *PlanStep,
) (loopAction, error) {
	maxRetries := a.config.Agent.Reflection.MaxRetriesPerStep
	if maxRetries == 0 {
		maxRetries = 2
	}

	if !a.config.Agent.Reflection.Enabled || iterResult.Error != nil || iterResult.Skipped {
		return loopFallthrough, nil
	}

	reflection, refErr := a.ReflectOnPlanStep(ctx, decision, &tools.RunResult{
		Tool:     decision.Tool,
		ExitCode: 0,
		Duration: 0, // not available from iterResult; reflection prompt uses findings count
	}, iterResult.Inserted, iterResult.FindingsByType, step)

	if refErr != nil {
		log.Printf("[reflection] Plan reflection failed for step %q (non-fatal): %v", step.Phase, refErr)
		return loopFallthrough, nil
	}

	a.emit("plan_reflection", EventPlanReflection{
		Phase:            step.Phase,
		Tool:             decision.Tool,
		QualityScore:     reflection.QualityScore,
		MeetsExpectation: reflection.MeetsExpectation,
		Action:           reflection.Action,
		Issues:           reflection.Issues,
		RetryArgs:        reflection.RetryArgs,
	})

	switch reflection.Action {
	case "retry":
		if step.retryCount < maxRetries {
			step.retryCount++
			if len(reflection.RetryArgs) > 0 {
				for k, v := range reflection.RetryArgs {
					decision.Args[k] = v
				}
			}
			a.currentPlan.markStepPending(step.Phase)
			log.Printf("[reflection] Step %q: retry %d/%d with modified args",
				step.Phase, step.retryCount, maxRetries)
			a.store.IncrementIteration(sessionID)
			a.persistSessionCost(sessionID)
			return loopContinue, nil
		}
		log.Printf("[reflection] Step %q: exhausted retries (%d) — accepting result",
			step.Phase, step.retryCount)

	case "retry_alternative":
		if step.retryCount < maxRetries {
			step.retryCount++
			step.triedTools = append(step.triedTools, decision.Tool)
			a.currentPlan.markStepPending(step.Phase)
			log.Printf("[reflection] Step %q: retry_alternative %d/%d — tried %v",
				step.Phase, step.retryCount, maxRetries, step.triedTools)
			a.store.IncrementIteration(sessionID)
			a.persistSessionCost(sessionID)
			return loopContinue, nil
		}
		log.Printf("[reflection] Step %q: exhausted retries (%d) — accepting result",
			step.Phase, step.retryCount)

	case "revise_plan":
		log.Printf("[reflection] Step %q: reflection recommends plan revision", step.Phase)
		revised, revErr := a.revisePlan(ctx, sessionID, a.currentPlan)
		if revErr == nil && revised != nil {
			a.currentPlan = revised
			a.store.SavePlan(sessionID, revised.Revision, revised.toJSON())
			a.emit("plan_revised", EventPlanRevised{
				Revision: revised.Revision,
				Steps:    planStepSummaries(revised),
				Changes:  revised.Reasoning,
			})
			a.store.IncrementIteration(sessionID)
			a.persistSessionCost(sessionID)
			return loopContinue, nil
		}
		log.Printf("[reflection] Plan revision failed: %v — continuing normally", revErr)

	case "continue":
		// Normal flow — fall through to step completion.
	}

	return loopFallthrough, nil
}

// ── Enrichment-driven execution path ──────────────────────────────────────
//
// When enrichment is enabled and no plan is active, tool selection is driven
// by entity-graph gaps. Returns loopFallthrough if enrichment is disabled,
// a plan is active, or no enrichment gaps were found.
func (a *Agent) runEnrichmentIteration(
	ctx context.Context,
	sessionID string,
	agentCtx *AgentContext,
	session *store.Session,
) (loopAction, error) {
	if !a.config.Enrichment.Enabled || a.currentPlan != nil {
		return loopFallthrough, nil
	}

	enrichGaps, gapErr := FindEnrichmentGaps(a.store, &a.config.Enrichment, a.registry, sessionID, 10)
	if gapErr != nil {
		log.Printf("[enrichment] Gap query failed: %v — falling through to legacy gap heuristic", gapErr)
		return loopFallthrough, nil
	}
	if len(enrichGaps) == 0 {
		return loopFallthrough, nil
	}

	// Apply enrichment strategy filter if available.
	if a.enrichmentStrategy != nil {
		enrichGaps = a.enrichmentStrategy.FilterGaps(enrichGaps)
	}
	if len(enrichGaps) == 0 {
		return loopFallthrough, nil
	}

	topGap := enrichGaps[0]
	a.currentGap = fmt.Sprintf("enrich:%s/%s", topGap.Entity.EntityType, topGap.Technique)
	a.emit("iteration_start", EventIterationStart{
		Iteration: session.Iteration,
		Gap:       a.currentGap,
	})

	// Record enrichment as running.
	enrichmentID, _ := a.store.RecordEnrichment(&store.Enrichment{
		EntityID:  topGap.Entity.ID,
		SessionID: sessionID,
		Technique: topGap.Technique,
		Tool:      "", // will be filled after tool selection
		Status:    store.EnrichmentRunning,
	})

	// Select tool using the constrained enrichment prompt.
	decision, selErr := a.selectToolForEnrichment(ctx, &topGap)
	if selErr != nil {
		log.Printf("[enrichment] Tool selection failed for %s/%s on %s: %v",
			topGap.Entity.EntityType, topGap.Technique, topGap.Entity.Value, selErr)
		a.emit("error", EventError{
			Message: fmt.Sprintf("enrichment tool select for %s: %v", topGap.Entity.Value, selErr),
		})
		if enrichmentID > 0 {
			a.store.FailEnrichment(topGap.Entity.ID, topGap.Technique, "unknown", selErr.Error())
		}
		a.store.IncrementIteration(sessionID)
		a.persistSessionCost(sessionID)
		return loopContinue, nil
	}

	// Update enrichment record with actual tool name.
	if enrichmentID > 0 {
		a.store.RecordEnrichment(&store.Enrichment{
			EntityID:  topGap.Entity.ID,
			SessionID: sessionID,
			Technique: topGap.Technique,
			Tool:      decision.Tool,
			Status:    store.EnrichmentRunning,
		})
	}

	// Build a synthetic GapAnalysis for the iteration pipeline.
	enrichSyntheticGap := &GapAnalysis{
		GapType:      fmt.Sprintf("enrich:%s/%s", topGap.Entity.EntityType, topGap.Technique),
		Reason:       topGap.Reason,
		Available:    topGap.Tools,
		EntityCounts: agentCtx.EntityCounts,
	}

	// Execute using the standard iteration pipeline.
	iterResult := a.executeWithDecision(ctx, sessionID, agentCtx, enrichSyntheticGap, decision)

	// Update enrichment record based on result.
	a.handleEnrichmentResult(ctx, sessionID, &topGap, decision, iterResult)

	// LLM failure backoff.
	if action, err := a.handleLLMFailure(ctx, sessionID, session.Iteration, iterResult); action == llmActionAbort {
		return loopReturn, err
	} else if action == llmActionContinue {
		return loopContinue, nil
	}

	a.emitCostAndPersist(sessionID)

	// Periodically re-evaluate enrichment strategy (every 10 enrichment iterations).
	if session.Iteration > 0 && session.Iteration%10 == 0 && a.enrichmentStrategy != nil {
		newStrategy, stratErr := a.generateEnrichmentStrategy(ctx, sessionID)
		if stratErr == nil {
			newStrategy.Revision = a.enrichmentStrategy.Revision + 1
			a.enrichmentStrategy = newStrategy
			log.Printf("[enrichment] Strategy revised (revision %d): depth=%s, focus=%v",
				newStrategy.Revision, newStrategy.Depth, newStrategy.FocusEntities)
		}
	}

	return loopContinue, nil
}

// handleEnrichmentResult updates enrichment state after a tool run, including
// AI review if configured. Extracted from the enrichment path for readability.
func (a *Agent) handleEnrichmentResult(
	ctx context.Context,
	sessionID string,
	topGap *EnrichmentGap,
	decision *ToolDecision,
	iterResult *IterationResult,
) {
	if iterResult.Error != nil {
		a.store.FailEnrichment(topGap.Entity.ID, topGap.Technique, decision.Tool,
			iterResult.Error.Error())
		return
	}
	if iterResult.Skipped {
		a.store.FailEnrichment(topGap.Entity.ID, topGap.Technique, decision.Tool,
			fmt.Sprintf("skipped: %s", iterResult.SkipReason))
		return
	}

	a.store.CompleteEnrichment(topGap.Entity.ID, topGap.Technique, decision.Tool,
		iterResult.Inserted, "")

	// Update entity status if it has had multiple enrichments.
	completed, _ := a.store.GetCompletedTechniques(topGap.Entity.ID)
	applicable := a.config.Enrichment.TechniqueNames(topGap.Entity.EntityType)
	if len(completed) > 0 && len(applicable) > 0 && len(completed) >= len(applicable) {
		a.store.UpdateEntityStatus(topGap.Entity.ID, store.EntityEnriched)
	} else if len(completed) > 0 {
		a.store.UpdateEntityStatus(topGap.Entity.ID, store.EntityEnriching)
	}

	// ── AI Review ───────────────────────────────────────────────
	tech := a.config.Enrichment.GetTechnique(topGap.Entity.EntityType, topGap.Technique)
	if tech == nil || tech.AIReview == "" {
		return
	}
	aiTier := tech.AIReview
	if !a.canAffordAIReview(aiTier) {
		log.Printf("[intelligence] AI review budget exhausted (%s tier) — skipping review for %s/%s",
			aiTier, topGap.Entity.EntityType, topGap.Technique)
		return
	}
	if len(iterResult.RawOutput) == 0 {
		return
	}

	reviewResult, reviewErr := a.performAIReview(
		ctx, &topGap.Entity, topGap.Technique,
		decision.Tool, iterResult.RawOutput, aiTier,
	)
	if reviewErr != nil {
		log.Printf("[intelligence] AI review failed for %s/%s on %s: %v",
			topGap.Entity.EntityType, topGap.Technique, topGap.Entity.Value, reviewErr)
		return
	}
	if reviewResult == nil || len(reviewResult.Signals) == 0 {
		return
	}

	// Estimate and record token usage.
	estimatedTokens := estimateReviewTokens(len(iterResult.RawOutput))
	a.recordAIReviewTokens(aiTier, estimatedTokens)

	// Store AI review signals as findings.
	reviewFindings := aiReviewSignalsToFindings(
		sessionID, decision.Tool, topGap.Technique, reviewResult.Signals,
	)
	if _, saveErr := a.writer.SaveFindings(sessionID, reviewFindings); saveErr != nil {
		log.Printf("[intelligence] Failed to save AI review findings: %v", saveErr)
	}

	// Create new entities discovered by the AI review.
	for _, sig := range reviewResult.Signals {
		for _, newEnt := range sig.NewEntities {
			if newEnt.Value == "" || newEnt.Type == "" {
				continue
			}
			_, createErr := a.store.CreateEntity(&store.Entity{
				SessionID:  sessionID,
				EntityType: newEnt.Type,
				Value:      newEnt.Value,
				ParentID:   &topGap.Entity.ID,
				SourceTool: fmt.Sprintf("%s/ai_review", decision.Tool),
				Confidence: "medium",
				Status:     store.EntityDiscovered,
			})
			if createErr != nil {
				log.Printf("[intelligence] New entity %s/%s already exists or failed: %v",
					newEnt.Type, newEnt.Value, createErr)
			}
		}
	}

	log.Printf("[intelligence] AI review (%s) for %s/%s on %s: %d signals, %d new entities, token_worthy=%v, focus=%s",
		aiTier, topGap.Entity.EntityType, topGap.Technique, topGap.Entity.Value,
		len(reviewResult.Signals),
		countNewEntities(reviewResult.Signals),
		reviewResult.TokenWorthy,
		reviewResult.FocusRecommendation)

	a.emit("ai_review_complete", EventAIReviewComplete{
		Entity:    topGap.Entity.Value,
		Technique: topGap.Technique,
		Tool:      decision.Tool,
		Tier:      aiTier,
		Signals:   len(reviewResult.Signals),
		Focus:     reviewResult.FocusRecommendation,
	})
}

// ── Pipeline engine execution path ────────────────────────────────────────
//
// When a pipeline engine is attached, it replaces the gap heuristic with
// coverage-first stage-driven execution. Returns loopFallthrough if no
// pipeline engine is configured.
func (a *Agent) runPipelineIteration(
	ctx context.Context,
	sessionID string,
	agentCtx *AgentContext,
	session *store.Session,
) (loopAction, error) {
	if a.pipelineEngine == nil {
		return loopFallthrough, nil
	}

	action, pipeErr := a.pipelineEngine.NextAction(ctx)
	if pipeErr != nil {
		log.Printf("[pipeline] NextAction error: %v", pipeErr)
		return loopFallthrough, nil // fall through to gap heuristic
	}
	if action == nil {
		// Pipeline complete.
		reason := a.pipelineEngine.DoneReason()
		if reason == "" {
			reason = "pipeline complete"
		}
		a.emit("done", EventDone{Reason: reason, Iterations: session.Iteration})
		a.store.UpdateSessionStatus(sessionID, "done")
		log.Printf("[pipeline] %s", reason)
		return loopReturn, nil
	}

	// Execute the pipeline action.
	a.currentGap = action.StageID
	a.emit("iteration_start", EventIterationStart{
		Iteration: session.Iteration,
		Gap:       fmt.Sprintf("pipeline:%s", action.StageID),
	})

	// Build target arg for the tool decision.
	targetArg := action.Asset.Value
	if targetArg == "_seed_" {
		targetArg = session.Target
	}

	// Build a synthetic gap with the pipeline's candidate tools.
	pipeGap := &GapAnalysis{
		GapType:      action.StageID,
		Reason:       fmt.Sprintf("pipeline stage: %s (%s)", action.StageName, action.Asset.Value),
		Available:    action.Tools,
		EntityCounts: agentCtx.EntityCounts,
	}

	// Filter blacklisted/exhausted tools.
	pipeGap.Available = a.failTracker.FilterBlacklisted(pipeGap.Available)
	pipeGap.Available = a.yieldTracker.FilterExhausted(pipeGap.Available, pipeGap.GapType)

	if len(pipeGap.Available) == 0 {
		log.Printf("[pipeline] All tools for stage %q asset %q exhausted — skipping",
			action.StageID, action.Asset.Value)
		a.pipelineEngine.MarkSkipped(action)
		a.store.IncrementIteration(sessionID)
		return loopContinue, nil
	}

	// LLM selects the specific tool from the pipeline's candidates.
	decision, selErr := a.selectTool(ctx, agentCtx, pipeGap)
	if selErr != nil {
		log.Printf("[pipeline] Tool selection failed for stage %q: %v", action.StageID, selErr)
		a.pipelineEngine.MarkSkipped(action)
		a.store.IncrementIteration(sessionID)
		return loopContinue, nil
	}

	// Ensure the target arg is set from the pipeline asset.
	if decision.Args == nil {
		decision.Args = make(map[string]string)
	}
	if _, hasTarget := decision.Args["target"]; !hasTarget {
		decision.Args["target"] = targetArg
	}

	// Execute using the standard iteration pipeline (steps 2-7).
	iterResult := a.executeWithDecision(ctx, sessionID, agentCtx, pipeGap, decision)

	// Update pipeline tracker.
	if !iterResult.Skipped && iterResult.Error == nil {
		a.pipelineEngine.MarkComplete(ctx, action, iterResult.Inserted)
	} else {
		a.pipelineEngine.MarkSkipped(action)
	}

	// Standard post-iteration bookkeeping.
	a.store.IncrementIteration(sessionID)
	a.emitCostAndPersist(sessionID)

	// Reset LLM failure counter on success.
	if iterResult.Error == nil && !iterResult.Skipped {
		a.consecutiveLLMFailures = 0
	}

	return loopContinue, nil
}

// ── Gap heuristic execution path ──────────────────────────────────────────
//
// Fallback path when no plan, pipeline, or enrichment gaps are active.
// Includes done-evaluation, global circuit breaker, concurrent execution
// for early iterations, and single-tool iteration.
func (a *Agent) runGapIteration(
	ctx context.Context,
	sessionID string,
	agentCtx *AgentContext,
	session *store.Session,
) (loopAction, error) {
	// ── Gap identification ─────────────────────────────────────────
	var gap *GapAnalysis
	var coverageAsset *pipeline.AssetRef

	if a.gapHeuristic != nil {
		gap, coverageAsset = a.gapHeuristic.NextGapAnalysis(
			ctx, agentCtx, a.registry, a.failTracker, a.yieldTracker,
		)
		if gap != nil {
			log.Printf("[gap] Coverage-first: stage=%s reason=%s", gap.GapType, gap.Reason)
		}
	}

	// If coverage-first produced nothing, fall back to entity-count chains.
	if gap == nil {
		gap = IdentifyGap(agentCtx, a.registry)
		gap.Available = a.failTracker.FilterBlacklisted(gap.Available)
		gap.Available = a.yieldTracker.FilterExhausted(gap.Available, gap.GapType)
	}

	// If all tools for this gap are exhausted/blacklisted, try the next gap.
	if len(gap.Available) == 0 {
		nextGap := IdentifyGapSkipping(agentCtx, a.registry, a.failTracker, a.yieldTracker)
		if nextGap != nil && len(nextGap.Available) > 0 {
			log.Printf("[agent] All tools for gap %q exhausted — switching to gap %q",
				gap.GapType, nextGap.GapType)
			gap = nextGap
		} else {
			a.emit("error", EventError{
				Message: "all tools for all gaps are exhausted or blacklisted",
			})
			log.Printf("[agent] All tools for gap %q exhausted and no alternative gaps — backing off 5s",
				gap.GapType)
			a.store.IncrementIteration(sessionID)
			select {
			case <-time.After(5 * time.Second):
			case <-ctx.Done():
				a.store.UpdateSessionStatus(sessionID, "stopped")
				return loopReturn, ctx.Err()
			}
			return loopContinue, nil
		}
	}

	a.currentGap = gap.GapType
	a.emit("iteration_start", EventIterationStart{
		Iteration: session.Iteration,
		Gap:       gap.GapType,
	})

	// ── Done evaluation ────────────────────────────────────────────
	evalInterval := a.config.Agent.SmartEvalInterval
	if ShouldEvaluateDone(agentCtx, evalInterval) {
		analysis, err := a.evaluateDone(ctx, agentCtx)
		if err != nil {
			log.Printf("[agent] Done evaluation failed: %v", err)
		} else if analysis.Done {
			a.emit("analysis", EventAnalysis{Done: true, Reason: analysis.Reason})
			a.emit("done", EventDone{Reason: analysis.Reason, Iterations: session.Iteration})
			a.store.UpdateSessionStatus(sessionID, "done")
			log.Printf("[agent] Done: %s", analysis.Reason)
			return loopReturn, nil
		} else {
			a.emit("analysis", EventAnalysis{
				Done:           false,
				Reason:         analysis.Reason,
				NextSuggestion: analysis.NextSuggestion,
			})
			log.Printf("[agent] Continue: %s (suggestion: %s)",
				analysis.Reason, analysis.NextSuggestion)
		}
	}

	// ── Global circuit breaker ─────────────────────────────────────
	if a.failTracker.GlobalFailureCount() >= 5 {
		reason := "5 consecutive tool failures — aborting to prevent waste"
		a.emit("error", EventError{Message: reason})
		a.emit("done", EventDone{Reason: reason, Iterations: session.Iteration})
		a.store.UpdateSessionStatus(sessionID, "failed")
		log.Printf("[agent] %s", reason)
		return loopReturn, fmt.Errorf("%s", reason)
	}

	// ── Concurrent execution opportunity ───────────────────────────
	if session.Iteration <= 2 {
		if act, err := a.tryConcurrentExecution(ctx, sessionID, agentCtx, session); act != loopFallthrough {
			return act, err
		}
	}

	// ── Single-tool iteration ──────────────────────────────────────
	var iterResult *IterationResult
	if coverageAsset != nil {
		// Coverage-first path: inject the specific asset target after LLM
		// selects a tool.
		decision, selErr := a.selectTool(ctx, agentCtx, gap)
		if selErr != nil {
			a.emit("error", EventError{Message: fmt.Sprintf("tool selection failed: %v", selErr)})
			log.Printf("[agent] Tool selection failed: %v", selErr)
			if isHallucination(selErr) {
				a.failTracker.RecordFailure("_llm_hallucination", selErr.Error())
			} else {
				a.failTracker.RecordFailure("_llm_select", selErr.Error())
			}
			iterResult = &IterationResult{
				Skipped:        true,
				SkipReason:     fmt.Sprintf("tool selection: %v", selErr),
				FindingsByType: make(map[string]int),
			}
		} else {
			targetArg := coverageAsset.Value
			if targetArg == "_seed_" {
				targetArg = session.Target
			}
			if decision.Args == nil {
				decision.Args = make(map[string]string)
			}
			if _, hasTarget := decision.Args["target"]; !hasTarget {
				decision.Args["target"] = targetArg
			}
			log.Printf("[gap] Coverage-first target: %s → %s", coverageAsset.Value, decision.Tool)
			iterResult = a.executeWithDecision(ctx, sessionID, agentCtx, gap, decision)
		}
	} else {
		iterResult = a.executeIteration(ctx, sessionID, agentCtx, gap)
	}

	// Stash the compressed output summary for the next iteration's context.
	if iterResult.OutputSummary != "" {
		a.lastOutputSummary = iterResult.OutputSummary
	}

	// ── LLM failure backoff ────────────────────────────────────────
	if action, err := a.handleLLMFailure(ctx, sessionID, session.Iteration, iterResult); action == llmActionAbort {
		return loopReturn, err
	} else if action == llmActionContinue {
		return loopContinue, nil
	}

	a.emitCostAndPersist(sessionID)
	return loopContinue, nil
}

// tryConcurrentExecution attempts to run multiple independent tools in parallel
// on early iterations with multiple zero-count gaps. Returns loopFallthrough
// if concurrent execution wasn't applicable.
func (a *Agent) tryConcurrentExecution(
	ctx context.Context,
	sessionID string,
	agentCtx *AgentContext,
	session *store.Session,
) (loopAction, error) {
	concGaps := identifyConcurrentGaps(agentCtx, a.registry, 3)
	if len(concGaps) < 2 {
		return loopFallthrough, nil
	}

	// Build decisions for each gap using the LLM.
	type taggedDecision struct {
		decision *ToolDecision
		gapType  string
	}
	var tagged []taggedDecision
	for _, cg := range concGaps {
		cg.Available = a.failTracker.FilterBlacklisted(cg.Available)
		cg.Available = a.yieldTracker.FilterExhausted(cg.Available, cg.GapType)
		if len(cg.Available) == 0 {
			continue
		}
		dec, err := a.selectTool(ctx, agentCtx, cg)
		if err != nil {
			log.Printf("[agent] Concurrent tool selection for %s failed: %v", cg.GapType, err)
			continue
		}
		// Deduplicate — don't run the same tool twice.
		dupe := false
		for _, existing := range tagged {
			if existing.decision.Tool == dec.Tool {
				dupe = true
				break
			}
		}
		if !dupe {
			tagged = append(tagged, taggedDecision{decision: dec, gapType: cg.GapType})
			timeoutSec := 0
			if m, mErr := a.registry.GetTool(dec.Tool); mErr == nil {
				timeoutSec = m.Timeout
			}
			a.emit("tool_selected", EventToolSelected{
				Tool:       dec.Tool,
				Args:       dec.Args,
				Reason:     fmt.Sprintf("concurrent: %s", dec.Reason),
				TimeoutSec: timeoutSec,
			})
		}
	}

	if len(tagged) < 2 {
		return loopFallthrough, nil
	}

	// Build decisions slice and gap map for yield tracking.
	decisions := make([]*ToolDecision, 0, len(tagged))
	decisionGaps := make(map[string]string, len(tagged))

	// Apply guardrails to each concurrent decision.
	guardrails := defaultGuardrails()
	for _, td := range tagged {
		guardResult := ApplyGuardrails(td.decision, guardrails, agentCtx)
		if guardResult.Blocked {
			log.Printf("[agent] Guardrail BLOCKED concurrent tool %s: %s", td.decision.Tool, guardResult.BlockedBy)
			continue
		}
		if len(guardResult.Warnings) > 0 {
			for _, w := range guardResult.Warnings {
				log.Printf("[agent] Guardrail warning (concurrent): %s", w)
			}
		}
		decisions = append(decisions, td.decision)
		decisionGaps[td.decision.Tool] = td.gapType
	}

	if len(decisions) < 2 {
		a.store.IncrementIteration(sessionID)
		return loopContinue, nil
	}

	results := a.runConcurrent(ctx, sessionID, decisions, agentCtx)

	totalInserted := 0
	allTypes := make(map[string]int)
	for _, cr := range results {
		for _, f := range cr.findings {
			allTypes[f.EntityType]++
		}
		totalInserted += cr.inserted

		gapType := decisionGaps[cr.decision.Tool]
		if cr.inserted == 0 {
			a.yieldTracker.RecordZeroYield(cr.decision.Tool, gapType)
			log.Printf("[agent] concurrent: %s produced 0 new findings for gap %q (tracking)",
				cr.decision.Tool, gapType)
		} else {
			a.yieldTracker.RecordYield(cr.decision.Tool, gapType, cr.inserted)
		}
	}

	a.emit("findings_new", EventFindingsNew{
		Count: totalInserted,
		Types: allTypes,
	})

	costs := a.router.GetCostSession()
	a.emit("cost_update", EventCostUpdate{
		SessionTotal: costs.TotalCost,
		Tokens:       costs.TotalTokens,
	})

	a.store.IncrementIteration(sessionID)
	a.persistSessionCost(sessionID)
	return loopContinue, nil
}
