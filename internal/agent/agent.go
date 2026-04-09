package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/pipeline"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ── Event types for WebSocket streaming ────────────────────────────────────

// Event is emitted by the agent loop for real-time UI updates.
type Event struct {
	Type      string      `json:"type"`
	Timestamp time.Time   `json:"timestamp"`
	Data      interface{} `json:"data,omitempty"`
}

// Typed event data payloads.

type EventIterationStart struct {
	Iteration int    `json:"iteration"`
	Gap       string `json:"gap"`
}

type EventToolSelected struct {
	Tool       string            `json:"tool"`
	Args       map[string]string `json:"args"`
	Reason     string            `json:"reason"`
	TimeoutSec int               `json:"timeout_sec,omitempty"` // manifest timeout budget (0 = unknown)
}

type EventToolComplete struct {
	Tool       string `json:"tool"`
	DurationMs int64  `json:"duration_ms"`
	ExitCode   int    `json:"exit_code"`
}

type EventFindingsNew struct {
	Count int            `json:"count"`
	Types map[string]int `json:"types"`
}

type EventSignalsDetected struct {
	Tool    string   `json:"tool"`
	Count   int      `json:"count"`
	Signals []Signal `json:"signals"`
}

type EventAnalysis struct {
	Done           bool   `json:"done"`
	Reason         string `json:"reason"`
	NextSuggestion string `json:"next,omitempty"`
}

// EventDiscoveryActions is emitted when the Discovery Engine (Layer 2)
// recommends follow-up objectives based on high-priority signals.
type EventDiscoveryActions struct {
	Count   int                `json:"count"`
	Actions []ActionSuggestion `json:"actions"`
}

type EventCostUpdate struct {
	SessionTotal float64 `json:"session_total"`
	Tokens       int     `json:"tokens"`
}

type EventDone struct {
	Reason     string `json:"reason"`
	Iterations int    `json:"iterations"`
}

type EventError struct {
	Tool    string `json:"tool,omitempty"`
	Message string `json:"message"`
}

// EventWarning is emitted for non-blocking warnings (guardrails, soft limits).
type EventWarning struct {
	Tool    string `json:"tool,omitempty"`
	Message string `json:"message"`
}

// EventToolTimeout is emitted when a tool exceeds its configured timeout.
// Provides actionable context so the user understands what happened and how to fix it.
type EventToolTimeout struct {
	Tool        string            `json:"tool"`
	Args        map[string]string `json:"args"`
	TimeoutSec  int               `json:"timeout_sec"`
	Manifest    string            `json:"manifest"`     // which manifest/preset was used
	TimeoutTips []string          `json:"timeout_tips"` // tool-specific tips from manifest
}

// EventToolSplit is emitted when a tool's target is split into parallel shards.
type EventToolSplit struct {
	Tool        string `json:"tool"`
	Target      string `json:"target"`       // original target before split
	ShardCount  int    `json:"shard_count"`  // number of shards
	MaxParallel int    `json:"max_parallel"` // concurrency limit
	Strategy    string `json:"strategy"`     // "per_host" or "per_target"
}

// EventShardProgress is emitted as shards complete during a tool split.
type EventShardProgress struct {
	Tool     string `json:"tool"`
	Complete int    `json:"complete"` // shards finished so far
	Total    int    `json:"total"`    // total shards
	Failed   int    `json:"failed"`   // shards that errored
}

// EventPlanCreated is emitted when the smart LLM generates an execution plan.
type EventPlanCreated struct {
	Steps        []EventPlanStep `json:"steps"`
	Reasoning    string          `json:"reasoning"`
	FocusTargets []string        `json:"focus_targets,omitempty"`
}

// EventPlanStep is the UI representation of a plan step.
type EventPlanStep struct {
	Phase          string   `json:"phase"`
	Tool           string   `json:"tool,omitempty"`
	Preset         string   `json:"preset,omitempty"`
	ExpectedOutput []string `json:"expected_output"`
	Status         string   `json:"status"`
}

// EventPlanStepStart is emitted when the agent begins executing a plan step.
type EventPlanStepStart struct {
	Phase     string `json:"phase"`
	Tool      string `json:"tool"`
	StepIndex int    `json:"step_index"`
}

// EventPlanStepComplete is emitted when a plan step finishes.
type EventPlanStepComplete struct {
	Phase         string `json:"phase"`
	FindingsCount int    `json:"findings_count"`
}

// EventPlanRevised is emitted when the plan is revised mid-session.
type EventPlanRevised struct {
	Revision int             `json:"revision"`
	Steps    []EventPlanStep `json:"steps"`
	Changes  string          `json:"changes"` // reasoning for changes
}

// EventPlanReflection is emitted after a plan-aware post-tool reflection.
type EventPlanReflection struct {
	Phase            string            `json:"phase"`
	Tool             string            `json:"tool"`
	QualityScore     float64           `json:"quality_score"`
	MeetsExpectation bool              `json:"meets_expectation"`
	Action           string            `json:"action"`
	Issues           []string          `json:"issues,omitempty"`
	RetryArgs        map[string]string `json:"retry_args,omitempty"`
}

// EventAIReviewComplete is emitted when an AI intelligence review finishes (Change 7).
type EventAIReviewComplete struct {
	Entity    string `json:"entity"`
	Technique string `json:"technique"`
	Tool      string `json:"tool"`
	Tier      string `json:"tier"`    // "smart" or "cheap"
	Signals   int    `json:"signals"` // number of findings from the review
	Focus     string `json:"focus"`   // focus recommendation
}

// ── Runner interface ───────────────────────────────────────────────────────

// Runner is the common interface for anything that can drive an agent session.
// Both Agent (sequential) and Coordinator (parallel-capable) implement this.
// Consumers (main.go, gateway, webui) program against Runner so they work
// transparently with either backend.
type Runner interface {
	// Run executes the agent loop for the given session.
	Run(ctx context.Context, sessionID string) error

	// EventsChan returns the buffered channel that carries UI events.
	EventsChan() chan Event
}

// NewRunner creates the appropriate Runner based on config.
// When subagents are enabled, returns a Coordinator (supports parallel sub-agents).
// Otherwise returns a plain Agent (sequential with intelligence layers).
func NewRunner(
	router *llm.Router,
	registry *tools.Registry,
	runner *tools.Runner,
	parser *tools.ParserEngine,
	s *store.Store,
	writer *store.Writer,
	cfg *config.Config,
) Runner {
	if cfg.SubAgent.Enabled {
		return NewCoordinator(router, registry, runner, parser, s, writer, cfg)
	}
	return NewAgent(router, registry, runner, parser, s, writer, cfg)
}

// ── Agent ──────────────────────────────────────────────────────────────────

// Agent orchestrates the autonomous tool-chaining loop.
type Agent struct {
	router       *llm.Router
	registry     *tools.Registry
	runner       *tools.Runner
	parser       *tools.ParserEngine
	store        *store.Store
	writer       *store.Writer // dual-write fan-out: SQLite + Neo4j asset graph
	ctxBuild     *ContextBuilder
	config       *config.Config
	failTracker  *failureTracker
	yieldTracker *yieldTracker
	promptsDir   string     // directory containing prompt templates
	sessionMode  string     // current session mode (recon, bounty, pentest, ctf, code_review)
	Events       chan Event // Buffered channel for UI consumers

	// Cost tracking: last known cumulative cost for computing per-run deltas.
	lastCostTotal  float64
	lastTokenTotal int
	droppedEvents  atomic.Int64 // counter for dropped events

	// Track the current gap type being worked on (for yield tracking).
	currentGap string

	// Discovery engine action queue — objective-focused pivots from Layer 2.
	// When non-empty, selectTool() pops from here instead of calling the LLM.
	actionQueue *ActionQueue

	// Consecutive LLM failures — for exponential backoff and circuit breaker.
	// Reset to 0 on any successful LLM-driven iteration.
	consecutiveLLMFailures int

	// Execution plan — generated by the smart LLM before the tool loop.
	// When non-nil, the agent follows plan steps instead of pure gap heuristic.
	currentPlan *Plan
	// currentStep tracks the plan step being executed this iteration.
	currentStep *PlanStep
	// scope restricts what targets/tools the agent is allowed to use (Change 4).
	// nil means no restrictions.
	scope *Scope

	// Enrichment strategy — generated by the smart LLM for entity-graph-driven
	// enrichment (Change 6). When non-nil, filters/prioritizes enrichment gaps.
	enrichmentStrategy *EnrichmentStrategy

	// Token budget tracking for AI review (Change 7.6).
	// These track estimated tokens spent on intelligence review LLM calls
	// per session, gated by config.Intelligence.TokenBudget.
	aiReviewSmartTokens int // estimated smart-tier tokens used for AI review
	aiReviewCheapTokens int // estimated cheap-tier tokens used for AI review

	// Pattern scanner — compiled regex pre-filter for deterministic signal detection.
	// Initialized once at agent creation; nil if loading fails (non-fatal).
	patternScanner *PatternScanner

	// Pipeline engine — stage-driven execution controller (Phase 2).
	// When non-nil, replaces the gap heuristic with coverage-first pipeline
	// walk. Set via SetPipelineEngine() after agent creation.
	pipelineEngine *pipeline.Engine

	// Coverage-first gap heuristic (Phase 4). When non-nil, the fallback
	// gap path uses StageTracker-driven coverage instead of entity-count
	// chains. Set via SetGapHeuristic() after agent creation.
	gapHeuristic *GapHeuristic
}

// NewAgent creates an agent with all dependencies wired.
func NewAgent(
	router *llm.Router,
	registry *tools.Registry,
	runner *tools.Runner,
	parser *tools.ParserEngine,
	s *store.Store,
	writer *store.Writer,
	cfg *config.Config,
) *Agent {
	cb := NewContextBuilder(s, registry)
	cb.Quick = cfg.Agent.Quick

	return &Agent{
		router:         router,
		registry:       registry,
		runner:         runner,
		parser:         parser,
		store:          s,
		writer:         writer,
		ctxBuild:       cb,
		config:         cfg,
		failTracker:    newFailureTracker(),
		yieldTracker:   newYieldTracker(),
		promptsDir:     cfg.Prompts.Dir,
		Events:         make(chan Event, 100),
		actionQueue:    NewActionQueue(),
		scope:          NewScopeFromConfig(cfg.Scope),
		patternScanner: GetPatternScanner(cfg.Tools.Dir),
	}
}

// EventsChan returns the agent's event channel (satisfies Runner interface).
func (a *Agent) EventsChan() chan Event { return a.Events }

// SetPipelineEngine attaches a pipeline engine to the agent. When set,
// the agent's Run() loop uses stage-driven execution (coverage-first)
// instead of the gap heuristic fallback path.
func (a *Agent) SetPipelineEngine(engine *pipeline.Engine) {
	a.pipelineEngine = engine
}

// SetGapHeuristic attaches a coverage-first gap heuristic to the agent.
// When set, the fallback gap path (section 2 of the Run loop) uses
// StageTracker coverage data instead of entity-count chains.
func (a *Agent) SetGapHeuristic(gh *GapHeuristic) {
	a.gapHeuristic = gh
}

// loadPrompt reads a prompt template from disk with per-mode overlay support.
// Lookup order: prompts/{mode}/{filename} → prompts/{filename} → fallback.
// This allows per-objective prompt customization while keeping shared defaults.
func (a *Agent) loadPrompt(filename, fallback string) string {
	// Try mode-specific override first.
	if a.sessionMode != "" {
		modePath := filepath.Join(a.promptsDir, a.sessionMode, filename)
		if data, err := os.ReadFile(modePath); err == nil {
			if content := strings.TrimSpace(string(data)); content != "" {
				return content
			}
		}
	}

	// Fall back to base prompt.
	path := filepath.Join(a.promptsDir, filename)
	data, err := os.ReadFile(path)
	if err != nil {
		log.Printf("[agent] Prompt file %s not found, using built-in default", filename)
		return fallback
	}
	content := strings.TrimSpace(string(data))
	if content == "" {
		log.Printf("[agent] Prompt file %s is empty, using built-in default", filename)
		return fallback
	}
	return content
}

// Run executes the agent loop for a session until done, max iterations,
// or context cancellation.
func (a *Agent) Run(ctx context.Context, sessionID string) error {
	session, err := a.store.GetSession(sessionID)
	if err != nil {
		return fmt.Errorf("get session: %w", err)
	}

	// Set session target on the writer for graph mapping.
	if a.writer != nil {
		a.writer.SetSessionTarget(session.Target)
	}

	// Set session mode for per-mode prompt overlay lookup.
	a.sessionMode = session.Mode

	// Register LLM call logging hook — persists every API call to llm_calls table.
	a.router.SetCallHook(func(rec llm.LLMCallRecord) {
		if err := a.store.SaveLLMCall(sessionID, store.LLMCall{
			Tier:             rec.Tier,
			Provider:         rec.Provider,
			Model:            rec.Model,
			RequestedModel:   rec.RequestedModel,
			PromptTokens:     rec.PromptTokens,
			CompletionTokens: rec.CompletionTokens,
			Cost:             rec.Cost,
			Purpose:          rec.Purpose,
			LatencyMs:        rec.LatencyMs,
			FallbackProvider: rec.FallbackProvider,
			PromptHash:       rec.PromptHash,
			ResponseText:     rec.ResponseText,
			ErrorText:        rec.ErrorText,
			IsError:          rec.IsError,
		}); err != nil {
			log.Printf("[agent] Failed to log LLM call: %v", err)
		}
	})
	defer a.router.SetCallHook(nil) // clean up hook when run ends

	maxIter := a.config.Agent.MaxIterations
	evalInterval := a.config.Agent.SmartEvalInterval

	// Close the events channel when Run() returns so consumers using
	// `for ev := range Events` exit cleanly. This is the first defer
	// so it runs last — after all other cleanup defers that may emit events.
	defer close(a.Events)

	// Persist session cost and volatile memory to DB on every exit path.
	defer a.persistSessionCost(sessionID)
	defer a.persistMemory(sessionID)
	// Ensure session status reflects cancellation even if we're mid-operation.
	defer func() {
		if ctx.Err() != nil {
			a.store.UpdateSessionStatus(sessionID, "stopped")
		}
	}()

	// Restore volatile state from previous session (if resuming).
	// Also initialize cost delta baseline from persisted totals so the first
	// iteration after resume doesn't log an incorrect per-run cost delta.
	isResuming := false
	if session.Iteration > 0 {
		if a.restoreMemory(sessionID) {
			log.Printf("[agent] Session state restored from iteration %d", session.Iteration)
		}
		a.lastCostTotal = session.TotalCost
		a.lastTokenTotal = session.TotalTokens
		isResuming = true
	}

	// ── Plan generation (Change 1) ────────────────────────────────────
	// Before entering the tool loop, ask the smart LLM to generate a plan.
	// The plan replaces pure gap-based heuristics with ordered execution.
	if a.config.Agent.Planning.Enabled {
		// Try to restore an existing plan (for resumed sessions).
		if isResuming {
			if planJSON, revision, err := a.store.GetActivePlan(sessionID); err == nil && planJSON != "" {
				var plan Plan
				if jsonErr := json.Unmarshal([]byte(planJSON), &plan); jsonErr == nil {
					plan.Revision = revision
					a.currentPlan = &plan
					log.Printf("[planner] Restored active plan (revision %d, %d steps)", plan.Revision, len(plan.Steps))
				}
			}
		}

		// Generate a fresh plan if we don't have one.
		if a.currentPlan == nil {
			plan, planErr := a.generatePlan(ctx, sessionID)
			if planErr != nil {
				a.emit("error", EventError{Message: fmt.Sprintf("plan generation failed: %v", planErr)})
				log.Printf("[planner] Plan generation failed: %v", planErr)
				if a.config.Agent.Planning.Strict {
					return fmt.Errorf("plan generation failed (strict mode): %w", planErr)
				}
				// Non-strict: fall back to gap-based selection.
			} else {
				a.currentPlan = plan
				a.store.SavePlan(sessionID, plan.Revision, plan.toJSON())
				a.emit("plan_created", EventPlanCreated{
					Steps:        planStepSummaries(plan),
					Reasoning:    plan.Reasoning,
					FocusTargets: plan.FocusTargets,
				})
			}
		}
	}

	// ── Enrichment strategy generation (Change 6) ─────────────────────
	// If enrichment is enabled, create the root entity for the session target
	// and generate an enrichment strategy from the smart LLM.
	if a.config.Enrichment.Enabled {
		// Create root entity for the session target (idempotent).
		targetType := string(DetectTargetType(session.Target))
		rootEntity := &store.Entity{
			SessionID:  sessionID,
			EntityType: targetType,
			Value:      session.Target,
			SourceTool: "manual",
			Confidence: "high",
			Status:     store.EntityDiscovered,
		}
		if _, createErr := a.store.CreateEntity(rootEntity); createErr != nil {
			log.Printf("[enrichment] Failed to create root entity: %v", createErr)
		}

		// Generate enrichment strategy (if not already set from a resumed session).
		if a.enrichmentStrategy == nil {
			strategy, stratErr := a.generateEnrichmentStrategy(ctx, sessionID)
			if stratErr != nil {
				log.Printf("[enrichment] Strategy generation failed (non-fatal): %v", stratErr)
				// Continue without strategy — enrichment gaps will still work, just unfiltered.
			} else {
				a.enrichmentStrategy = strategy
				log.Printf("[enrichment] Strategy generated: depth=%s, focus=%v, skip=%v",
					strategy.Depth, strategy.FocusEntities, strategy.SkipEntities)
			}
		}
	}

	for {
		// Check context cancellation.
		select {
		case <-ctx.Done():
			a.store.UpdateSessionStatus(sessionID, "stopped")
			return ctx.Err()
		default:
		}

		// Refresh session state.
		session, err = a.store.GetSession(sessionID)
		if err != nil {
			return fmt.Errorf("refresh session: %w", err)
		}

		// Hard stop at max iterations.
		if maxIter > 0 && session.Iteration >= maxIter {
			reason := fmt.Sprintf("reached max iterations (%d)", maxIter)
			a.emit("done", EventDone{Reason: reason, Iterations: session.Iteration})
			a.store.UpdateSessionStatus(sessionID, "done")
			log.Printf("[agent] %s", reason)
			return nil
		}

		// ── 1. Build context ───────────────────────────────────────────
		// Apply plan focus filter to narrow entity counting.
		if a.currentPlan != nil && len(a.currentPlan.FocusTargets) > 0 {
			a.ctxBuild.FocusFilter = a.currentPlan.FocusTargets
		} else {
			a.ctxBuild.FocusFilter = nil
		}
		agentCtx, err := a.ctxBuild.Build(session)
		if err != nil {
			return fmt.Errorf("build context (iter %d): %w", session.Iteration, err)
		}
		agentCtx.MaxIter = maxIter
		agentCtx.YieldSummary = a.yieldTracker.YieldSummary()
		agentCtx.WordlistCatalog = buildWordlistCatalog(&a.config.Tools.Wordlists)
		if isResuming {
			agentCtx.Resuming = true
			isResuming = false // only flag the first iteration after resume
		}

		// ── 1b. Plan-guided execution path ────────────────────────────
		// When a plan exists, drive tool selection from plan steps instead
		// of the gap heuristic. The gap path is still used as fallback
		// (no plan, plan complete, or plan step selection failure).
		if a.currentPlan != nil {
			step := a.currentPlan.nextPendingStep()
			if step == nil {
				// All plan steps are complete — check if we're truly done.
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
						return nil
					}
					// Not done yet — revise the plan to add more steps.
					revised, revErr := a.revisePlan(ctx, sessionID, a.currentPlan)
					if revErr != nil || revised == nil {
						log.Printf("[planner] Plan revision after completion failed: %v — falling back to gap-based", revErr)
						a.currentPlan = nil // fall through to gap-based path
					} else {
						a.currentPlan = revised
						a.store.SavePlan(sessionID, revised.Revision, revised.toJSON())
						a.emit("plan_revised", EventPlanRevised{
							Revision: revised.Revision,
							Steps:    planStepSummaries(revised),
							Changes:  revised.Reasoning,
						})
						continue // re-enter loop with revised plan
					}
				}
			} else {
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
					continue
				}

				// Build a synthetic gap for the iteration pipeline.
				// The gap contains the tools relevant to this step's expected output.
				planGap := &GapAnalysis{
					GapType:      step.Phase,
					Reason:       fmt.Sprintf("plan step: %s", step.Phase),
					Available:    []string{decision.Tool},
					EntityCounts: agentCtx.EntityCounts,
				}

				// Execute using the standard iteration pipeline.
				iterResult := a.executePlanIteration(ctx, sessionID, agentCtx, planGap, decision, step)

				// ── Plan-aware reflection (Change 3) ──────────────────────
				// After tool execution, evaluate whether the output meets
				// expectations. The reflection action drives retry/pivot logic.
				maxRetries := a.config.Agent.Reflection.MaxRetriesPerStep
				if maxRetries == 0 {
					maxRetries = 2
				}

				if a.config.Agent.Reflection.Enabled && iterResult.Error == nil && !iterResult.Skipped {
					reflection, refErr := a.ReflectOnPlanStep(ctx, decision, &tools.RunResult{
						Tool:     decision.Tool,
						ExitCode: 0,
						Duration: 0, // not available from iterResult; reflection prompt uses findings count
					}, iterResult.Inserted, iterResult.FindingsByType, step)

					if refErr != nil {
						log.Printf("[reflection] Plan reflection failed for step %q (non-fatal): %v", step.Phase, refErr)
					} else {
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
								// Apply retry_args to the decision for the next attempt.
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
								continue // re-enter main loop to retry this step
							}
							log.Printf("[reflection] Step %q: exhausted retries (%d) — accepting result",
								step.Phase, step.retryCount)
							// Fall through to normal completion.

						case "retry_alternative":
							if step.retryCount < maxRetries {
								step.retryCount++
								step.triedTools = append(step.triedTools, decision.Tool)
								a.currentPlan.markStepPending(step.Phase)
								log.Printf("[reflection] Step %q: retry_alternative %d/%d — tried %v",
									step.Phase, step.retryCount, maxRetries, step.triedTools)
								a.store.IncrementIteration(sessionID)
								a.persistSessionCost(sessionID)
								continue // re-enter main loop, selectToolForStep will exclude tried tools
							}
							log.Printf("[reflection] Step %q: exhausted retries (%d) — accepting result",
								step.Phase, step.retryCount)
							// Fall through to normal completion.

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
								continue // re-enter loop with revised plan
							}
							log.Printf("[reflection] Plan revision failed: %v — continuing normally", revErr)
							// Fall through to normal completion.

						case "continue":
							// Normal flow — proceed to step completion below.
						}
					}
				}

				// Update plan step status based on result.
				if iterResult.Error != nil || (iterResult.Skipped && iterResult.SkipReason != "") {
					step.retryCount++
					if step.retryCount >= 3 {
						a.currentPlan.markStepFailed(step.Phase)
						log.Printf("[planner] Step %q failed after %d attempts", step.Phase, step.retryCount)
					} else {
						// Reset to pending for retry.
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

				// LLM backoff handling.
				if action, err := a.handleLLMFailure(ctx, sessionID, session.Iteration, iterResult); action == llmActionAbort {
					return err
				} else if action == llmActionContinue {
					continue
				}

				a.emitCostAndPersist(sessionID)
				continue // Skip the gap-based path below.
			}
		}

		// ── 1c. Enrichment-driven execution path (Change 6) ──────────
		// When enrichment is enabled and no plan is active, drive tool
		// selection from entity-graph gaps instead of flat entity type counts.
		// This is the entity-graph-aware path that knows what enrichment
		// techniques have been run on each entity.
		if a.config.Enrichment.Enabled && a.currentPlan == nil {
			enrichGaps, gapErr := FindEnrichmentGaps(a.store, &a.config.Enrichment, a.registry, sessionID, 10)
			if gapErr != nil {
				log.Printf("[enrichment] Gap query failed: %v — falling through to legacy gap heuristic", gapErr)
			} else if len(enrichGaps) > 0 {
				// Apply enrichment strategy filter if available.
				if a.enrichmentStrategy != nil {
					enrichGaps = a.enrichmentStrategy.FilterGaps(enrichGaps)
				}

				if len(enrichGaps) > 0 {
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
						// Mark enrichment as failed.
						if enrichmentID > 0 {
							a.store.FailEnrichment(topGap.Entity.ID, topGap.Technique, "unknown", selErr.Error())
						}
						a.store.IncrementIteration(sessionID)
						a.persistSessionCost(sessionID)
						continue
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
					if iterResult.Error != nil {
						a.store.FailEnrichment(topGap.Entity.ID, topGap.Technique, decision.Tool,
							iterResult.Error.Error())
					} else if iterResult.Skipped {
						a.store.FailEnrichment(topGap.Entity.ID, topGap.Technique, decision.Tool,
							fmt.Sprintf("skipped: %s", iterResult.SkipReason))
					} else {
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

						// ── AI Review (Change 7.7) ─────────────────────────
						// After successful enrichment, check if the technique
						// warrants AI review. If so, run the context-rich review
						// which can detect cross-entity patterns and create new
						// entities in the graph.
						if tech := a.config.Enrichment.GetTechnique(topGap.Entity.EntityType, topGap.Technique); tech != nil && tech.AIReview != "" {
							aiTier := tech.AIReview // "smart" or "cheap"
							if a.canAffordAIReview(aiTier) && len(iterResult.RawOutput) > 0 {
								reviewResult, reviewErr := a.performAIReview(
									ctx, &topGap.Entity, topGap.Technique,
									decision.Tool, iterResult.RawOutput, aiTier,
								)
								if reviewErr != nil {
									log.Printf("[intelligence] AI review failed for %s/%s on %s: %v",
										topGap.Entity.EntityType, topGap.Technique, topGap.Entity.Value, reviewErr)
								} else if reviewResult != nil && len(reviewResult.Signals) > 0 {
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
												// Likely duplicate — ignore.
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
							} else if !a.canAffordAIReview(aiTier) {
								log.Printf("[intelligence] AI review budget exhausted (%s tier) — skipping review for %s/%s",
									aiTier, topGap.Entity.EntityType, topGap.Technique)
							}
						}
					}

					// LLM failure backoff.
					if action, err := a.handleLLMFailure(ctx, sessionID, session.Iteration, iterResult); action == llmActionAbort {
						return err
					} else if action == llmActionContinue {
						continue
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

					continue // Skip the gap-based path below.
				}
			}
			// Fall through to gap-heuristic if no enrichment gaps found
			// (e.g., all entities fully enriched, or enrichment map is empty for discovered types).
		}

		// ── 1c. Pipeline engine path (Phase 2) ───────────────────────
		// When a pipeline engine is attached, it replaces the gap heuristic
		// with coverage-first stage-driven execution. The engine walks stages
		// in topological order and produces Actions (stage + asset + tools).
		if a.pipelineEngine != nil {
			action, pipeErr := a.pipelineEngine.NextAction(ctx)
			if pipeErr != nil {
				log.Printf("[pipeline] NextAction error: %v", pipeErr)
				// Fall through to gap heuristic as fallback.
			} else if action == nil {
				// Pipeline complete.
				reason := a.pipelineEngine.DoneReason()
				if reason == "" {
					reason = "pipeline complete"
				}
				a.emit("done", EventDone{Reason: reason, Iterations: session.Iteration})
				a.store.UpdateSessionStatus(sessionID, "done")
				log.Printf("[pipeline] %s", reason)
				return nil
			} else {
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
					continue
				}

				// LLM selects the specific tool from the pipeline's candidates.
				decision, selErr := a.selectTool(ctx, agentCtx, pipeGap)
				if selErr != nil {
					log.Printf("[pipeline] Tool selection failed for stage %q: %v", action.StageID, selErr)
					a.pipelineEngine.MarkSkipped(action)
					a.store.IncrementIteration(sessionID)
					continue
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

				continue // Pipeline handled this iteration; loop back.
			}
		}

		// ── 2. Gap heuristic (fallback when no plan/pipeline) ────────
		// Try coverage-first gap heuristic (Phase 4) when available; falls
		// back to entity-count chain heuristic when no graph/spec available.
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

			// Filter blacklisted tools from the available set.
			gap.Available = a.failTracker.FilterBlacklisted(gap.Available)

			// Filter exhausted tools (zero-yield) from the available set.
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
					return ctx.Err()
				}
				continue
			}
		}

		a.currentGap = gap.GapType

		a.emit("iteration_start", EventIterationStart{
			Iteration: session.Iteration,
			Gap:       gap.GapType,
		})

		// ── 3. Check done conditions ───────────────────────────────────
		if ShouldEvaluateDone(agentCtx, evalInterval) {
			analysis, err := a.evaluateDone(ctx, agentCtx)
			if err != nil {
				log.Printf("[agent] Done evaluation failed: %v", err)
				// Non-fatal — continue the loop.
			} else if analysis.Done {
				a.emit("analysis", EventAnalysis{
					Done:   true,
					Reason: analysis.Reason,
				})
				a.emit("done", EventDone{
					Reason:     analysis.Reason,
					Iterations: session.Iteration,
				})
				a.store.UpdateSessionStatus(sessionID, "done")
				log.Printf("[agent] Done: %s", analysis.Reason)
				return nil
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

		// ── 4. Global circuit breaker ─────────────────────────────────
		if a.failTracker.GlobalFailureCount() >= 5 {
			reason := "5 consecutive tool failures — aborting to prevent waste"
			a.emit("error", EventError{Message: reason})
			a.emit("done", EventDone{Reason: reason, Iterations: session.Iteration})
			a.store.UpdateSessionStatus(sessionID, "failed")
			log.Printf("[agent] %s", reason)
			return fmt.Errorf("%s", reason)
		}

		// ── 4b. Concurrent execution opportunity ──────────────────────
		// On early iterations with multiple zero-count gaps, run
		// independent tools in parallel to bootstrap coverage faster.
		if session.Iteration <= 2 {
			concGaps := identifyConcurrentGaps(agentCtx, a.registry, 3)
			if len(concGaps) >= 2 {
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

				if len(tagged) >= 2 {
					// Build decisions slice and gap map for yield tracking.
					decisions := make([]*ToolDecision, 0, len(tagged))
					decisionGaps := make(map[string]string, len(tagged)) // tool name → gap type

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
						continue
					}

					results := a.runConcurrent(ctx, sessionID, decisions, agentCtx)

					totalInserted := 0
					allTypes := make(map[string]int)
					for _, cr := range results {
						for _, f := range cr.findings {
							allTypes[f.EntityType]++
						}
						totalInserted += cr.inserted // use post-dedup count

						// Yield tracking for concurrent results.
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
					continue
				}
			}
		}

		// ── 5. Execute single-tool iteration (select → guardrails → run → parse → store) ──
		var iterResult *IterationResult
		if coverageAsset != nil {
			// Coverage-first path: inject the specific asset target after LLM
			// selects a tool (mirrors the pipeline engine path at lines 985-1000).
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
				// Inject the coverage-driven target asset.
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

		// ── 5b. LLM failure backoff ──────────────────────────────────
		if action, err := a.handleLLMFailure(ctx, sessionID, session.Iteration, iterResult); action == llmActionAbort {
			return err
		} else if action == llmActionContinue {
			continue
		}

		a.emitCostAndPersist(sessionID)
	}
}

// ── LLM interactions ───────────────────────────────────────────────────────

// selectTool asks the LLM to freely choose the best next action.
// The LLM sees ALL available (non-blacklisted, non-exhausted) tools, not just gap-filtered
// ones. The gap is provided as a soft hint. This mirrors how OpenCode/Goose
// work — the model has full agency over what to do next.
//
// toolSelectTier returns the LLM tier to use for tool selection decisions.
// Quick mode upgrades from "cheap" to "smart" for better decisions with
// a limited iteration budget.
func (a *Agent) toolSelectTier() string {
	if a.config.Agent.Quick {
		return "smart"
	}
	return "cheap"
}

// DISCOVERY PIVOT: If the action queue (from Layer 2 Discovery Engine) has
// entries, the highest-priority action is popped and converted to a ToolDecision.
// If the action has a valid ToolHint, the LLM call is skipped entirely (token savings).
// If the ToolHint is empty or invalid, the objective is injected into the normal
// LLM tool-select prompt as a priority directive.
func (a *Agent) selectTool(ctx context.Context, agentCtx *AgentContext, gap *GapAnalysis) (*ToolDecision, error) {
	// Build the full set of non-blacklisted, non-exhausted tools.
	// We use gap as a hint but show all tools — exhaustion is per-gap, so a
	// tool exhausted for one gap may still be useful for another.
	allTools := a.registry.ListTools()
	var available []tools.ToolSummary
	for _, ts := range allTools {
		if a.failTracker.IsBlacklisted(ts.Name) {
			continue
		}
		// Filter out tools exhausted for the current gap type (if any).
		if gap != nil && a.yieldTracker.IsExhausted(ts.Name, gap.GapType) {
			continue
		}
		available = append(available, ts)
	}
	if len(available) == 0 {
		return nil, fmt.Errorf("all tools are blacklisted or exhausted")
	}

	// Build a full set of available tool names for validation.
	allowedSet := make(map[string]bool, len(available))
	for _, ts := range available {
		allowedSet[strings.ToLower(ts.Name)] = true
	}

	// ── CHECK ACTION QUEUE FIRST — discovery-driven pivots take priority ──
	// If the Discovery Engine (Layer 2) queued follow-up actions, pop the
	// highest-priority one. If it has a valid ToolHint, skip the LLM call
	// entirely. Otherwise, inject the objective into the LLM prompt.
	if action, ok := a.actionQueue.Pop(); ok {
		if action.ToolHint != "" && allowedSet[strings.ToLower(action.ToolHint)] {
			// Direct pivot — tool hint is valid, skip LLM call entirely.
			toolName := action.ToolHint
			// Normalize casing.
			for _, ts := range available {
				if strings.EqualFold(ts.Name, toolName) {
					toolName = ts.Name
					break
				}
			}
			log.Printf("[agent] Discovery pivot (direct): %s — %s", toolName, action.Reason)
			return &ToolDecision{
				Tool:   toolName,
				Args:   action.StringArgs(),
				Reason: fmt.Sprintf("[DISCOVERY] %s (signal: %s)", action.Reason, action.SignalSource),
			}, nil
		}

		// Objective-only pivot — inject objective into LLM prompt as priority directive.
		prompt := agentCtx.FormatToolSelectWithObjective(gap, available, &action)

		systemPrompt := a.loadPrompt("tool_select.md",
			"You are an autonomous offensive security agent. Decide the best next action given the full situation. Respond only with valid JSON.")

		messages := []llm.Message{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: prompt},
		}

		decision, err := llm.CompleteStructured[ToolDecision](llm.WithPurpose(ctx, "tool_select_discovery"), a.router, a.toolSelectTier(), messages,
			toolNameValidator(available),
		)
		if err != nil {
			return nil, fmt.Errorf("LLM tool_select (discovery objective): %w", err)
		}

		// Annotate the reason with discovery context.
		decision.Reason = fmt.Sprintf("[DISCOVERY] %s — %s", action.Objective, decision.Reason)

		// Validate + normalize — fall back to gap tools if LLM hallucinated.
		if !allowedSet[strings.ToLower(decision.Tool)] {
			// Try gap-based fallback (same logic as normal path).
			if gap != nil {
				for _, ts := range available {
					for _, gapTool := range gap.Available {
						if strings.EqualFold(ts.Name, gapTool) {
							log.Printf("[agent] Discovery: LLM selected unavailable tool %q — falling back to gap tool %q", decision.Tool, ts.Name)
							origTool := decision.Tool
							decision.Tool = ts.Name
							decision.Reason = fmt.Sprintf("(fallback from %q, objective: %s) %s", origTool, action.Objective, decision.Reason)
							return &decision, nil
						}
					}
				}
			}
			return nil, fmt.Errorf("LLM selected tool %q which is not available (discovery objective: %s)", decision.Tool, action.Objective)
		}
		for _, ts := range available {
			if strings.EqualFold(ts.Name, decision.Tool) {
				decision.Tool = ts.Name
				break
			}
		}
		return &decision, nil
	}

	// ── Normal LLM-based selection ─────────────────────────────────────────

	// Gap tools are hints — mark them in the context but don't restrict selection.
	prompt := agentCtx.FormatToolSelect(gap, available)

	systemPrompt := a.loadPrompt("tool_select.md",
		"You are an autonomous offensive security agent. Decide the best next action given the full situation. Respond only with valid JSON.")

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: prompt},
	}

	decision, err := llm.CompleteStructured[ToolDecision](llm.WithPurpose(ctx, "tool_select"), a.router, a.toolSelectTier(), messages,
		toolNameValidator(available),
	)
	if err != nil {
		return nil, fmt.Errorf("LLM tool_select: %w", err)
	}

	// Validate the selected tool exists and is not blacklisted.
	if !allowedSet[strings.ToLower(decision.Tool)] {
		// LLM hallucinated or picked a blacklisted tool — fall back to gap tools.
		for _, ts := range available {
			for _, gapTool := range gap.Available {
				if strings.EqualFold(ts.Name, gapTool) {
					log.Printf("[agent] LLM selected unavailable tool %q — falling back to gap tool %q", decision.Tool, ts.Name)
					origTool := decision.Tool
					decision.Tool = ts.Name
					decision.Reason = fmt.Sprintf("(fallback from %q) %s", origTool, decision.Reason)
					goto validated
				}
			}
		}
		return nil, fmt.Errorf("LLM selected tool %q which is not available", decision.Tool)
	}

	// Normalize casing to match registry name.
	for _, ts := range available {
		if strings.EqualFold(ts.Name, decision.Tool) {
			decision.Tool = ts.Name
			break
		}
	}

validated:
	return &decision, nil
}

// selectToolForEnrichment selects a tool to enrich a specific entity with
// a specific technique. This is the entity-graph-driven path (Change 6.5)
// that provides dramatically more constrained context to the cheap LLM.
func (a *Agent) selectToolForEnrichment(ctx context.Context, gap *EnrichmentGap) (*ToolDecision, error) {
	// Build the tool summary list filtered to gap's available tools.
	allTools := a.registry.ListTools()
	gapToolSet := make(map[string]bool, len(gap.Tools))
	for _, t := range gap.Tools {
		gapToolSet[strings.ToLower(t)] = true
	}

	var available []tools.ToolSummary
	for _, ts := range allTools {
		if !gapToolSet[strings.ToLower(ts.Name)] {
			continue
		}
		if a.failTracker.IsBlacklisted(ts.Name) {
			continue
		}
		available = append(available, ts)
	}
	if len(available) == 0 {
		return nil, fmt.Errorf("no available tools for technique %s on %s", gap.Technique, gap.Entity.Value)
	}

	// Load completed enrichments for context.
	enrichments, _ := a.store.GetEnrichments(gap.Entity.ID)

	// Build the constrained prompt.
	prompt := FormatToolSelectEnrichment(gap, enrichments, available)

	systemPrompt := a.loadPrompt("tool_select_enrichment.md",
		"You are selecting a tool to enrich a specific entity. Pick the best tool from the available list and construct arguments for the exact entity shown. Respond only with valid JSON.")

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: prompt},
	}

	decision, err := llm.CompleteStructured[ToolDecision](llm.WithPurpose(ctx, "tool_select_enrichment"), a.router, a.toolSelectTier(), messages,
		toolNameValidator(available),
	)
	if err != nil {
		return nil, fmt.Errorf("enrichment tool select: %w", err)
	}

	// Normalize casing.
	for _, ts := range available {
		if strings.EqualFold(ts.Name, decision.Tool) {
			decision.Tool = ts.Name
			break
		}
	}

	// Annotate the reason with enrichment context.
	decision.Reason = fmt.Sprintf("[ENRICH %s/%s] %s", gap.Entity.EntityType, gap.Technique, decision.Reason)

	return &decision, nil
}

// evaluateDone asks the smart LLM if the objective is met.
func (a *Agent) evaluateDone(ctx context.Context, agentCtx *AgentContext) (*AnalysisResult, error) {
	prompt := agentCtx.FormatAnalysis(true)

	systemPrompt := a.loadPrompt("done_eval.md",
		"You are evaluating whether a security reconnaissance session has met its objective. Consider coverage completeness, stagnation, and remaining attack surface. Respond only with valid JSON.")

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: prompt},
	}

	result, err := llm.CompleteStructured[AnalysisResult](llm.WithPurpose(ctx, "done_eval"), a.router, "smart", messages)
	if err != nil {
		return nil, fmt.Errorf("smart LLM: %w", err)
	}
	return &result, nil
}

// reviewRaw sends a truncated sample of raw output to the smart LLM
// for findings that structural parsers might miss.
func (a *Agent) reviewRaw(ctx context.Context, manifest *tools.ToolManifest, result *tools.RunResult) ([]store.Finding, error) {
	review := manifest.Parsing.LLMReview

	// Prepare sample based on strategy.
	sample := sampleRawOutput(result.Stdout, review.SampleStrategy, review.SampleSize)
	if len(sample) == 0 {
		return nil, nil
	}

	prompt := FormatRawReview(manifest.Name, review.Prompt, sample)

	systemPrompt := a.loadPrompt("raw_review.md",
		"You are reviewing raw tool output for findings that automated parsers might miss. Return only a JSON array of findings.")

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: prompt},
	}

	var rawFindings []RawReviewFinding
	rawFindings, err := llm.CompleteStructured[[]RawReviewFinding](llm.WithPurpose(ctx, "raw_review"), a.router, "smart", messages)
	if err != nil {
		return nil, fmt.Errorf("raw review LLM: %w", err)
	}

	// Convert to store.Finding.
	findings := make([]store.Finding, 0, len(rawFindings))
	for _, rf := range rawFindings {
		findings = append(findings, store.Finding{
			EntityType: rf.EntityType,
			Value:      rf.Value,
			SourceTool: manifest.Name + "/llm_review",
			Confidence: rf.Confidence,
			Metadata:   rf.Note,
		})
	}
	return findings, nil
}

// shouldReviewRaw decides whether to invoke the smart LLM for raw output.
func (a *Agent) shouldReviewRaw(manifest *tools.ToolManifest, agentCtx *AgentContext) bool {
	review := manifest.Parsing.LLMReview
	if review == nil || !review.Enabled {
		return false
	}

	switch review.Trigger {
	case "always":
		return true
	case "on_anomaly":
		// Review if stagnation detected (anomalous — nothing new from parsers).
		return agentCtx.Stagnation
	case "on_new_entity_types":
		// Review on first run of this tool.
		for _, t := range agentCtx.ToolsRun {
			if t == manifest.Name {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// ── Iteration epilogue helpers ─────────────────────────────────────────────

// llmFailureAction tells the caller what to do after handleLLMFailure.
type llmFailureAction int

const (
	llmActionNone     llmFailureAction = iota // not an LLM failure — proceed normally
	llmActionContinue                         // backoff applied, continue loop
	llmActionAbort                            // circuit breaker tripped, return error
)

// handleLLMFailure checks whether an iteration was skipped due to LLM
// unavailability and applies exponential backoff with a circuit breaker.
// Replaces the triplicated backoff blocks that were copy-pasted across the
// plan-guided, enrichment, and gap-heuristic execution paths.
//
// Returns llmActionAbort with a non-nil error if the circuit breaker trips
// (5 consecutive failures). Returns llmActionContinue if backoff was applied
// and the caller should continue the loop. Returns llmActionNone if this
// was not an LLM failure and no action is needed.
func (a *Agent) handleLLMFailure(
	ctx context.Context,
	sessionID string,
	iteration int,
	iterResult *IterationResult,
) (llmFailureAction, error) {
	if !iterResult.Skipped || !strings.Contains(iterResult.SkipReason, "all providers failed") {
		// Not an LLM failure — reset counter on successful iterations.
		if !iterResult.Skipped {
			a.consecutiveLLMFailures = 0
		}
		return llmActionNone, nil
	}

	a.consecutiveLLMFailures++
	backoff := time.Duration(1<<min(a.consecutiveLLMFailures, 6)) * time.Second
	log.Printf("[agent] LLM unavailable (%d consecutive failures) — backing off %s",
		a.consecutiveLLMFailures, backoff)
	a.emit("error", EventError{
		Message: fmt.Sprintf("All LLM providers failed (%d consecutive). Retrying in %s.",
			a.consecutiveLLMFailures, backoff),
	})

	if a.consecutiveLLMFailures >= 5 {
		reason := fmt.Sprintf("all LLM providers failed %d consecutive times — pausing session",
			a.consecutiveLLMFailures)
		a.emit("done", EventDone{Reason: reason, Iterations: iteration})
		a.store.UpdateSessionStatus(sessionID, "stopped")
		return llmActionAbort, fmt.Errorf("%s", reason)
	}

	select {
	case <-time.After(backoff):
	case <-ctx.Done():
		a.store.UpdateSessionStatus(sessionID, "stopped")
		return llmActionAbort, ctx.Err()
	}

	a.persistSessionCost(sessionID)
	return llmActionContinue, nil
}

// emitCostAndPersist emits a cost_update event and persists session state.
// This is the common epilogue that runs at the end of every iteration path.
func (a *Agent) emitCostAndPersist(sessionID string) {
	costs := a.router.GetCostSession()
	a.emit("cost_update", EventCostUpdate{
		SessionTotal: costs.TotalCost,
		Tokens:       costs.TotalTokens,
	})
	a.store.IncrementIteration(sessionID)
	a.persistSessionCost(sessionID)
}

// ── Helpers ────────────────────────────────────────────────────────────────

// planStepSummaries converts plan steps to UI event format.
func planStepSummaries(plan *Plan) []EventPlanStep {
	steps := make([]EventPlanStep, len(plan.Steps))
	for i, s := range plan.Steps {
		steps[i] = EventPlanStep{
			Phase:          s.Phase,
			Tool:           s.Tool,
			Preset:         s.Preset,
			ExpectedOutput: s.ExpectedOutput,
			Status:         s.Status,
		}
	}
	return steps
}

// emit sends an event to the Events channel (non-blocking).
func (a *Agent) emit(eventType string, data interface{}) {
	event := Event{
		Type:      eventType,
		Timestamp: time.Now(),
		Data:      data,
	}
	select {
	case a.Events <- event:
	default:
		// Channel full — drop event rather than blocking the loop.
		dropped := a.droppedEvents.Add(1)
		if dropped == 1 || dropped%100 == 0 {
			log.Printf("[agent] Events channel full, dropped %d events total", dropped)
		}
	}
}

// convertFindings converts parser output to store findings.
func convertFindings(sessionID, toolName string, parsed []tools.ParsedFinding) []store.Finding {
	findings := make([]store.Finding, 0, len(parsed))
	for _, p := range parsed {
		meta := ""
		if len(p.Metadata) > 0 {
			if b, err := json.Marshal(p.Metadata); err == nil {
				meta = string(b)
			}
		}
		findings = append(findings, store.Finding{
			SessionID:  sessionID,
			EntityType: p.EntityType,
			Value:      p.Value,
			SourceTool: toolName,
			Confidence: p.Confidence,
			Severity:   p.Severity,
			Metadata:   meta,
		})
	}
	return findings
}

// saveToolRun records a tool execution to the store and returns the run ID.
// Stores incremental cost (delta since last run), not cumulative session total.
func (a *Agent) saveToolRun(sessionID string, decision *ToolDecision, result *tools.RunResult, findingsCount int) int64 {
	argsJSON, _ := json.Marshal(decision.Args)

	costs := a.router.GetCostSession()

	// Compute incremental cost for this run.
	costDelta := costs.TotalCost - a.lastCostTotal
	tokenDelta := costs.TotalTokens - a.lastTokenTotal
	a.lastCostTotal = costs.TotalCost
	a.lastTokenTotal = costs.TotalTokens

	run := store.ToolRun{
		Tool:          decision.Tool,
		Command:       result.Command,
		Args:          string(argsJSON),
		ExitCode:      result.ExitCode,
		DurationMs:    result.Duration.Milliseconds(),
		FindingsCount: findingsCount,
		Cost:          costDelta,
		Tokens:        tokenDelta,
	}

	runID, err := a.store.SaveToolRun(sessionID, run)
	if err != nil {
		log.Printf("[agent] Failed to save tool run: %v", err)
		return 0
	}
	return runID
}

// countByType returns entity_type → count from a findings slice.
func countByType(findings []store.Finding) map[string]int {
	counts := make(map[string]int)
	for _, f := range findings {
		counts[f.EntityType]++
	}
	return counts
}

// sampleRawOutput extracts a sample from raw output based on strategy.
// Uses rune-safe slicing to avoid splitting multi-byte UTF-8 characters.
func sampleRawOutput(raw []byte, strategy string, maxSize int) string {
	if len(raw) == 0 {
		return ""
	}
	if maxSize <= 0 {
		maxSize = 2000
	}

	text := string(raw)
	runeCount := utf8.RuneCountInString(text)

	switch strategy {
	case "head_tail":
		if runeCount <= maxSize {
			return text
		}
		half := maxSize / 2
		head := truncateRunes(text, half)
		tail := lastRunes(text, half)
		return head + "\n...[truncated]...\n" + tail

	case "full":
		if runeCount <= maxSize {
			return text
		}
		return truncateRunes(text, maxSize) + "\n...[truncated]..."

	default: // "head_tail" is the default
		if runeCount <= maxSize {
			return text
		}
		half := maxSize / 2
		head := truncateRunes(text, half)
		tail := lastRunes(text, half)
		return head + "\n...[truncated]...\n" + tail
	}
}

// truncateRunes returns the first n runes of s.
func truncateRunes(s string, n int) string {
	i := 0
	for count := 0; count < n && i < len(s); count++ {
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
	}
	return s[:i]
}

// lastRunes returns the last n runes of s.
func lastRunes(s string, n int) string {
	i := len(s)
	for count := 0; count < n && i > 0; count++ {
		_, size := utf8.DecodeLastRuneInString(s[:i])
		i -= size
	}
	return s[i:]
}

// buildStdinFromFindings gathers prior findings matching the tool's requires
// list and returns them as newline-delimited bytes for piping to stdin.
// Returns nil if the tool doesn't accept stdin or no relevant findings exist.
func (a *Agent) buildStdinFromFindings(sessionID string, manifest *tools.ToolManifest) []byte {
	if !manifest.AcceptsStdin || len(manifest.Requires) == 0 {
		return nil
	}

	var lines []string
	for _, entityType := range manifest.Requires {
		values, err := a.store.GetFindingValues(sessionID, entityType, 10000)
		if err != nil {
			log.Printf("[agent] Failed to get %s findings for stdin: %v", entityType, err)
			continue
		}
		lines = append(lines, values...)
	}

	if len(lines) == 0 {
		return nil
	}

	return []byte(strings.Join(lines, "\n") + "\n")
}

// runTool executes a tool using either Run or RunWithStdin based on manifest config.
func (a *Agent) runTool(ctx context.Context, sessionID string, manifest *tools.ToolManifest, args map[string]string) *tools.RunResult {
	stdin := a.buildStdinFromFindings(sessionID, manifest)
	if stdin != nil {
		return a.runner.RunWithStdin(ctx, manifest, args, stdin)
	}

	// For stdin-based tools with no findings available yet, use the target
	// as stdin input. This handles bootstrap cases like "dnsx requires domain
	// findings, but the target IS the domain" — common at session start.
	if manifest.AcceptsStdin && args["target"] != "" {
		target := args["target"]
		return a.runner.RunWithStdin(ctx, manifest, args, []byte(target+"\n"))
	}

	return a.runner.Run(ctx, manifest, args)
}

// persistSessionCost writes the Router's in-memory cost totals to the session
// row in the database. Called after each iteration and before every return.
func (a *Agent) persistSessionCost(sessionID string) {
	costs := a.router.GetCostSession()
	if err := a.store.SetSessionCost(sessionID, costs.TotalCost, costs.TotalTokens); err != nil {
		log.Printf("[agent] Failed to persist session cost: %v", err)
	}
}

// Memory type constants for session_memory table.
const (
	memTypeFailures = "failure_tracker"
	memTypeYield    = "yield_tracker"
	memTypeActions  = "action_queue"
)

// persistMemory serializes volatile agent state to the database so it can be
// restored on session resume. Called via defer alongside persistSessionCost.
func (a *Agent) persistMemory(sessionID string) {
	// Failure tracker.
	if data, err := a.failTracker.MarshalJSON(); err == nil {
		if err := a.store.SaveMemory(sessionID, memTypeFailures, data); err != nil {
			log.Printf("[agent] Failed to persist failure tracker: %v", err)
		}
	} else {
		log.Printf("[agent] Failed to marshal failure tracker: %v", err)
	}

	// Yield tracker.
	if data, err := a.yieldTracker.MarshalJSON(); err == nil {
		if err := a.store.SaveMemory(sessionID, memTypeYield, data); err != nil {
			log.Printf("[agent] Failed to persist yield tracker: %v", err)
		}
	} else {
		log.Printf("[agent] Failed to marshal yield tracker: %v", err)
	}

	// Action queue (pending discovery pivots).
	if a.actionQueue.Len() > 0 {
		if data, err := a.actionQueue.MarshalJSON(); err == nil {
			if err := a.store.SaveMemory(sessionID, memTypeActions, data); err != nil {
				log.Printf("[agent] Failed to persist action queue: %v", err)
			}
		} else {
			log.Printf("[agent] Failed to marshal action queue: %v", err)
		}
	}
}

// restoreMemory loads previously persisted agent state from the database.
// Non-fatal: if any memory type is missing or corrupt, the agent starts fresh
// for that component (with a log warning). Returns true if any state was restored.
func (a *Agent) restoreMemory(sessionID string) bool {
	restored := false

	// Failure tracker.
	if data, err := a.store.LoadMemory(sessionID, memTypeFailures); err != nil {
		// Non-fatal: start with fresh failure tracker.
	} else if data != nil {
		if err := a.failTracker.RestoreFrom(data); err != nil {
			log.Printf("[agent] Warning: corrupt failure tracker memory, starting fresh: %v", err)
		} else {
			restored = true
		}
	}

	// Yield tracker.
	if data, err := a.store.LoadMemory(sessionID, memTypeYield); err != nil {
		// Non-fatal: start with fresh yield tracker.
	} else if data != nil {
		if err := a.yieldTracker.RestoreFrom(data); err != nil {
			log.Printf("[agent] Warning: corrupt yield tracker memory, starting fresh: %v", err)
		} else {
			restored = true
		}
	}

	// Action queue.
	if data, err := a.store.LoadMemory(sessionID, memTypeActions); err != nil {
		// Non-fatal: start with fresh action queue.
	} else if data != nil {
		if err := a.actionQueue.RestoreFrom(data); err != nil {
			log.Printf("[agent] Warning: corrupt action queue memory, starting fresh: %v", err)
		} else {
			restored = true
		}
	}

	return restored
}

// resolveTargetForTool handles smart target resolution for tools:
//
//  0. For web tools (requiring "endpoint" or "domain") where the target is a
//     bare IP: substitute with discovered hostnames (subdomains/domains) that
//     resolve to that IP. Virtual hosting, SNI, and CDN routing all depend on
//     the Host header — bare IPs often return default pages or 403s.
//
//  1. For tools requiring "endpoint": if the original target is a CIDR or bare
//     IP with no HTTP scheme, build a comma-separated list of HTTP URLs from
//     discovered service findings, preferring hostnames over bare IPs.
//     Falls back to "http://{ip}" for each discovered IP if no services are known yet.
//
//  2. For tools requiring "ip" with a CIDR target: if we already have discovered
//     live hosts, narrow the CIDR to only those IPs. This prevents re-scanning
//     an entire /24 when a ping sweep already found the live hosts.
//
//  3. For tools requiring "ip" with a domain target: substitute the first
//     resolved IP from findings so tools like nmap don't fail DNS resolution.
func (a *Agent) resolveTargetForTool(sessionID string, manifest *tools.ToolManifest, args map[string]string) {
	target := args["target"]
	if target == "" {
		return
	}

	requiresEndpoint := false
	requiresIP := false
	requiresDomain := false
	for _, req := range manifest.Requires {
		switch req {
		case "endpoint":
			requiresEndpoint = true
		case "ip":
			requiresIP = true
		case "domain":
			requiresDomain = true
		}
	}

	isWebTool := requiresEndpoint || requiresDomain

	// ── Case 0: web tool with bare IP target — prefer hostname ─────────────
	// Virtual hosting, SNI, and CDN routing depend on the Host header.
	// Hitting a bare IP often returns a default page, 403, or wrong site.
	// Look up hostnames (subdomains/domains) that resolve to this IP.
	if isWebTool && !requiresIP && looksLikeIP(target) && !strings.Contains(target, "/") {
		hostnames, err := a.store.GetHostnamesForIP(sessionID, target, 20)
		if err == nil && len(hostnames) > 0 {
			if requiresEndpoint {
				// Build proper URLs from hostnames + discovered services.
				urls := a.buildEndpointURLsFromHosts(sessionID, hostnames, target)
				if len(urls) > 0 {
					joined := strings.Join(urls, ",")
					log.Printf("[agent] Substituting IP %q with hostname URLs for %s: %s",
						target, manifest.Name, joined)
					args["target"] = joined
					return
				}
			}
			// For tools that just need a domain (httpx, katana, webscope):
			// use the first hostname directly.
			log.Printf("[agent] Substituting IP %q with hostname %q for %s (Host header)",
				target, hostnames[0], manifest.Name)
			args["target"] = hostnames[0]
			return
		}
		// No hostnames found — fall through to existing Cases.
	}

	// ── Case 1: tool needs endpoints and target is a CIDR or bare IP ────────
	if requiresEndpoint && (strings.Contains(target, "/") || looksLikeIP(target)) {
		urls := a.buildEndpointURLs(sessionID, target)
		if len(urls) > 0 {
			joined := strings.Join(urls, ",")
			args["target"] = joined
			return
		}
		// No endpoints discovered yet — fall through to IP substitution or leave as-is.
	}

	// ── Case 2: tool needs IP and target is a CIDR — narrow to live hosts ───
	// After host discovery (ping sweep), we know which IPs are alive. Replace
	// the broad CIDR with just those IPs so port/service scans don't waste
	// time on the entire range. This is the programmatic safety net — even if
	// the LLM fails to narrow, we do it here.
	if requiresIP && strings.Contains(target, "/") {
		ips, err := a.store.GetFindingValues(sessionID, "ip", 254)
		if err == nil && len(ips) > 0 {
			narrowed := strings.Join(ips, ",")
			args["target"] = narrowed
			return
		}
		// No hosts discovered yet — first scan, leave CIDR intact for host discovery.
	}

	// ── Case 3: tool needs IP and target is a domain ─────────────────────────
	if requiresIP && !looksLikeIP(target) && !strings.Contains(target, "/") {
		ips, err := a.store.GetFindingValues(sessionID, "ip", 10)
		if err != nil || len(ips) == 0 {
			return
		}
		log.Printf("[agent] Substituting domain %q with resolved IP %q for %s",
			target, ips[0], manifest.Name)
		args["target"] = ips[0]
		return
	}

	// ── Case 4: subdomain tool and target is already a subdomain ────────────
	// Subdomain enumeration tools (subfinder, subscope) work best on apex/root
	// domains. If the target has 3+ labels (e.g., "app.example.com"), strip
	// the leftmost label so the tool enumerates siblings, not sub-subdomains.
	if isSubdomainTool(manifest) && !looksLikeIP(target) && !strings.Contains(target, "/") {
		labels := strings.Split(target, ".")
		if len(labels) >= 3 {
			parent := strings.Join(labels[1:], ".")
			args["target"] = parent
		}
	}
}

// buildEndpointURLs constructs HTTP/HTTPS URLs from discovered service findings.
// Services are stored as "port:proto" (e.g. "80:http", "443:https", "8080:http").
// Prefers hostnames over bare IPs when available — virtual hosting and SNI
// require the correct Host header for proper routing.
func (a *Agent) buildEndpointURLs(sessionID, originalTarget string) []string {
	// Get discovered IPs.
	ips, err := a.store.GetFindingValues(sessionID, "ip", 20)
	if err != nil || len(ips) == 0 {
		return nil
	}

	// Build the list of hosts to use — prefer hostnames over bare IPs.
	// For each IP, look up associated hostnames; fall back to the bare IP
	// only if no hostnames are known.
	var hosts []string
	seen := make(map[string]bool)
	for _, ip := range ips {
		hostnames, _ := a.store.GetHostnamesForIP(sessionID, ip, 10)
		if len(hostnames) > 0 {
			for _, h := range hostnames {
				if !seen[h] {
					seen[h] = true
					hosts = append(hosts, h)
				}
			}
		} else {
			if !seen[ip] {
				seen[ip] = true
				hosts = append(hosts, ip)
			}
		}
	}

	// Get discovered services.
	services, err := a.store.GetFindingValues(sessionID, "service", 50)
	if err != nil || len(services) == 0 {
		// No services yet — return bare https URLs for each host.
		var urls []string
		for _, h := range hosts {
			urls = append(urls, "https://"+h)
		}
		return urls
	}

	// Build URLs from service findings. Format: "port:proto" e.g. "80:http", "443:https"
	httpPorts := make(map[string]string) // port → scheme
	for _, svc := range services {
		parts := strings.SplitN(svc, ":", 2)
		if len(parts) != 2 {
			continue
		}
		port, proto := parts[0], strings.ToLower(parts[1])
		// Only include HTTP-family services.
		switch {
		case strings.HasPrefix(proto, "https") || port == "443" || port == "8443" || port == "7443":
			httpPorts[port] = "https"
		case strings.HasPrefix(proto, "http"):
			httpPorts[port] = "http"
		}
	}

	if len(httpPorts) == 0 {
		// No HTTP services found — return bare https for each host.
		var urls []string
		for _, h := range hosts {
			urls = append(urls, "https://"+h)
		}
		return urls
	}

	// Build one URL per (host, port) combination.
	var urls []string
	for _, host := range hosts {
		for port, scheme := range httpPorts {
			if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
				urls = append(urls, fmt.Sprintf("%s://%s", scheme, host))
			} else {
				urls = append(urls, fmt.Sprintf("%s://%s:%s", scheme, host, port))
			}
		}
	}
	return urls
}

// buildEndpointURLsFromHosts constructs HTTP/HTTPS URLs using hostnames instead
// of bare IPs. This is critical for virtual hosting, SNI, and CDN routing where
// the Host header determines which site is served. Falls back to the fallbackIP
// if no HTTP services are known yet.
func (a *Agent) buildEndpointURLsFromHosts(sessionID string, hostnames []string, fallbackIP string) []string {
	// Get discovered services to determine ports and schemes.
	services, err := a.store.GetFindingValues(sessionID, "service", 50)
	if err != nil || len(services) == 0 {
		// No services discovered yet — return bare https URLs for each hostname
		// (prefer https since most modern services use it).
		var urls []string
		for _, h := range hostnames {
			urls = append(urls, "https://"+h)
		}
		return urls
	}

	// Parse HTTP-family services from discovered service findings.
	httpPorts := make(map[string]string) // port → scheme
	for _, svc := range services {
		parts := strings.SplitN(svc, ":", 2)
		if len(parts) != 2 {
			continue
		}
		port, proto := parts[0], strings.ToLower(parts[1])
		switch {
		case strings.HasPrefix(proto, "https") || port == "443" || port == "8443" || port == "7443":
			httpPorts[port] = "https"
		case strings.HasPrefix(proto, "http"):
			httpPorts[port] = "http"
		}
	}

	if len(httpPorts) == 0 {
		// No HTTP services — return bare https URLs for each hostname.
		var urls []string
		for _, h := range hostnames {
			urls = append(urls, "https://"+h)
		}
		return urls
	}

	// Build URLs pairing hostnames with discovered HTTP ports/schemes.
	var urls []string
	for _, host := range hostnames {
		for port, scheme := range httpPorts {
			if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
				urls = append(urls, fmt.Sprintf("%s://%s", scheme, host))
			} else {
				urls = append(urls, fmt.Sprintf("%s://%s:%s", scheme, host, port))
			}
		}
	}
	return urls
}

// looksLikeIP returns true if the string is a valid IPv4 or IPv6 address.
func looksLikeIP(s string) bool {
	return net.ParseIP(s) != nil
}

// isSubdomainTool returns true if the tool is a subdomain enumeration tool.
// These tools work best with apex/root domains rather than subdomains.
func isSubdomainTool(manifest *tools.ToolManifest) bool {
	for _, tag := range manifest.Tags {
		if strings.EqualFold(tag, "subdomain") {
			return true
		}
	}
	return false
}

// recordBadDecision persists a rejected tool selection for cheap-LLM feedback.
// Non-fatal — errors are logged but not propagated.
func (a *Agent) recordBadDecision(sessionID string, decision *ToolDecision, reason string) {
	target := ""
	if decision.Args != nil {
		target = decision.Args["target"]
	}
	if err := a.store.SaveBadDecision(sessionID, decision.Tool, target, reason); err != nil {
		log.Printf("[agent] Failed to record bad decision: %v", err)
	}
}

// toolNameValidator returns a CompleteStructured validator that rejects
// ToolDecisions referencing tools not in the available set. This gives the
// LLM's retry loop a chance to self-correct hallucinated tool names before
// the response reaches the agent loop.
func toolNameValidator(available []tools.ToolSummary) func(ToolDecision) error {
	allowed := make(map[string]bool, len(available))
	var names []string
	for _, ts := range available {
		allowed[strings.ToLower(ts.Name)] = true
		names = append(names, ts.Name)
	}
	return func(d ToolDecision) error {
		if d.Tool == "" {
			return fmt.Errorf("empty tool name in decision")
		}
		if !allowed[strings.ToLower(d.Tool)] {
			return fmt.Errorf("tool %q does not exist — valid tools: %v", d.Tool, names)
		}
		return nil
	}
}
