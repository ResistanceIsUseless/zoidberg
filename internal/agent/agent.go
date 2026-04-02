package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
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
	Tool       string            `json:"tool"`
	Args       map[string]string `json:"args"`
	TimeoutSec int               `json:"timeout_sec"`
	Manifest   string            `json:"manifest"` // which manifest/preset was used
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
	cfg *config.Config,
) Runner {
	if cfg.SubAgent.Enabled {
		return NewCoordinator(router, registry, runner, parser, s, cfg)
	}
	return NewAgent(router, registry, runner, parser, s, cfg)
}

// ── Agent ──────────────────────────────────────────────────────────────────

// Agent orchestrates the autonomous tool-chaining loop.
type Agent struct {
	router       *llm.Router
	registry     *tools.Registry
	runner       *tools.Runner
	parser       *tools.ParserEngine
	store        *store.Store
	ctxBuild     *ContextBuilder
	config       *config.Config
	failTracker  *failureTracker
	yieldTracker *yieldTracker
	promptsDir   string     // directory containing prompt templates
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
}

// NewAgent creates an agent with all dependencies wired.
func NewAgent(
	router *llm.Router,
	registry *tools.Registry,
	runner *tools.Runner,
	parser *tools.ParserEngine,
	s *store.Store,
	cfg *config.Config,
) *Agent {
	return &Agent{
		router:       router,
		registry:     registry,
		runner:       runner,
		parser:       parser,
		store:        s,
		ctxBuild:     NewContextBuilder(s, registry),
		config:       cfg,
		failTracker:  newFailureTracker(),
		yieldTracker: newYieldTracker(),
		promptsDir:   cfg.Prompts.Dir,
		Events:       make(chan Event, 100),
		actionQueue:  NewActionQueue(),
	}
}

// EventsChan returns the agent's event channel (satisfies Runner interface).
func (a *Agent) EventsChan() chan Event { return a.Events }

// loadPrompt reads a prompt template from disk, falling back to a
// hardcoded default if the file is missing or unreadable.
func (a *Agent) loadPrompt(filename, fallback string) string {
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

	// Register LLM call logging hook — persists every API call to llm_calls table.
	a.router.SetCallHook(func(rec llm.LLMCallRecord) {
		if err := a.store.SaveLLMCall(sessionID, store.LLMCall{
			Tier:             rec.Tier,
			Provider:         rec.Provider,
			Model:            rec.Model,
			PromptTokens:     rec.PromptTokens,
			CompletionTokens: rec.CompletionTokens,
			Cost:             rec.Cost,
			Purpose:          rec.Purpose,
			LatencyMs:        rec.LatencyMs,
			FallbackProvider: rec.FallbackProvider,
			PromptHash:       rec.PromptHash,
			ResponseText:     rec.ResponseText,
		}); err != nil {
			log.Printf("[agent] Failed to log LLM call: %v", err)
		}
	})
	defer a.router.SetCallHook(nil) // clean up hook when run ends

	maxIter := a.config.Agent.MaxIterations
	evalInterval := a.config.Agent.SmartEvalInterval

	log.Printf("[agent] Starting loop for %s (target=%s, mode=%s, max=%d)",
		sessionID, session.Target, session.Mode, maxIter)

	// Persist session cost and volatile memory to DB on every exit path.
	defer a.persistSessionCost(sessionID)
	defer a.persistMemory(sessionID)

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

	for {
		// Check context cancellation.
		select {
		case <-ctx.Done():
			a.store.UpdateSessionStatus(sessionID, "paused")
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
		agentCtx, err := a.ctxBuild.Build(session)
		if err != nil {
			return fmt.Errorf("build context (iter %d): %w", session.Iteration, err)
		}
		agentCtx.MaxIter = maxIter
		agentCtx.YieldSummary = a.yieldTracker.YieldSummary()
		if isResuming {
			agentCtx.Resuming = true
			isResuming = false // only flag the first iteration after resume
		}

		// ── 2. Gap heuristic ───────────────────────────────────────────
		gap := IdentifyGap(agentCtx, a.registry)

		// Filter blacklisted tools from the available set.
		gap.Available = a.failTracker.FilterBlacklisted(gap.Available)

		// Filter exhausted tools (zero-yield) from the available set.
		gap.Available = a.yieldTracker.FilterExhausted(gap.Available, gap.GapType)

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
					a.store.UpdateSessionStatus(sessionID, "paused")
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
		log.Printf("[agent] Iteration %d — gap: %s (%s)",
			session.Iteration, gap.GapType, gap.Reason)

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
						log.Printf("[agent] Not enough tools passed guardrails for concurrent execution")
						a.store.IncrementIteration(sessionID)
						continue
					}

					log.Printf("[agent] Running %d tools concurrently", len(decisions))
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
					log.Printf("[agent] Concurrent iteration complete — %d findings from %d tools",
						totalInserted, len(results))
					continue
				}
			}
		}

		// ── 5. Execute single-tool iteration (select → guardrails → run → parse → store) ──
		iterResult := a.executeIteration(ctx, sessionID, agentCtx, gap)

		// ── 5b. LLM failure backoff ──────────────────────────────────
		// If the iteration was skipped because the LLM is unavailable (all providers
		// failed), add exponential backoff and eventually pause the session.
		if iterResult.Skipped && strings.Contains(iterResult.SkipReason, "all providers failed") {
			a.consecutiveLLMFailures++
			backoff := time.Duration(1<<min(a.consecutiveLLMFailures, 6)) * time.Second // 2s, 4s, 8s, 16s, 32s, 64s cap
			log.Printf("[agent] LLM unavailable (%d consecutive failures) — backing off %s", a.consecutiveLLMFailures, backoff)
			a.emit("error", EventError{
				Message: fmt.Sprintf("All LLM providers failed (%d consecutive). Retrying in %s. Check API keys and provider status.", a.consecutiveLLMFailures, backoff),
			})

			if a.consecutiveLLMFailures >= 5 {
				reason := fmt.Sprintf("all LLM providers failed %d consecutive times — pausing session", a.consecutiveLLMFailures)
				a.emit("error", EventError{Message: reason})
				a.emit("done", EventDone{Reason: reason, Iterations: session.Iteration})
				a.store.UpdateSessionStatus(sessionID, "paused")
				log.Printf("[agent] %s", reason)
				return fmt.Errorf("%s", reason)
			}

			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				a.store.UpdateSessionStatus(sessionID, "paused")
				return ctx.Err()
			}
			// Don't increment iteration — the LLM failure isn't a real attempt.
			a.persistSessionCost(sessionID)
			continue
		}

		// LLM succeeded (or skip was for a non-LLM reason) — reset counter.
		if !iterResult.Skipped {
			a.consecutiveLLMFailures = 0
		}

		// Cost update.
		costs := a.router.GetCostSession()
		a.emit("cost_update", EventCostUpdate{
			SessionTotal: costs.TotalCost,
			Tokens:       costs.TotalTokens,
		})

		a.store.IncrementIteration(sessionID)
		a.persistSessionCost(sessionID)
		log.Printf("[agent] Iteration %d complete — %d new findings stored",
			session.Iteration, iterResult.Inserted)
	}
}

// ── LLM interactions ───────────────────────────────────────────────────────

// selectTool asks the LLM to freely choose the best next action.
// The LLM sees ALL available (non-blacklisted, non-exhausted) tools, not just gap-filtered
// ones. The gap is provided as a soft hint. This mirrors how OpenCode/Goose
// work — the model has full agency over what to do next.
//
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
		// The LLM picks the best tool for the objective. Still saves context vs
		// having no guidance at all.
		log.Printf("[agent] Discovery pivot (objective): %s — %s", action.Objective, action.Reason)
		prompt := agentCtx.FormatToolSelectWithObjective(gap, available, &action)

		systemPrompt := a.loadPrompt("tool_select.md",
			"You are an autonomous offensive security agent. Decide the best next action given the full situation. Respond only with valid JSON.")

		messages := []llm.Message{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: prompt},
		}

		decision, err := llm.CompleteStructured[ToolDecision](llm.WithPurpose(ctx, "tool_select_discovery"), a.router, "cheap", messages)
		if err != nil {
			return nil, fmt.Errorf("cheap LLM (discovery objective): %w", err)
		}

		// Annotate the reason with discovery context.
		decision.Reason = fmt.Sprintf("[DISCOVERY] %s — %s", action.Objective, decision.Reason)

		// Validate + normalize (same as normal path below).
		if !allowedSet[strings.ToLower(decision.Tool)] {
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

	decision, err := llm.CompleteStructured[ToolDecision](llm.WithPurpose(ctx, "tool_select"), a.router, "cheap", messages)
	if err != nil {
		return nil, fmt.Errorf("cheap LLM: %w", err)
	}

	// Validate the selected tool exists and is not blacklisted.
	if !allowedSet[strings.ToLower(decision.Tool)] {
		// LLM hallucinated or picked a blacklisted tool — fall back to gap tools.
		for _, ts := range available {
			for _, gapTool := range gap.Available {
				if strings.EqualFold(ts.Name, gapTool) {
					log.Printf("[agent] LLM selected unavailable tool %q — falling back to gap tool %q", decision.Tool, ts.Name)
					decision.Tool = ts.Name
					decision.Reason = fmt.Sprintf("(fallback from %q) %s", decision.Tool, decision.Reason)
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

// ── Helpers ────────────────────────────────────────────────────────────────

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

	log.Printf("[agent] Piping %d findings to %s stdin", len(lines), manifest.Name)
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
		log.Printf("[agent] No prior findings for %s stdin — using target %q as input", manifest.Name, target)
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

	log.Printf("[agent] Session memory persisted for %s", sessionID)
}

// restoreMemory loads previously persisted agent state from the database.
// Non-fatal: if any memory type is missing or corrupt, the agent starts fresh
// for that component (with a log warning). Returns true if any state was restored.
func (a *Agent) restoreMemory(sessionID string) bool {
	restored := false

	// Failure tracker.
	if data, err := a.store.LoadMemory(sessionID, memTypeFailures); err != nil {
		log.Printf("[agent] Warning: failed to load failure tracker memory: %v", err)
	} else if data != nil {
		if err := a.failTracker.RestoreFrom(data); err != nil {
			log.Printf("[agent] Warning: corrupt failure tracker memory, starting fresh: %v", err)
		} else {
			restored = true
			log.Printf("[agent] Restored failure tracker state")
		}
	}

	// Yield tracker.
	if data, err := a.store.LoadMemory(sessionID, memTypeYield); err != nil {
		log.Printf("[agent] Warning: failed to load yield tracker memory: %v", err)
	} else if data != nil {
		if err := a.yieldTracker.RestoreFrom(data); err != nil {
			log.Printf("[agent] Warning: corrupt yield tracker memory, starting fresh: %v", err)
		} else {
			restored = true
			log.Printf("[agent] Restored yield tracker state: %s", a.yieldTracker.ExhaustedSummary())
		}
	}

	// Action queue.
	if data, err := a.store.LoadMemory(sessionID, memTypeActions); err != nil {
		log.Printf("[agent] Warning: failed to load action queue memory: %v", err)
	} else if data != nil {
		if err := a.actionQueue.RestoreFrom(data); err != nil {
			log.Printf("[agent] Warning: corrupt action queue memory, starting fresh: %v", err)
		} else {
			restored = true
			log.Printf("[agent] Restored action queue with %d pending actions", a.actionQueue.Len())
		}
	}

	return restored
}

// resolveTargetForTool handles smart target resolution for tools:
//
//  1. For tools requiring "endpoint": if the original target is a CIDR or bare
//     IP with no HTTP scheme, build a comma-separated list of HTTP URLs from
//     discovered service findings (e.g. "http://192.168.0.30:80,https://192.168.0.30:443").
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
	for _, req := range manifest.Requires {
		switch req {
		case "endpoint":
			requiresEndpoint = true
		case "ip":
			requiresIP = true
		}
	}

	// ── Case 1: tool needs endpoints and target is a CIDR or bare IP ────────
	if requiresEndpoint && (strings.Contains(target, "/") || looksLikeIP(target)) {
		urls := a.buildEndpointURLs(sessionID, target)
		if len(urls) > 0 {
			joined := strings.Join(urls, ",")
			log.Printf("[agent] Expanding %q to %d HTTP endpoints for %s", target, len(urls), manifest.Name)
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
			log.Printf("[agent] Narrowing CIDR %q to %d discovered live hosts for %s: %s",
				target, len(ips), manifest.Name, narrowed)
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
			log.Printf("[agent] Target %q looks like a subdomain — using parent domain %q for %s",
				target, parent, manifest.Name)
			args["target"] = parent
		}
	}
}

// buildEndpointURLs constructs HTTP/HTTPS URLs from discovered service findings.
// Services are stored as "port:proto" (e.g. "80:http", "443:https", "8080:http").
// It pairs each service with each discovered IP to produce the full URL list.
func (a *Agent) buildEndpointURLs(sessionID, originalTarget string) []string {
	// Get discovered IPs.
	ips, err := a.store.GetFindingValues(sessionID, "ip", 20)
	if err != nil || len(ips) == 0 {
		return nil
	}

	// Get discovered services.
	services, err := a.store.GetFindingValues(sessionID, "service", 50)
	if err != nil || len(services) == 0 {
		// No services yet — return bare http URLs for each IP.
		var urls []string
		for _, ip := range ips {
			urls = append(urls, "http://"+ip)
		}
		return urls
	}

	// Build URLs from service findings. Format: "port:proto" e.g. "80:http", "443:https"
	// Also handles "port:service:host" style if the service value includes a host.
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
		// No HTTP services found — return bare http for each IP.
		var urls []string
		for _, ip := range ips {
			urls = append(urls, "http://"+ip)
		}
		return urls
	}

	// Build one URL per (IP, port) combination.
	var urls []string
	for _, ip := range ips {
		for port, scheme := range httpPorts {
			if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
				urls = append(urls, fmt.Sprintf("%s://%s", scheme, ip))
			} else {
				urls = append(urls, fmt.Sprintf("%s://%s:%s", scheme, ip, port))
			}
		}
	}
	return urls
}

// looksLikeIP returns true if the string appears to be an IPv4 or IPv6 address.
func looksLikeIP(s string) bool {
	// Simple heuristic: contains only digits and dots (IPv4) or contains colons (IPv6).
	if strings.Contains(s, ":") {
		return true // IPv6
	}
	for _, c := range s {
		if c != '.' && (c < '0' || c > '9') {
			return false
		}
	}
	return strings.Contains(s, ".")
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
