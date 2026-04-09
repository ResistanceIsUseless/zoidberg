package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ── Coordinator ────────────────────────────────────────────────────────────
//
// The coordinator is reactive, not plan-driven. It monitors for signals and
// gaps, spawns sub-agents when parallel work is identified, and enforces
// budget constraints. When subagent mode is disabled (default), the coordinator
// wraps the existing Agent.Run() loop — intelligence layers (L1 and L2)
// still work, only Layer 3 (parallelism) requires the coordinator.
//
// Design: docs/PARALLEL_SUBAGENT_DESIGN.md, Section 9.

// Coordinator orchestrates the main agent and sub-agents.
type Coordinator struct {
	// Shared infrastructure (all thread-safe).
	router     *llm.Router
	registry   *tools.Registry
	runner     *tools.Runner
	parser     *tools.ParserEngine
	store      *store.Store
	writer     *store.Writer // dual-write fan-out: SQLite + Neo4j asset graph
	config     *config.Config
	promptsDir string

	// Shared tracking (thread-safe).
	failTracker  *failureTracker
	yieldTracker *yieldTracker

	// Task lifecycle.
	taskRegistry *TaskRegistry

	// Inter-agent communication.
	findingsBus chan FindingEvent

	// Events for UI.
	Events chan Event

	// Sub-agent tracking.
	mu           sync.Mutex
	subAgents    map[string]*SubAgent
	spawnedHosts map[string]bool // hosts with existing per-host sub-agents
	agentSeq     int
	wg           sync.WaitGroup // tracks running sub-agents
}

// FindingEvent is sent on the findings bus when a sub-agent discovers something.
type FindingEvent struct {
	TaskID     string
	AgentID    string
	GapType    string
	EntityType string
	Count      int
	ToolName   string
	Signals    []Signal
	Timestamp  time.Time
}

// ── Event types for UI ─────────────────────────────────────────────────────

// EventSubAgentSpawn is emitted when a sub-agent is created.
type EventSubAgentSpawn struct {
	AgentID string   `json:"agent_id"`
	TaskID  string   `json:"task_id"`
	GapType string   `json:"gap_type"`
	Tools   []string `json:"tools"`
}

// EventSubAgentComplete is emitted when a sub-agent finishes.
type EventSubAgentComplete struct {
	AgentID    string `json:"agent_id"`
	TaskID     string `json:"task_id"`
	GapType    string `json:"gap_type"`
	StopReason string `json:"stop_reason"`
	Turns      int    `json:"turns"`
}

// EventCoordinatorStatus is emitted periodically with coordinator state.
type EventCoordinatorStatus struct {
	ActiveAgents int                 `json:"active_agents"`
	TotalTasks   int                 `json:"total_tasks"`
	Summary      TaskRegistrySummary `json:"summary"`
}

// ── Construction ───────────────────────────────────────────────────────────

// NewCoordinator creates a coordinator from the same dependencies as Agent.
func NewCoordinator(
	router *llm.Router,
	registry *tools.Registry,
	runner *tools.Runner,
	parser *tools.ParserEngine,
	s *store.Store,
	writer *store.Writer,
	cfg *config.Config,
) *Coordinator {
	return &Coordinator{
		router:       router,
		registry:     registry,
		runner:       runner,
		parser:       parser,
		store:        s,
		writer:       writer,
		config:       cfg,
		promptsDir:   cfg.Prompts.Dir,
		failTracker:  newFailureTracker(),
		yieldTracker: newYieldTracker(),
		taskRegistry: NewTaskRegistry(),
		findingsBus:  make(chan FindingEvent, 100),
		Events:       make(chan Event, 100),
		subAgents:    make(map[string]*SubAgent),
		spawnedHosts: make(map[string]bool),
	}
}

// EventsChan returns the coordinator's event channel (satisfies Runner interface).
func (c *Coordinator) EventsChan() chan Event { return c.Events }

// ── Tool execution (delegated to shared infrastructure) ────────────────────
// These methods provide sub-agents access to tool execution without
// needing a full *Agent instance. They mirror the Agent methods.

// executeToolWithRetry runs a tool with retry logic.
// Thread-safe — uses only the runner and shared state.
func (c *Coordinator) executeToolWithRetry(
	ctx context.Context,
	sessionID string,
	manifest *tools.ToolManifest,
	decision *ToolDecision,
) *tools.RunResult {
	var result *tools.RunResult
	maxAttempts := c.failTracker.MaxRetries() + 1

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		result = c.runTool(ctx, sessionID, manifest, decision.Args)

		if result.Error == nil || ctx.Err() != nil {
			break
		}

		if attempt < maxAttempts {
			log.Printf("[coordinator] Tool %s failed (attempt %d/%d): %v — retrying in 2s",
				decision.Tool, attempt, maxAttempts, result.Error)
			select {
			case <-time.After(2 * time.Second):
			case <-ctx.Done():
				return result
			}
		}
	}

	return result
}

// runTool executes a single tool invocation.
func (c *Coordinator) runTool(ctx context.Context, sessionID string, manifest *tools.ToolManifest, args map[string]string) *tools.RunResult {
	// Sub-agents don't use stdin piping for now (the main agent handles that).
	return c.runner.Run(ctx, manifest, args)
}

// ── Coordinator lifecycle ──────────────────────────────────────────────────

// Run executes the coordinator's reactive lifecycle.
// It runs the main agent loop and spawns sub-agents for reactive gaps.
//
// When subagent.enabled is false (default), this is equivalent to Agent.Run()
// with intelligence layers active but no parallelism.
func (c *Coordinator) Run(ctx context.Context, sessionID string) error {
	// Set session target on the writer for graph mapping.
	if c.writer != nil {
		if session, err := c.store.GetSession(sessionID); err == nil {
			c.writer.SetSessionTarget(session.Target)
		}
	}

	// Register LLM call logging hook — persists every API call to llm_calls table.
	// This covers all calls from the main agent, sub-agents, and any future code
	// that uses the shared router.
	c.router.SetCallHook(func(rec llm.LLMCallRecord) {
		if err := c.store.SaveLLMCall(sessionID, store.LLMCall{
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
			log.Printf("[coordinator] Failed to log LLM call: %v", err)
		}
	})
	defer c.router.SetCallHook(nil)

	// Close the events channel when Run() returns so consumers using
	// `for ev := range Events` exit cleanly. We track the internal
	// goroutines (monitorFindings, pipeEvents) with internalWG to
	// guarantee they've stopped writing before we close.
	var internalWG sync.WaitGroup
	defer func() {
		internalWG.Wait()
		close(c.Events)
	}()

	// Start findings monitor goroutine.
	monitorCtx, monitorCancel := context.WithCancel(ctx)
	defer monitorCancel()
	internalWG.Add(1)
	go func() {
		defer internalWG.Done()
		c.monitorFindings(monitorCtx)
	}()

	// Register main agent as a task.
	mainTaskID := c.taskRegistry.TaskCreate("main")
	c.taskRegistry.TaskUpdate(mainTaskID, func(t *Task) {
		t.State = TaskRunning
		t.AgentID = "main"
		t.StartedAt = time.Now()
	})

	// Create the main Agent (existing sequential loop with intelligence layers).
	mainAgent := NewAgent(c.router, c.registry, c.runner, c.parser, c.store, c.writer, c.config)

	// Pipe main agent events to coordinator events.
	// Use dedicated cancel context so the goroutine is cleaned up when Run() returns,
	// even if the parent ctx is not cancelled (normal completion path).
	pipeCtx, pipeCancel := context.WithCancel(ctx)
	defer pipeCancel()
	internalWG.Add(1)
	go func() {
		defer internalWG.Done()
		c.pipeEvents(pipeCtx, mainAgent.Events)
	}()

	// The main agent's Run() drives the primary loop.
	// When subagents are enabled, we run iterations manually and check for
	// reactive gaps between each one. When disabled, just delegate to Run().
	if !c.config.SubAgent.Enabled {
		runErr := mainAgent.Run(ctx, sessionID)
		if errors.Is(runErr, context.Canceled) {
			c.taskRegistry.TaskStop(mainTaskID, StopCancelled)
		} else {
			c.taskRegistry.TaskStop(mainTaskID, StopCompleted)
		}
		c.waitForSubAgents()
		return runErr
	}

	// ── Subagent-enabled mode: iterate manually with reactive gap checks ──

	for iter := 0; iter < c.config.Agent.MaxIterations; iter++ {
		select {
		case <-ctx.Done():
			c.taskRegistry.TaskStop(mainTaskID, StopCancelled)
			c.store.UpdateSessionStatus(sessionID, "stopped")
			c.cancelAllSubAgents()
			c.waitForSubAgents()
			return ctx.Err()
		default:
		}

		if c.isBudgetExhausted() {
			log.Printf("[coordinator] Budget exhausted")
			c.emitEvent("budget_exhausted", nil)
			c.taskRegistry.TaskStop(mainTaskID, StopBudget)
			c.store.UpdateSessionStatus(sessionID, "stopped")
			c.cancelAllSubAgents()
			break
		}

		// Re-fetch session each iteration to pick up updated iteration count,
		// findings counts, etc. — mirrors Agent.Run() behavior.
		session, err := c.store.GetSession(sessionID)
		if err != nil {
			log.Printf("[coordinator] Failed to get session: %v", err)
			c.store.UpdateSessionStatus(sessionID, "failed")
			break
		}

		// Build context and identify gap for main agent iteration.
		agentCtx, gap, err := c.buildMainAgentContext(sessionID, session, iter)
		if err != nil {
			log.Printf("[coordinator] Failed to build context: %v", err)
			c.store.UpdateSessionStatus(sessionID, "failed")
			break
		}

		// Run one iteration of the main agent.
		result := mainAgent.executeIteration(ctx, sessionID, agentCtx, gap)

		// Update main task stats.
		if result.Tool != "" {
			c.taskRegistry.TaskAddOutput(mainTaskID, TaskOutput{
				Tool:     result.Tool,
				Findings: result.Inserted,
			})
		}

		// Global circuit breaker — stop burning iterations on repeated failures.
		if mainAgent.failTracker.GlobalFailureCount() >= 5 {
			reason := "5 consecutive tool failures — aborting to prevent waste"
			c.emitEvent("error", EventError{Message: reason})
			c.emitEvent("done", EventDone{Reason: reason, Iterations: iter})
			c.store.UpdateSessionStatus(sessionID, "failed")
			log.Printf("[coordinator] %s", reason)
			break
		}

		// Check for reactive gaps (signal-derived entity types with no coverage).
		if c.config.SubAgent.Enabled {
			c.checkAndSpawnSubAgents(ctx, sessionID, agentCtx)
		}

		// Check for newly discovered hosts and spawn per-host sub-agents.
		if c.config.SubAgent.Enabled && c.config.SubAgent.PerHostEnabled {
			c.checkAndSpawnHostAgents(ctx, sessionID)
		}

		c.store.IncrementIteration(sessionID)

		// Emit status update.
		c.emitEvent("coordinator_status", EventCoordinatorStatus{
			ActiveAgents: c.taskRegistry.ActiveCount(),
			TotalTasks:   c.taskRegistry.Summary().Total,
			Summary:      c.taskRegistry.Summary(),
		})
	}

	c.taskRegistry.TaskStop(mainTaskID, StopCompleted)
	c.store.UpdateSessionStatus(sessionID, "done")
	c.waitForSubAgents()
	return nil
}

// ── Context building for main agent ────────────────────────────────────────

// buildMainAgentContext creates the context and gap analysis for a main agent iteration.
func (c *Coordinator) buildMainAgentContext(
	sessionID string,
	session *store.Session,
	iteration int,
) (*AgentContext, *GapAnalysis, error) {
	ctxBuilder := NewContextBuilder(c.store, c.registry)
	ctxBuilder.Quick = c.config.Agent.Quick
	agentCtx, err := ctxBuilder.Build(session)
	if err != nil {
		return nil, nil, fmt.Errorf("build context: %w", err)
	}
	agentCtx.WordlistCatalog = buildWordlistCatalog(&c.config.Tools.Wordlists)

	gap := IdentifyGap(agentCtx, c.registry)
	return agentCtx, gap, nil
}

// ── Reactive gap detection + sub-agent spawning ────────────────────────────

// checkAndSpawnSubAgents looks for reactive gaps (signal-derived entity types
// with findings but no dedicated coverage) and spawns sub-agents for them.
func (c *Coordinator) checkAndSpawnSubAgents(
	ctx context.Context,
	sessionID string,
	agentCtx *AgentContext,
) {
	maxConcurrent := c.config.SubAgent.MaxConcurrentAgents
	if maxConcurrent <= 0 {
		maxConcurrent = 3
	}

	// Find reactive gaps — entity types from intelligence signals that
	// don't appear in the standard priority chains.
	reactiveGaps := c.findReactiveGaps(agentCtx)

	for _, gap := range reactiveGaps {
		if c.taskRegistry.ActiveCount() >= maxConcurrent {
			log.Printf("[coordinator] At max concurrent agents (%d), skipping gap %q",
				maxConcurrent, gap.GapType)
			break
		}

		if c.taskRegistry.HasActiveTaskForGap(gap.GapType) {
			continue // already investigating this gap
		}

		c.spawnSubAgent(ctx, sessionID, gap)
	}
}

// findReactiveGaps identifies entity types from intelligence signals that
// have findings but no standard priority chain coverage.
// These represent discoveries the agent should investigate in parallel.
func (c *Coordinator) findReactiveGaps(agentCtx *AgentContext) []*GapAnalysis {
	// Get the set of entity types that are in standard priority chains.
	chainTypes := allChainTypes(agentCtx.Mode, agentCtx.Target)

	var gaps []*GapAnalysis
	for entityType, count := range agentCtx.EntityCounts {
		if chainTypes[entityType] {
			continue // handled by normal gap analysis
		}
		if count == 0 {
			continue
		}

		// This entity type was discovered by intelligence but isn't
		// in any standard chain — it's a reactive gap.
		available := c.registry.ToolsForGap(entityType)
		if len(available) == 0 {
			continue // no tools can investigate this
		}

		toolNames := make([]string, len(available))
		for i, t := range available {
			toolNames[i] = t.Name
		}

		gaps = append(gaps, &GapAnalysis{
			GapType:      entityType,
			Reason:       fmt.Sprintf("signal-detected %s (%d findings, no chain coverage)", entityType, count),
			Available:    toolNames,
			EntityCounts: agentCtx.EntityCounts,
		})
	}

	return gaps
}

// allChainTypes returns all entity types that appear in any priority chain
// for the given mode and target. These are "covered" by normal gap analysis.
func allChainTypes(mode string, target string) map[string]bool {
	chains := chainsForMode(mode)
	targetType := DetectTargetType(target)
	chain := chains[targetType]

	types := make(map[string]bool, len(chain))
	for _, t := range chain {
		types[t] = true
	}
	return types
}

// spawnSubAgent creates and starts a sub-agent for a reactive gap.
func (c *Coordinator) spawnSubAgent(ctx context.Context, sessionID string, gap *GapAnalysis) {
	c.mu.Lock()
	c.agentSeq++
	agentID := fmt.Sprintf("sa-%d-%s", c.agentSeq, gap.GapType)
	c.mu.Unlock()

	// Create task in registry.
	taskID := c.taskRegistry.TaskCreate(gap.GapType)

	// Create cancellable context for this sub-agent.
	saCtx, saCancel := context.WithCancel(ctx)
	c.taskRegistry.TaskSetCancel(taskID, saCancel)

	// Create the sub-agent.
	sa := newSubAgent(agentID, taskID, gap.GapType, sessionID, c, saCtx, saCancel, "")

	c.mu.Lock()
	c.subAgents[agentID] = sa
	c.mu.Unlock()

	c.emitEvent("subagent_spawn", EventSubAgentSpawn{
		AgentID: agentID,
		TaskID:  taskID,
		GapType: gap.GapType,
		Tools:   sa.tools,
	})

	// Run sub-agent in a goroutine.
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[coordinator] Sub-agent %s panicked: %v", agentID, r)
				c.taskRegistry.TaskStop(taskID, StopError)
			}
		}()

		if err := sa.Run(); err != nil {
			log.Printf("[coordinator] Sub-agent %s error: %v", agentID, err)
		}

		// Clean up.
		c.mu.Lock()
		delete(c.subAgents, agentID)
		c.mu.Unlock()
	}()
}

// ── Per-host sub-agent spawning ────────────────────────────────────────────

// checkAndSpawnHostAgents queries for newly discovered host IPs and spawns
// a dedicated per-host sub-agent for each one. Each host agent runs the full
// web recon toolchain autonomously, emulating how a pentest team assigns
// one person per host.
func (c *Coordinator) checkAndSpawnHostAgents(ctx context.Context, sessionID string) {
	maxConcurrent := c.config.SubAgent.MaxConcurrentAgents
	if maxConcurrent <= 0 {
		maxConcurrent = 2
	}

	// Query discovered hosts from findings (entity_type=ip).
	findings, err := c.store.GetNotableFindings(sessionID, "ip", 50)
	if err != nil {
		log.Printf("[coordinator] Failed to query host IPs: %v", err)
		return
	}

	for _, f := range findings {
		hostIP := f.Value
		if hostIP == "" {
			continue
		}

		// Skip hosts that already have a sub-agent.
		c.mu.Lock()
		alreadySpawned := c.spawnedHosts[hostIP]
		c.mu.Unlock()
		if alreadySpawned {
			continue
		}

		// Respect max concurrent agents cap (shared with gap agents).
		if c.taskRegistry.ActiveCount() >= maxConcurrent {
			log.Printf("[coordinator] At max concurrent agents (%d), deferring host %s",
				maxConcurrent, hostIP)
			break
		}

		c.spawnHostSubAgent(ctx, sessionID, hostIP)
	}
}

// spawnHostSubAgent creates and starts a per-host sub-agent for a specific IP.
// The sub-agent starts with port scanning tools (nmap/naabu) and progressively
// unlocks more tools as entity types are discovered (services → web tools,
// domains → DNS tools, JS sources → jsrecon, etc.).
func (c *Coordinator) spawnHostSubAgent(ctx context.Context, sessionID, hostIP string) {
	c.mu.Lock()
	c.agentSeq++
	agentID := fmt.Sprintf("sa-%d-host-%s", c.agentSeq, hostIP)
	c.spawnedHosts[hostIP] = true
	c.mu.Unlock()

	// Create task in registry (gap type includes host IP for identification).
	taskID := c.taskRegistry.TaskCreate("host:" + hostIP)

	// Create cancellable context for this sub-agent.
	saCtx, saCancel := context.WithCancel(ctx)
	c.taskRegistry.TaskSetCancel(taskID, saCancel)

	// Create the sub-agent with host target scoping.
	sa := newSubAgent(agentID, taskID, "host", sessionID, c, saCtx, saCancel, hostIP)

	c.mu.Lock()
	c.subAgents[agentID] = sa
	c.mu.Unlock()

	c.emitEvent("subagent_spawn", EventSubAgentSpawn{
		AgentID: agentID,
		TaskID:  taskID,
		GapType: "host:" + hostIP,
		Tools:   sa.tools,
	})

	// Run sub-agent in a goroutine.
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[coordinator] Sub-agent %s panicked: %v", agentID, r)
				c.taskRegistry.TaskStop(taskID, StopError)
			}
		}()

		if err := sa.Run(); err != nil {
			log.Printf("[coordinator] Sub-agent %s error: %v", agentID, err)
		}

		// Clean up.
		c.mu.Lock()
		delete(c.subAgents, agentID)
		c.mu.Unlock()
	}()
}

// ── Findings monitor ───────────────────────────────────────────────────────

// monitorFindings watches the findings bus for events from sub-agents.
// It forwards events to the UI and handles budget enforcement.
func (c *Coordinator) monitorFindings(ctx context.Context) {
	for {
		select {
		case finding := <-c.findingsBus:
			c.emitEvent("subagent_finding", finding)

			// Budget check — cancel all running tasks if exhausted.
			if c.isBudgetExhausted() {
				log.Printf("[coordinator] Budget exhausted — cancelling all sub-agents")
				c.cancelAllSubAgents()
			}

		case <-ctx.Done():
			return
		}
	}
}

// ── Budget ─────────────────────────────────────────────────────────────────

// isBudgetExhausted checks if the session cost has exceeded the configured limit.
func (c *Coordinator) isBudgetExhausted() bool {
	if c.config.Budget.MaxCostPerSession <= 0 {
		return false // unlimited
	}
	costs := c.router.GetCostSession()
	return costs.TotalCost >= c.config.Budget.MaxCostPerSession
}

// ── Lifecycle helpers ──────────────────────────────────────────────────────

// cancelAllSubAgents cancels all running sub-agents.
func (c *Coordinator) cancelAllSubAgents() {
	tasks := c.taskRegistry.TaskList(TaskRunning)
	for _, t := range tasks {
		if t.AgentID == "main" {
			continue // don't cancel the main agent from here
		}
		if err := c.taskRegistry.TaskStop(t.ID, StopBudget); err != nil {
			log.Printf("[coordinator] Failed to stop task %s: %v", t.ID, err)
		}
	}
}

// waitForSubAgents blocks until all sub-agent goroutines complete.
func (c *Coordinator) waitForSubAgents() {
	c.wg.Wait()
}

// ── Event emission ─────────────────────────────────────────────────────────

// emitEvent sends an event to the UI channel (non-blocking).
func (c *Coordinator) emitEvent(eventType string, data interface{}) {
	event := Event{
		Type:      eventType,
		Data:      data,
		Timestamp: time.Now(),
	}
	select {
	case c.Events <- event:
	default:
		log.Printf("[coordinator] Events channel full, dropping %s event", eventType)
	}
}

// pipeEvents forwards events from a source channel to the coordinator's Events channel.
func (c *Coordinator) pipeEvents(ctx context.Context, source chan Event) {
	for {
		select {
		case evt, ok := <-source:
			if !ok {
				return
			}
			select {
			case c.Events <- evt:
			default:
				// Drop if full.
			}
		case <-ctx.Done():
			return
		}
	}
}
