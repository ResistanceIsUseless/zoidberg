package agent

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ── Sub-Agent ──────────────────────────────────────────────────────────────
//
// Each sub-agent is a focused worker with its own memory scope and turn loop.
// Sub-agents investigate a specific gap type (e.g., "source_exposure",
// "database_exposed") with a filtered set of tools. They share infrastructure
// (router, registry, runner, parser, store) with the coordinator but maintain
// independent state for tool selection, yield tracking, and memory.
//
// Modeled after Claude Code's forkSubagent + agentMemory pattern
// (see docs/CLAW_CODE_ARCHITECTURE_ANALYSIS.md, Section 13).

// SubAgent is a focused worker that investigates a specific gap type.
type SubAgent struct {
	id        string
	taskID    string
	gapType   string
	sessionID string

	// Parent infrastructure (shared, thread-safe)
	coordinator *Coordinator

	// Agent-scoped state (NOT shared with other agents)
	memory       *AgentMemory
	actionQueue  *ActionQueue
	failTracker  *failureTracker
	yieldTracker *yieldTracker
	tools        []string // available tool names (filtered by gap relevance)
	turnCount    int
	maxTurns     int
	stopReason   StopReason

	ctx    context.Context
	cancel context.CancelFunc
}

// ── Scoped Memory ──────────────────────────────────────────────────────────

// AgentMemory tracks a sub-agent's execution history for context building.
// This is the sub-agent's "short-term memory" — what it has done and found.
// Compacted periodically to stay within token budgets.
type AgentMemory struct {
	ToolHistory []ToolHistoryEntry
	Decisions   []string // one-liner decision logs
	Findings    []string // compact finding summaries
	Signals     []Signal // signals detected by Layer 1

	CompactAfter int // compact after this many turns (default: 8)
}

// ToolHistoryEntry records a single tool execution in agent memory.
type ToolHistoryEntry struct {
	Turn     int
	Tool     string
	Args     string
	Findings int
	Duration time.Duration
	Error    string
}

// NewAgentMemory creates a new agent memory with the given compaction threshold.
func NewAgentMemory(compactAfter int) *AgentMemory {
	if compactAfter <= 0 {
		compactAfter = 8
	}
	return &AgentMemory{
		CompactAfter: compactAfter,
	}
}

// Snapshot returns a compact string summary of agent memory for LLM context.
func (m *AgentMemory) Snapshot() string {
	var sb strings.Builder

	if len(m.ToolHistory) > 0 {
		sb.WriteString("Tool history:\n")
		for _, h := range m.ToolHistory {
			status := fmt.Sprintf("%d findings", h.Findings)
			if h.Error != "" {
				status = fmt.Sprintf("ERROR: %s", h.Error)
			}
			sb.WriteString(fmt.Sprintf("  [turn %d] %s — %s (%s)\n",
				h.Turn, h.Tool, status, h.Duration.Round(time.Second)))
		}
	}

	if len(m.Signals) > 0 {
		sb.WriteString("Signals detected:\n")
		for _, s := range m.Signals {
			sb.WriteString(fmt.Sprintf("  [P%d] %s: %s\n", s.Priority, s.SignalType, s.Value))
		}
	}

	if len(m.Findings) > 0 {
		sb.WriteString("Key findings:\n")
		for _, f := range m.Findings {
			sb.WriteString(fmt.Sprintf("  - %s\n", f))
		}
	}

	return sb.String()
}

// Compact summarizes and truncates old entries to stay within token budgets.
// Keeps the last CompactAfter entries in full, summarizes older ones.
// Returns a compact summary of what was removed.
func (m *AgentMemory) Compact() string {
	if len(m.ToolHistory) <= m.CompactAfter {
		return "" // nothing to compact
	}

	// Summarize old entries.
	cutoff := len(m.ToolHistory) - m.CompactAfter
	old := m.ToolHistory[:cutoff]
	var sb strings.Builder
	totalFindings := 0
	toolSet := make(map[string]int)
	for _, h := range old {
		totalFindings += h.Findings
		toolSet[h.Tool]++
	}

	sb.WriteString(fmt.Sprintf("(compacted %d turns: ", cutoff))
	for tool, count := range toolSet {
		sb.WriteString(fmt.Sprintf("%s x%d, ", tool, count))
	}
	sb.WriteString(fmt.Sprintf("total %d findings)", totalFindings))

	summary := sb.String()

	// Keep only recent history.
	m.ToolHistory = m.ToolHistory[cutoff:]

	// Prepend compaction summary as a decision log.
	m.Decisions = append([]string{summary}, m.Decisions...)

	// Compact signals — keep only high-priority.
	if len(m.Signals) > 10 {
		var highPriority []Signal
		for _, s := range m.Signals {
			if s.Priority <= 2 {
				highPriority = append(highPriority, s)
			}
		}
		m.Signals = highPriority
	}

	return summary
}

// RecentRuns converts tool history to RecentRunEntry format for AgentContext.
func (m *AgentMemory) RecentRuns() []RecentRunEntry {
	entries := make([]RecentRunEntry, 0, len(m.ToolHistory))
	for _, h := range m.ToolHistory {
		exitCode := 0
		if h.Error != "" {
			exitCode = 1
		}
		entries = append(entries, RecentRunEntry{
			Tool:     h.Tool,
			Findings: h.Findings,
			ExitCode: exitCode,
		})
	}
	return entries
}

// ── SubAgent construction ──────────────────────────────────────────────────

// newSubAgent creates a sub-agent for investigating a specific gap type.
// The sub-agent receives only tools relevant to its gap type.
func newSubAgent(
	id string,
	taskID string,
	gapType string,
	sessionID string,
	coordinator *Coordinator,
	ctx context.Context,
	cancel context.CancelFunc,
) *SubAgent {
	maxTurns := coordinator.config.SubAgent.PerAgentMaxIterations
	if maxTurns <= 0 {
		maxTurns = 10
	}

	compactAfter := coordinator.config.SubAgent.MemoryCompactAfterTurns
	if compactAfter <= 0 {
		compactAfter = 8
	}

	// Filter tools to those relevant to this gap type.
	availableTools := toolsForSubAgent(gapType, coordinator.registry)

	return &SubAgent{
		id:           id,
		taskID:       taskID,
		gapType:      gapType,
		sessionID:    sessionID,
		coordinator:  coordinator,
		memory:       NewAgentMemory(compactAfter),
		actionQueue:  NewActionQueue(),
		failTracker:  newFailureTracker(),
		yieldTracker: newYieldTracker(),
		tools:        availableTools,
		maxTurns:     maxTurns,
		ctx:          ctx,
		cancel:       cancel,
	}
}

// toolsForSubAgent returns tool names relevant to a gap type.
// This isn't a permission system — it's efficiency. A sub-agent investigating
// source_exposure shouldn't see port scanning tools.
func toolsForSubAgent(gapType string, registry *tools.Registry) []string {
	available := registry.ToolsForGap(gapType)
	names := make([]string, len(available))
	for i, t := range available {
		names[i] = t.Name
	}
	return names
}

// ── Turn Loop ──────────────────────────────────────────────────────────────

// Run executes the sub-agent's turn loop until completion or stop condition.
// Each turn: select tool -> execute -> analyze signals -> record results.
func (sa *SubAgent) Run() error {
	log.Printf("[subagent:%s] Starting — gap=%s, tools=%v, maxTurns=%d",
		sa.id, sa.gapType, sa.tools, sa.maxTurns)

	// Mark task as running.
	sa.coordinator.taskRegistry.TaskUpdate(sa.taskID, func(t *Task) {
		t.State = TaskRunning
		t.AgentID = sa.id
		t.StartedAt = time.Now()
	})

	defer sa.finalize()

	for sa.turnCount < sa.maxTurns {
		// Check cancellation.
		select {
		case <-sa.ctx.Done():
			sa.stopReason = StopCancelled
			return sa.ctx.Err()
		default:
		}

		// Check budget.
		if sa.coordinator.isBudgetExhausted() {
			sa.stopReason = StopBudget
			return nil
		}

		// Compact memory periodically.
		if sa.turnCount > 0 && sa.turnCount%sa.memory.CompactAfter == 0 {
			summary := sa.memory.Compact()
			if summary != "" {
				log.Printf("[subagent:%s] Memory compacted: %s", sa.id, summary)
			}
		}

		sa.turnCount++

		// Build scoped context for this sub-agent.
		agentCtx, err := sa.buildScopedContext()
		if err != nil {
			log.Printf("[subagent:%s] Failed to build context: %v", sa.id, err)
			sa.stopReason = StopError
			return err
		}

		// Select tool (checks action queue first, then LLM).
		decision, err := sa.selectTool(agentCtx)
		if err != nil {
			log.Printf("[subagent:%s] Tool selection failed: %v", sa.id, err)
			sa.stopReason = StopToolsExhaust
			break
		}

		log.Printf("[subagent:%s] Turn %d — selected %s: %s",
			sa.id, sa.turnCount, decision.Tool, decision.Reason)

		// Execute tool.
		manifest, err := sa.coordinator.registry.GetTool(decision.Tool)
		if err != nil {
			log.Printf("[subagent:%s] Unknown tool %s: %v", sa.id, decision.Tool, err)
			sa.failTracker.RecordFailure(decision.Tool, err.Error())
			continue
		}

		// Ensure target is set.
		if decision.Args == nil {
			decision.Args = make(map[string]string)
		}
		if _, ok := decision.Args["target"]; !ok {
			session, _ := sa.coordinator.store.GetSession(sa.sessionID)
			if session != nil {
				decision.Args["target"] = session.Target
			}
		}

		start := time.Now()
		runResult := sa.coordinator.executeToolWithRetry(sa.ctx, sa.sessionID, manifest, decision)
		duration := time.Since(start)

		// Record in memory.
		entry := ToolHistoryEntry{
			Turn:     sa.turnCount,
			Tool:     decision.Tool,
			Args:     fmt.Sprintf("%v", decision.Args),
			Duration: duration,
		}

		if runResult.Error != nil {
			entry.Error = runResult.Error.Error()
			sa.failTracker.RecordFailure(decision.Tool, runResult.Error.Error())
			sa.memory.ToolHistory = append(sa.memory.ToolHistory, entry)

			// Record in task registry.
			sa.coordinator.taskRegistry.TaskAddOutput(sa.taskID, TaskOutput{
				Tool:     decision.Tool,
				Duration: duration,
				Error:    runResult.Error.Error(),
			})
			continue
		}

		sa.failTracker.RecordSuccess(decision.Tool)

		// Parse findings.
		parsed := sa.coordinator.parser.Extract(manifest, runResult)
		findings := convertFindings(sa.sessionID, decision.Tool, parsed)

		// Layer 1: Analyze signals.
		signals, sigErr := sa.analyzeOutputSignals(sa.ctx, manifest, runResult, findings)
		if sigErr != nil {
			log.Printf("[subagent:%s] Signal analysis failed: %v", sa.id, sigErr)
		} else if len(signals) > 0 {
			logSignals(fmt.Sprintf("subagent:%s/%s", sa.id, decision.Tool), signals)
			sa.memory.Signals = append(sa.memory.Signals, signals...)
			signalFindings := signalsToFindings(sa.sessionID, decision.Tool, signals)
			findings = append(findings, signalFindings...)

			// Layer 2: Discovery engine on high-priority signals.
			actions, discErr := sa.evaluateDiscovery(sa.ctx, signals, agentCtx)
			if discErr != nil {
				log.Printf("[subagent:%s] Discovery engine failed: %v", sa.id, discErr)
			} else if len(actions) > 0 {
				sa.actionQueue.Push(actions...)
				log.Printf("[subagent:%s] Queued %d discovery actions", sa.id, len(actions))
			}
		}

		// Save findings.
		inserted, saveErr := sa.coordinator.store.SaveFindings(sa.sessionID, findings)
		if saveErr != nil {
			log.Printf("[subagent:%s] Failed to save findings: %v", sa.id, saveErr)
		}

		entry.Findings = inserted
		sa.memory.ToolHistory = append(sa.memory.ToolHistory, entry)

		// Record in task registry.
		sa.coordinator.taskRegistry.TaskAddOutput(sa.taskID, TaskOutput{
			Tool:     decision.Tool,
			Findings: inserted,
			Duration: duration,
		})

		// Notify coordinator of new findings via findings bus.
		if inserted > 0 {
			sa.notifyFindings(decision.Tool, findings, signals)
		}

		// Yield tracking.
		if inserted == 0 {
			sa.yieldTracker.RecordZeroYield(decision.Tool, sa.gapType)
		} else {
			sa.yieldTracker.RecordYield(decision.Tool, sa.gapType, inserted)
		}

		// Prune exhausted tools.
		sa.pruneTools()
		if len(sa.tools) == 0 {
			sa.stopReason = StopToolsExhaust
			break
		}
	}

	if sa.turnCount >= sa.maxTurns && sa.stopReason == "" {
		sa.stopReason = StopMaxTurns
	}

	return nil
}

// finalize marks the task as complete in the registry.
func (sa *SubAgent) finalize() {
	reason := sa.stopReason
	if reason == "" {
		reason = StopCompleted
	}

	log.Printf("[subagent:%s] Finished — reason=%s, turns=%d, tools_remaining=%d",
		sa.id, reason, sa.turnCount, len(sa.tools))

	sa.coordinator.taskRegistry.TaskStop(sa.taskID, reason)

	// Emit event.
	sa.coordinator.emitEvent("subagent_complete", EventSubAgentComplete{
		AgentID:    sa.id,
		TaskID:     sa.taskID,
		GapType:    sa.gapType,
		StopReason: string(reason),
		Turns:      sa.turnCount,
	})
}

// ── Tool selection ─────────────────────────────────────────────────────────

// selectTool picks the next tool for the sub-agent. Checks the action queue
// first (discovery-driven pivots), then falls back to LLM selection with
// the sub-agent's scoped context and filtered tool set.
func (sa *SubAgent) selectTool(agentCtx *AgentContext) (*ToolDecision, error) {
	// Build available tools (filtered + non-blacklisted).
	var available []tools.ToolSummary
	allTools := sa.coordinator.registry.ListTools()
	allowedSet := make(map[string]bool, len(sa.tools))
	for _, name := range sa.tools {
		allowedSet[strings.ToLower(name)] = true
	}

	for _, ts := range allTools {
		if !allowedSet[strings.ToLower(ts.Name)] {
			continue
		}
		if sa.failTracker.IsBlacklisted(ts.Name) {
			continue
		}
		available = append(available, ts)
	}

	if len(available) == 0 {
		return nil, fmt.Errorf("no available tools for gap %q", sa.gapType)
	}

	// Check action queue first — discovery pivots take priority.
	if action, ok := sa.actionQueue.Pop(); ok {
		toolAllowed := make(map[string]bool, len(available))
		for _, ts := range available {
			toolAllowed[strings.ToLower(ts.Name)] = true
		}

		if action.ToolHint != "" && toolAllowed[strings.ToLower(action.ToolHint)] {
			toolName := action.ToolHint
			for _, ts := range available {
				if strings.EqualFold(ts.Name, toolName) {
					toolName = ts.Name
					break
				}
			}
			log.Printf("[subagent:%s] Discovery pivot: %s — %s", sa.id, toolName, action.Reason)
			return &ToolDecision{
				Tool:   toolName,
				Args:   action.StringArgs(),
				Reason: fmt.Sprintf("[DISCOVERY] %s (signal: %s)", action.Reason, action.SignalSource),
			}, nil
		}

		// Objective-based — inject into LLM prompt.
		prompt := agentCtx.FormatToolSelectWithObjective(nil, available, &action)
		return sa.llmSelectTool(prompt, available)
	}

	// Normal LLM-based selection.
	gap := &GapAnalysis{
		GapType: sa.gapType,
		Reason:  fmt.Sprintf("investigating %s", sa.gapType),
	}
	prompt := agentCtx.FormatToolSelect(gap, available)
	return sa.llmSelectTool(prompt, available)
}

// llmSelectTool calls the LLM to select a tool from the given prompt.
func (sa *SubAgent) llmSelectTool(prompt string, available []tools.ToolSummary) (*ToolDecision, error) {
	systemPrompt := "You are an autonomous offensive security agent investigating a specific gap. Decide the best next action. Respond only with valid JSON."

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: prompt},
	}

	decision, err := llm.CompleteStructured[ToolDecision](llm.WithPurpose(sa.ctx, "subagent_tool_select"), sa.coordinator.router, "cheap", messages)
	if err != nil {
		return nil, fmt.Errorf("LLM tool select: %w", err)
	}

	// Validate.
	allowedSet := make(map[string]bool, len(available))
	for _, ts := range available {
		allowedSet[strings.ToLower(ts.Name)] = true
	}

	if !allowedSet[strings.ToLower(decision.Tool)] {
		return nil, fmt.Errorf("LLM selected unavailable tool %q", decision.Tool)
	}

	// Normalize casing.
	for _, ts := range available {
		if strings.EqualFold(ts.Name, decision.Tool) {
			decision.Tool = ts.Name
			break
		}
	}

	return &decision, nil
}

// ── Intelligence layer wrappers ────────────────────────────────────────────
// Sub-agents reuse the same intelligence functions but with their own context.

// analyzeOutputSignals runs Layer 1 on tool output (delegates to shared logic).
func (sa *SubAgent) analyzeOutputSignals(
	ctx context.Context,
	manifest *tools.ToolManifest,
	result *tools.RunResult,
	parsedFindings []store.Finding,
) ([]Signal, error) {
	cfg := sa.coordinator.config
	if !cfg.Intelligence.Enabled || !cfg.Intelligence.OutputProfiles {
		return nil, nil
	}

	outputType := getOutputType(manifest)
	if outputType == "" {
		return nil, nil
	}

	profile, ok := cfg.Intelligence.Profiles[outputType]
	if !ok {
		return nil, nil
	}

	if len(result.Stdout) < cfg.Intelligence.MinOutputBytes {
		return nil, nil
	}

	sample := sampleRawOutput(result.Stdout, "head_tail", 3000)
	parsedSummary := summarizeParsedFindings(parsedFindings)

	prompt := fmt.Sprintf(
		cfg.Intelligence.Prompts.SignalAnalysis,
		outputType, manifest.Name,
		profile.Guidance,
		strings.Join(profile.Examples, "\n"),
		strings.Join(profile.Priorities, "\n"),
		parsedSummary,
		sample,
	)

	messages := []llm.Message{
		{Role: "system", Content: cfg.Intelligence.Prompts.SignalAnalysisSystem},
		{Role: "user", Content: prompt},
	}

	signals, err := llm.CompleteStructured[[]Signal](llm.WithPurpose(ctx, "subagent_signal_analysis"), sa.coordinator.router, "cheap", messages)
	if err != nil {
		return nil, fmt.Errorf("signal analysis: %w", err)
	}

	return signals, nil
}

// evaluateDiscovery runs Layer 2 on high-priority signals (delegates to shared logic).
func (sa *SubAgent) evaluateDiscovery(
	ctx context.Context,
	signals []Signal,
	agentCtx *AgentContext,
) ([]ActionSuggestion, error) {
	cfg := sa.coordinator.config
	if !cfg.Intelligence.DiscoveryEngine {
		return nil, nil
	}

	highPriority := filterByPriority(signals, cfg.Intelligence.SignalPriorityThreshold)
	if len(highPriority) == 0 {
		return nil, nil
	}

	toolDescriptions := formatToolDescriptions(agentCtx.ToolIndex)
	stateDescription := formatCurrentState(agentCtx)

	prompt := fmt.Sprintf(
		cfg.Intelligence.Prompts.DiscoveryEngine,
		formatSignals(highPriority),
		stateDescription,
		toolDescriptions,
	)

	messages := []llm.Message{
		{Role: "system", Content: cfg.Intelligence.Prompts.DiscoveryEngineSystem},
		{Role: "user", Content: prompt},
	}

	actions, err := llm.CompleteStructured[[]ActionSuggestion](llm.WithPurpose(ctx, "subagent_discovery"), sa.coordinator.router, "cheap", messages)
	if err != nil {
		return nil, fmt.Errorf("discovery engine: %w", err)
	}

	return validateActions(actions, agentCtx.ToolIndex), nil
}

// ── Context building ───────────────────────────────────────────────────────

// buildScopedContext creates an AgentContext scoped to this sub-agent's gap type.
// Only includes information relevant to the gap — token efficiency.
func (sa *SubAgent) buildScopedContext() (*AgentContext, error) {
	session, err := sa.coordinator.store.GetSession(sa.sessionID)
	if err != nil {
		return nil, fmt.Errorf("get session: %w", err)
	}

	// Get entity counts from store.
	entityCountSlice, err := sa.coordinator.store.GetEntityCounts(sa.sessionID)
	if err != nil {
		return nil, fmt.Errorf("get entity counts: %w", err)
	}
	entityCounts := make(map[string]int, len(entityCountSlice))
	for _, ec := range entityCountSlice {
		entityCounts[ec.EntityType] = ec.Count
	}

	// Build scoped tool index — only tools available to this sub-agent.
	var toolIndex []ToolEntry
	allTools := sa.coordinator.registry.ListTools()
	allowedSet := make(map[string]bool, len(sa.tools))
	for _, name := range sa.tools {
		allowedSet[strings.ToLower(name)] = true
	}
	for _, ts := range allTools {
		if allowedSet[strings.ToLower(ts.Name)] {
			toolIndex = append(toolIndex, ToolEntry{
				Name:        ts.Name,
				Description: ts.Description,
				Presets:     ts.Presets,
				AcceptsArgs: ts.AcceptsArgs,
			})
		}
	}

	ctx := &AgentContext{
		Target:       session.Target,
		Mode:         session.Mode,
		Objective:    fmt.Sprintf("Investigate %s findings", sa.gapType),
		Iteration:    sa.turnCount,
		MaxIter:      sa.maxTurns,
		EntityCounts: entityCounts,
		ToolIndex:    toolIndex,
		RecentRuns:   sa.memory.RecentRuns(),
	}

	// Add stagnation info from yield tracker.
	if sa.yieldTracker != nil {
		ctx.YieldSummary = sa.yieldTracker.YieldSummary()
	}

	return ctx, nil
}

// ── Notifications ──────────────────────────────────────────────────────────

// notifyFindings sends finding events to the coordinator's findings bus.
func (sa *SubAgent) notifyFindings(toolName string, findings []store.Finding, signals []Signal) {
	// Count by entity type.
	typeCounts := make(map[string]int)
	for _, f := range findings {
		typeCounts[f.EntityType]++
	}

	for entityType, count := range typeCounts {
		event := FindingEvent{
			TaskID:     sa.taskID,
			AgentID:    sa.id,
			GapType:    sa.gapType,
			EntityType: entityType,
			Count:      count,
			ToolName:   toolName,
			Signals:    signals,
			Timestamp:  time.Now(),
		}

		// Non-blocking send to findings bus.
		select {
		case sa.coordinator.findingsBus <- event:
		default:
			log.Printf("[subagent:%s] Findings bus full, dropping event for %s", sa.id, entityType)
		}
	}
}

// pruneTools removes exhausted tools from the sub-agent's available set.
func (sa *SubAgent) pruneTools() {
	var remaining []string
	for _, name := range sa.tools {
		if sa.failTracker.IsBlacklisted(name) {
			log.Printf("[subagent:%s] Pruning blacklisted tool: %s", sa.id, name)
			continue
		}
		if sa.yieldTracker.IsExhausted(name, sa.gapType) {
			log.Printf("[subagent:%s] Pruning exhausted tool: %s", sa.id, name)
			continue
		}
		remaining = append(remaining, name)
	}
	sa.tools = remaining
}
