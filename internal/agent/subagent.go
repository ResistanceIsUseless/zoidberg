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
	target    string // scoped target (host IP for per-host agents; empty = use session target)

	// Parent infrastructure (shared, thread-safe)
	coordinator *Coordinator

	// Agent-scoped state (NOT shared with other agents)
	memory         *AgentMemory
	actionQueue    *ActionQueue
	failTracker    *failureTracker
	yieldTracker   *yieldTracker
	patternScanner *PatternScanner
	tools          []string // available tool names (filtered by gap relevance)
	turnCount      int
	maxTurns       int
	stopReason     StopReason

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
// The sub-agent receives only tools relevant to its gap type (or a broad
// toolset for per-host agents when target is non-empty and gapType is "host").
func newSubAgent(
	id string,
	taskID string,
	gapType string,
	sessionID string,
	coordinator *Coordinator,
	ctx context.Context,
	cancel context.CancelFunc,
	target string,
) *SubAgent {
	maxTurns := coordinator.config.SubAgent.PerAgentMaxIterations
	if maxTurns <= 0 {
		maxTurns = 10
	}

	compactAfter := coordinator.config.SubAgent.MemoryCompactAfterTurns
	if compactAfter <= 0 {
		compactAfter = 8
	}

	// Per-host agents get entity-driven tools; gap agents get filtered tools.
	var availableTools []string
	if target != "" && gapType == "host" {
		// Start with just port scanning tools — will be expanded each turn
		// as new entity types are discovered via entityDrivenTools().
		availableTools = entityDrivenTools(nil, coordinator.registry)
	} else {
		availableTools = toolsForSubAgent(gapType, coordinator.registry)
	}

	return &SubAgent{
		id:             id,
		taskID:         taskID,
		gapType:        gapType,
		sessionID:      sessionID,
		target:         target,
		coordinator:    coordinator,
		memory:         NewAgentMemory(compactAfter),
		actionQueue:    NewActionQueue(),
		failTracker:    newFailureTracker(),
		yieldTracker:   newYieldTracker(),
		patternScanner: GetPatternScanner(coordinator.config.Tools.Dir),
		tools:          availableTools,
		maxTurns:       maxTurns,
		ctx:            ctx,
		cancel:         cancel,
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

// entityToolMapping defines which tools become available when specific entity
// types are discovered. This is the core of the objective-driven approach:
// start with an IP, discover ports, discover services, then probe those services
// with appropriate tools.
//
// The mapping is entity_type → list of tool names. A tool appears in the
// sub-agent's available set only if at least one of its prerequisite entity
// types has been discovered.
var entityToolMapping = map[string][]string{
	// Starting point: we have an IP, discover what ports/services it has.
	"ip": {"nmap", "naabu"},

	// We found open ports — need service identification.
	"port": {"nmap"},

	// We found web services (HTTP/HTTPS) — full web recon toolkit.
	"service": {"httpx", "katana", "ffuf", "feroxbuster", "nuclei", "curl",
		"nikto", "gobuster", "wfuzz", "nmap"},

	// We found a domain/hostname on the host — DNS + historical tools.
	"domain": {"dnsx", "waybackurls"},

	// We found endpoints — deeper probing.
	"endpoint": {"curl", "nuclei", "ffuf"},

	// We found JavaScript sources — JS analysis.
	"javascript_source": {"jsrecon"},

	// We found source code or a repo — static analysis.
	"source_file": {"trufflehog", "semgrep"},
	"secret":      {"trufflehog"},

	// We found technologies — targeted vuln scanning.
	"technology": {"nuclei"},
}

// entityDrivenTools returns the set of tools appropriate for a per-host
// sub-agent based on what entity types have been discovered so far.
// On the first turn (no findings yet), returns just port scanning tools
// since all we know is the IP.
func entityDrivenTools(entityCounts map[string]int, registry *tools.Registry) []string {
	available := registry.ListTools()
	registrySet := make(map[string]string, len(available)) // lowercase → actual name
	for _, t := range available {
		registrySet[strings.ToLower(t.Name)] = t.Name
	}

	// Collect all tools unlocked by discovered entity types.
	toolSet := make(map[string]bool)

	// IP is always implicitly present for a per-host agent.
	for _, name := range entityToolMapping["ip"] {
		toolSet[strings.ToLower(name)] = true
	}

	for entityType, count := range entityCounts {
		if count <= 0 {
			continue
		}
		if toolNames, ok := entityToolMapping[entityType]; ok {
			for _, name := range toolNames {
				toolSet[strings.ToLower(name)] = true
			}
		}
	}

	// Filter to tools that actually exist in the registry.
	var names []string
	for toolLower := range toolSet {
		if actual, ok := registrySet[toolLower]; ok {
			names = append(names, actual)
		}
	}

	return names
}

// ── Turn Loop ──────────────────────────────────────────────────────────────

// Run executes the sub-agent's turn loop until completion or stop condition.
// Each turn: select tool -> execute -> analyze signals -> record results.
func (sa *SubAgent) Run() error {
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

		// Per-host agents: refresh available tools based on discovered entity types.
		// As findings accumulate (ports → services → endpoints), new tools unlock.
		if sa.target != "" && sa.gapType == "host" {
			sa.refreshToolsFromFindings()
		}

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

		// Execute tool.
		manifest, err := sa.coordinator.registry.GetTool(decision.Tool)
		if err != nil {
			log.Printf("[subagent:%s] Unknown tool %s: %v", sa.id, decision.Tool, err)
			sa.failTracker.RecordFailure(decision.Tool, err.Error())
			continue
		}

		// Ensure target is set — per-host agents use their scoped target,
		// gap agents fall back to the session target.
		if decision.Args == nil {
			decision.Args = make(map[string]string)
		}
		scopeTarget := sa.target
		if scopeTarget == "" {
			session, _ := sa.coordinator.store.GetSession(sa.sessionID)
			if session != nil {
				scopeTarget = session.Target
			}
		}
		if _, ok := decision.Args["target"]; !ok {
			if scopeTarget != "" {
				decision.Args["target"] = scopeTarget
			}
		}

		// Block subdomain tools from running against IP/CIDR targets.
		if isSubdomainTool(manifest) {
			target := decision.Args["target"]
			if looksLikeIP(target) || strings.Contains(target, "/") {
				sa.failTracker.RecordFailure(decision.Tool, "ip_target_blocked")
				sa.memory.ToolHistory = append(sa.memory.ToolHistory, ToolHistoryEntry{
					Turn:  sa.turnCount,
					Tool:  decision.Tool,
					Args:  fmt.Sprintf("%v", decision.Args),
					Error: "subdomain tool blocked: target is IP/CIDR",
				})
				continue
			}
		}

		if reason := subdomainEnumeratorTargetError(scopeTarget, decision.Args["target"], manifest); reason != "" {
			sa.failTracker.RecordFailure(decision.Tool, "subdomain_target_blocked")
			sa.memory.ToolHistory = append(sa.memory.ToolHistory, ToolHistoryEntry{
				Turn:  sa.turnCount,
				Tool:  decision.Tool,
				Args:  fmt.Sprintf("%v", decision.Args),
				Error: reason,
			})
			continue
		}

		// Prefer hostnames over bare IPs for web tools (virtual hosting/SNI).
		// Per-host sub-agents are scoped to an IP, but web tools need the
		// Host header to route correctly. Look up associated hostnames.
		if target := decision.Args["target"]; looksLikeIP(target) && !strings.Contains(target, "/") {
			requiresEndpoint := false
			requiresDomain := false
			for _, req := range manifest.Requires {
				if req == "endpoint" {
					requiresEndpoint = true
				}
				if req == "domain" {
					requiresDomain = true
				}
			}
			isWebTool := requiresEndpoint || requiresDomain || manifest.HasTag("web") || manifest.HasTag("http")
			if isWebTool {
				hostnames, err := sa.coordinator.store.GetHostnamesForIP(sa.sessionID, target, 5)
				if err == nil && len(hostnames) > 0 {
					log.Printf("[subagent:%s] Substituting IP %q with hostname %q for %s (Host header)",
						sa.id, target, hostnames[0], decision.Tool)
					decision.Args["target"] = hostnames[0]
				}
			}
		}

		if target := decision.Args["target"]; target != "" {
			if valErr := tools.ValidateToolInput(manifest, target); valErr != nil {
				sa.failTracker.RecordFailure(decision.Tool, "input_type_mismatch")
				sa.memory.ToolHistory = append(sa.memory.ToolHistory, ToolHistoryEntry{
					Turn:  sa.turnCount,
					Tool:  decision.Tool,
					Args:  fmt.Sprintf("%v", decision.Args),
					Error: fmt.Sprintf("input validation: %v", valErr),
				})
				continue
			}
		}

		// Block exact duplicate of a prior turn — same tool with the
		// same args won't produce different output. Sub-agents don't go
		// through the main-agent guardrail pipeline, so the check is
		// inlined here.
		argsKey := fmt.Sprintf("%v", decision.Args)
		duplicate := false
		for _, prior := range sa.memory.ToolHistory {
			if strings.EqualFold(prior.Tool, decision.Tool) && prior.Args == argsKey {
				duplicate = true
				break
			}
		}
		if duplicate {
			log.Printf("[subagent:%s] Skipping duplicate run of %s with identical args", sa.id, decision.Tool)
			sa.failTracker.RecordFailure(decision.Tool, "duplicate_args")
			sa.memory.ToolHistory = append(sa.memory.ToolHistory, ToolHistoryEntry{
				Turn:  sa.turnCount,
				Tool:  decision.Tool,
				Args:  argsKey,
				Error: "duplicate of prior turn — same tool+args already executed",
			})
			continue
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

		// Pattern scanner pre-filter (same as main agent).
		var signals []Signal
		if sa.patternScanner != nil && len(runResult.Stdout) > 0 {
			patternSignals := sa.patternScanner.ScanOutput(runResult.Stdout, patternScanMaxBytes)
			if len(patternSignals) > 0 {
				signals = append(signals, patternSignals...)
				log.Printf("[subagent:%s] %d pattern matches for %s", sa.id, len(patternSignals), decision.Tool)
			}
		}

		// Layer 1: Analyze signals.
		llmSignals, sigErr := sa.analyzeOutputSignals(sa.ctx, manifest, runResult, findings)
		if sigErr != nil {
			log.Printf("[subagent:%s] Signal analysis failed: %v", sa.id, sigErr)
		} else if len(llmSignals) > 0 {
			logSignals(fmt.Sprintf("subagent:%s/%s", sa.id, decision.Tool), llmSignals)
			signals = append(signals, llmSignals...)
		}

		// Merge all signals (pattern + LLM) into findings and discovery.
		if len(signals) > 0 {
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

		// Save findings — use tool-specific emitter for richer graph writes.
		emitterRan := sa.coordinator.writer.EmitRawToGraph(sa.sessionID, decision.Tool, runResult.Stdout)
		var inserted int
		var saveErr error
		if emitterRan {
			inserted, saveErr = sa.coordinator.writer.SaveFindingsSkipGraph(sa.sessionID, findings)
		} else {
			inserted, saveErr = sa.coordinator.writer.SaveFindings(sa.sessionID, findings)
		}
		if saveErr != nil {
			log.Printf("[subagent:%s] Failed to save findings: %v", sa.id, saveErr)
		}

		// Entity synthesis: derive tls_endpoint and backward-edge subdomain entities.
		if len(findings) > 0 {
			sessionTarget := sa.target
			if sessionTarget == "" {
				if sess, sessErr := sa.coordinator.store.GetSession(sa.sessionID); sessErr == nil {
					sessionTarget = sess.Target
				}
			}
			existingSubs, existingTLS := loadExistingEntitySetsFromStore(sa.coordinator.store, sa.sessionID)
			synthetic := synthesizeEntities(sa.sessionID, decision.Tool, findings, existingSubs, existingTLS, sessionTarget)
			if len(synthetic) > 0 {
				synthInserted, synthErr := sa.coordinator.writer.SaveFindings(sa.sessionID, synthetic)
				if synthErr != nil {
					log.Printf("[subagent:%s] Failed to save synthetic entities: %v", sa.id, synthErr)
				} else {
					inserted += synthInserted
				}
				findings = append(findings, synthetic...)
			}
		}

		// Ingest findings into the recon tree (hierarchical overlay).
		if len(findings) > 0 {
			if treeErr := sa.coordinator.writer.IngestFindingsToTree(sa.sessionID, findings, decision.Tool); treeErr != nil {
				log.Printf("[subagent:%s] Failed to ingest findings to recon tree: %v", sa.id, treeErr)
			}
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

	// Subdomain-target guard (defense in depth, see agent.selectTool).
	// Sub-agents inherit the coordinator target; same scope-expansion
	// risk applies if the LLM tries to substitute the parent domain.
	if isSubdomainTarget(agentCtx.Target) {
		filtered, dropped := filterSubdomainEnumerators(available)
		if len(dropped) > 0 {
			log.Printf("[subagent] Subdomain target %q: excluding subdomain-enum tools: %v",
				agentCtx.Target, dropped)
		}
		if len(filtered) > 0 {
			available = filtered
		}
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

	decision, err := llm.CompleteStructured[ToolDecision](llm.WithPurpose(sa.ctx, "subagent_tool_select"), sa.coordinator.router, "cheap", messages,
		toolNameValidator(available),
	)
	if err != nil {
		return nil, fmt.Errorf("LLM tool select: %w", err)
	}

	// Validate.
	allowedSet := make(map[string]bool, len(available))
	for _, ts := range available {
		allowedSet[strings.ToLower(ts.Name)] = true
	}

	if !allowedSet[strings.ToLower(decision.Tool)] {
		// Fallback: pick the first available tool rather than wasting the turn.
		if len(available) > 0 {
			fallback := available[0].Name
			log.Printf("[subagent:%s] LLM selected unavailable tool %q — falling back to %q", sa.id, decision.Tool, fallback)
			origTool := decision.Tool
			decision.Tool = fallback
			decision.Reason = fmt.Sprintf("(fallback from %q) %s", origTool, decision.Reason)
			return &decision, nil
		}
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

	// Per-host agents use their scoped target; gap agents use the session target.
	target := session.Target
	objective := fmt.Sprintf("Investigate %s findings", sa.gapType)
	if sa.target != "" {
		target = sa.target
		// Build objective based on current discovery stage.
		objective = sa.buildHostObjective(entityCounts)
	}

	ctx := &AgentContext{
		Target:       target,
		Mode:         session.Mode,
		Objective:    objective,
		Iteration:    sa.turnCount,
		MaxIter:      sa.maxTurns,
		EntityCounts: entityCounts,
		ToolIndex:    toolIndex,
		RecentRuns:   sa.memory.RecentRuns(),
	}

	// Add recon tree summary for per-host agents (shows attack surface hierarchy).
	if sa.target != "" && sa.gapType == "host" {
		treeSummary, treeErr := sa.coordinator.store.RenderTreeText(sa.sessionID, 60)
		if treeErr != nil {
			log.Printf("[subagent:%s] Failed to render recon tree: %v", sa.id, treeErr)
		} else if treeSummary != "" {
			ctx.ReconTreeSummary = treeSummary
		}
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

// refreshToolsFromFindings recomputes the per-host sub-agent's available tools
// based on what entity types have been discovered so far. Called at the start
// of each turn so the toolset grows as the agent discovers new data.
//
// When the recon tree is available, uses unexpanded node types to determine
// what tools are needed (precision). Falls back to flat entity counts.
func (sa *SubAgent) refreshToolsFromFindings() {
	// Try recon tree first — it tells us what's unexpanded.
	unexpanded, treeErr := sa.coordinator.store.GetUnexpandedNodes(sa.sessionID)
	var entityCounts map[string]int

	if treeErr == nil && len(unexpanded) > 0 {
		// Build entity counts from unexpanded nodes + all known node types.
		// We need both: tools for probing unexpanded nodes AND tools unlocked
		// by already-expanded entity types.
		typeCounts, tcErr := sa.coordinator.store.GetNodeTypeCounts(sa.sessionID)
		if tcErr == nil {
			entityCounts = make(map[string]int, len(typeCounts))
			for _, tc := range typeCounts {
				entityCounts[tc.NodeType] = tc.Total
			}
		}
	}

	// Fallback to flat entity counts from findings table.
	if entityCounts == nil {
		entityCountSlice, err := sa.coordinator.store.GetEntityCounts(sa.sessionID)
		if err != nil {
			log.Printf("[subagent:%s] Failed to get entity counts for tool refresh: %v", sa.id, err)
			return
		}

		entityCounts = make(map[string]int, len(entityCountSlice))
		for _, ec := range entityCountSlice {
			entityCounts[ec.EntityType] = ec.Count
		}
	}

	newTools := entityDrivenTools(entityCounts, sa.coordinator.registry)

	// Preserve pruning — don't re-add blacklisted or exhausted tools.
	var filtered []string
	for _, name := range newTools {
		if sa.failTracker.IsBlacklisted(name) {
			continue
		}
		if sa.yieldTracker.IsExhausted(name, sa.gapType) {
			continue
		}
		filtered = append(filtered, name)
	}

	// Log if new tools were unlocked.
	oldSet := make(map[string]bool, len(sa.tools))
	for _, t := range sa.tools {
		oldSet[strings.ToLower(t)] = true
	}
	var added []string
	for _, t := range filtered {
		if !oldSet[strings.ToLower(t)] {
			added = append(added, t)
		}
	}
	if len(added) > 0 {
		// Tools unlocked — visible through tool selection in subsequent turns.
	}

	sa.tools = filtered
}

// buildHostObjective returns a stage-aware objective string for a per-host
// sub-agent based on what has been discovered so far about the host.
// Uses the recon tree's unexpanded nodes when available for precision.
func (sa *SubAgent) buildHostObjective(entityCounts map[string]int) string {
	// Try to use recon tree unexpanded nodes for precision.
	unexpanded, err := sa.coordinator.store.GetUnexpandedNodes(sa.sessionID)
	if err == nil && len(unexpanded) > 0 {
		// Group unexpanded by type.
		byType := make(map[string]int)
		for _, n := range unexpanded {
			byType[n.NodeType]++
		}

		// Build objective from unexpanded nodes — prioritize by investigation order.
		switch {
		case byType["ip"] > 0:
			return fmt.Sprintf("Discover open ports and services on host %s (%d unexplored IP nodes)", sa.target, byType["ip"])
		case byType["port"] > 0:
			return fmt.Sprintf("Identify services on %d unexplored port(s) on host %s", byType["port"], sa.target)
		case byType["service"] > 0:
			return fmt.Sprintf("Probe %d unexplored service(s) on host %s — crawl web content, discover endpoints, check for vulnerabilities", byType["service"], sa.target)
		case byType["subdomain"] > 0 || byType["domain"] > 0:
			return fmt.Sprintf("Investigate %d unexplored domain/subdomain(s) on host %s — DNS resolution, web probing", byType["subdomain"]+byType["domain"], sa.target)
		case byType["url"] > 0 || byType["endpoint"] > 0:
			return fmt.Sprintf("Deep-probe %d unexplored endpoint(s) on host %s — fuzz paths, scan for vulnerabilities", byType["url"]+byType["endpoint"], sa.target)
		case byType["technology"] > 0:
			return fmt.Sprintf("Investigate %d unexplored technologies on host %s — targeted vulnerability scanning", byType["technology"], sa.target)
		default:
			// Unexpanded nodes exist but in unrecognized types — generic objective.
			total := len(unexpanded)
			return fmt.Sprintf("Continue investigating host %s — %d unexplored nodes remain in the attack surface", sa.target, total)
		}
	}

	// Fallback: use flat entity counts when recon tree is unavailable.
	ports := entityCounts["port"]
	services := entityCounts["service"]
	endpoints := entityCounts["endpoint"]
	vulns := entityCounts["vulnerability"]

	switch {
	case ports == 0:
		return fmt.Sprintf("Discover open ports and services on host %s", sa.target)
	case services == 0:
		return fmt.Sprintf("Identify services running on %d open port(s) on host %s", ports, sa.target)
	case endpoints == 0:
		return fmt.Sprintf("Probe %d service(s) on host %s — crawl web content, discover endpoints, check for vulnerabilities", services, sa.target)
	case vulns == 0:
		return fmt.Sprintf("Deep analysis of host %s — %d endpoint(s) found, scan for vulnerabilities, fuzz paths, check configurations", sa.target, endpoints)
	default:
		return fmt.Sprintf("Continue investigating host %s — %d vuln(s) found, explore remaining attack surface", sa.target, vulns)
	}
}

// pruneTools removes exhausted tools from the sub-agent's available set.
func (sa *SubAgent) pruneTools() {
	var remaining []string
	for _, name := range sa.tools {
		if sa.failTracker.IsBlacklisted(name) {
			continue
		}
		if sa.yieldTracker.IsExhausted(name, sa.gapType) {
			continue
		}
		remaining = append(remaining, name)
	}
	sa.tools = remaining
}
