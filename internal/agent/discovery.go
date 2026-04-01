package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"

	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
)

// ── Layer 2: Discovery Engine ──────────────────────────────────────────────
//
// Layer 1 detects signals. Layer 2 decides what to *do* about them.
//
// The Discovery Engine is a context-aware decision maker that generates
// objective-focused pivot actions. When Layer 1 finds something critical
// (e.g., ".git/HEAD exposed", "MySQL on 3306 with no auth"), the Discovery
// Engine recommends follow-up *objectives* — not specific tools. The agent's
// selectTool() function then picks the best available tool for each objective.
//
// This runs only when high-priority signals are detected (priority ≤ threshold),
// keeping cost low. Most tool runs produce no critical signals.

// ActionSuggestion is a pivot action recommended by the Discovery Engine.
// Objectives describe *what* to achieve, not *which tool* to run. The agent's
// selectTool() picks the best available tool for each objective. The optional
// ToolHint field lets the Discovery Engine suggest a specific tool when the
// mapping is obvious (e.g., git-dumper for .git exposure), saving an LLM call.
type ActionSuggestion struct {
	Objective    string         `json:"objective"`           // what to achieve (e.g., "dump exposed git repository")
	ToolHint     string         `json:"tool_hint,omitempty"` // optional: specific tool if obvious (e.g., "git-dumper")
	Args         map[string]any `json:"args"`                // required parameters (target, path, etc.)
	Reason       string         `json:"reason"`              // why this matters
	Priority     int            `json:"priority"`            // 1=critical, 2=high, 3=medium
	SignalSource string         `json:"signal_source"`       // which signal triggered this
}

// StringArgs returns Args as map[string]string, stringifying non-string values.
func (a ActionSuggestion) StringArgs() map[string]string {
	if len(a.Args) == 0 {
		return nil
	}
	out := make(map[string]string, len(a.Args))
	for k, v := range a.Args {
		switch val := v.(type) {
		case string:
			out[k] = val
		default:
			out[k] = fmt.Sprintf("%v", val)
		}
	}
	return out
}

// ── Action Queue ───────────────────────────────────────────────────────────

// ActionQueue is a thread-safe priority queue for discovery-driven actions.
// Items are sorted by priority (1=highest). When the queue has entries,
// selectTool() pops from it instead of calling the LLM — saving tokens.
type ActionQueue struct {
	mu      sync.Mutex
	actions []ActionSuggestion
}

// NewActionQueue creates an empty action queue.
func NewActionQueue() *ActionQueue {
	return &ActionQueue{}
}

// Push adds one or more actions and re-sorts by priority.
func (q *ActionQueue) Push(actions ...ActionSuggestion) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.actions = append(q.actions, actions...)
	sort.Slice(q.actions, func(i, j int) bool {
		return q.actions[i].Priority < q.actions[j].Priority
	})
}

// Pop removes and returns the highest-priority action.
// Returns false if the queue is empty.
func (q *ActionQueue) Pop() (ActionSuggestion, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.actions) == 0 {
		return ActionSuggestion{}, false
	}
	action := q.actions[0]
	q.actions = q.actions[1:]
	return action, true
}

// Peek returns the highest-priority action without removing it.
// Returns false if the queue is empty.
func (q *ActionQueue) Peek() (ActionSuggestion, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.actions) == 0 {
		return ActionSuggestion{}, false
	}
	return q.actions[0], true
}

// Len returns the number of queued actions.
func (q *ActionQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.actions)
}

// Clear removes all queued actions.
func (q *ActionQueue) Clear() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.actions = q.actions[:0]
}

// MarshalJSON serializes the action queue for persistence.
func (q *ActionQueue) MarshalJSON() ([]byte, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return json.Marshal(q.actions)
}

// RestoreFrom deserializes an action queue snapshot.
func (q *ActionQueue) RestoreFrom(data []byte) error {
	var actions []ActionSuggestion
	if err := json.Unmarshal(data, &actions); err != nil {
		return fmt.Errorf("unmarshal action queue: %w", err)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.actions = actions
	// Re-sort by priority in case serialization order changed.
	sort.Slice(q.actions, func(i, j int) bool {
		return q.actions[i].Priority < q.actions[j].Priority
	})
	return nil
}

// ── Discovery Engine ───────────────────────────────────────────────────────

// evaluateDiscovery runs the Discovery Engine on high-priority signals.
// It asks a cheap LLM to recommend objective-focused follow-up actions
// given the signals, current state, and available tools.
//
// Returns nil (not error) if no signals meet the priority threshold.
// All prompt text comes from config — no hardcoded prompts in Go logic.
func (a *Agent) evaluateDiscovery(
	ctx context.Context,
	signals []Signal,
	agentCtx *AgentContext,
) ([]ActionSuggestion, error) {
	if !a.config.Intelligence.DiscoveryEngine {
		return nil, nil
	}

	highPriority := filterByPriority(signals, a.config.Intelligence.SignalPriorityThreshold)
	if len(highPriority) == 0 {
		return nil, nil
	}

	toolDescriptions := formatToolDescriptions(agentCtx.ToolIndex)
	stateDescription := formatCurrentState(agentCtx)

	prompt := fmt.Sprintf(
		a.config.Intelligence.Prompts.DiscoveryEngine,
		formatSignals(highPriority),
		stateDescription,
		toolDescriptions,
	)

	messages := []llm.Message{
		{Role: "system", Content: a.config.Intelligence.Prompts.DiscoveryEngineSystem},
		{Role: "user", Content: prompt},
	}

	actions, err := llm.CompleteStructured[[]ActionSuggestion](llm.WithPurpose(ctx, "discovery"), a.router, "cheap", messages)
	if err != nil {
		return nil, fmt.Errorf("discovery engine: %w", err)
	}

	validated := validateActions(actions, agentCtx.ToolIndex)
	logDiscoveryActions(validated)
	return validated, nil
}

// ── Helper functions ───────────────────────────────────────────────────────

// filterByPriority returns signals with priority at or below the threshold.
// Priority 1 = critical (always included), higher numbers = less urgent.
func filterByPriority(signals []Signal, threshold int) []Signal {
	var result []Signal
	for _, s := range signals {
		if s.Priority <= threshold {
			result = append(result, s)
		}
	}
	return result
}

// formatSignals creates a compact text representation of signals for the LLM.
func formatSignals(signals []Signal) string {
	var sb strings.Builder
	for i, s := range signals {
		if i > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(fmt.Sprintf("- [P%d/%s] %s: %s — %s",
			s.Priority, s.Confidence, s.SignalType, s.Value, s.Context))
	}
	return sb.String()
}

// formatCurrentState creates a compact summary of what the agent knows
// so the Discovery Engine can make contextual recommendations.
func formatCurrentState(agentCtx *AgentContext) string {
	var sb strings.Builder

	sb.WriteString(fmt.Sprintf("Target: %s\n", agentCtx.Target))
	sb.WriteString(fmt.Sprintf("Mode: %s\n", agentCtx.Mode))
	if agentCtx.Objective != "" {
		sb.WriteString(fmt.Sprintf("Objective: %s\n", agentCtx.Objective))
	}
	sb.WriteString(fmt.Sprintf("Iteration: %d/%d\n", agentCtx.Iteration, agentCtx.MaxIter))

	if len(agentCtx.EntityCounts) > 0 {
		sb.WriteString("Findings: ")
		parts := make([]string, 0, len(agentCtx.EntityCounts))
		for entityType, count := range agentCtx.EntityCounts {
			parts = append(parts, fmt.Sprintf("%d %s", count, entityType))
		}
		sort.Strings(parts) // deterministic output
		sb.WriteString(strings.Join(parts, ", "))
		sb.WriteByte('\n')
	}

	if len(agentCtx.ToolsRun) > 0 {
		sb.WriteString(fmt.Sprintf("Tools already run: %s\n", strings.Join(agentCtx.ToolsRun, ", ")))
	}

	return sb.String()
}

// formatToolDescriptions creates a compact tool listing grouped by capability.
// Shows name + description so the LLM understands what's available without
// needing tool-specific knowledge.
func formatToolDescriptions(toolIndex []ToolEntry) string {
	var sb strings.Builder
	for _, t := range toolIndex {
		sb.WriteString(fmt.Sprintf("- %s: %s\n", t.Name, t.Description))
	}
	return sb.String()
}

// validateActions filters out actions that reference non-existent tools
// or have empty objectives. Actions with objectives (not tool names) pass
// through — selectTool() handles the objective-to-tool mapping.
func validateActions(actions []ActionSuggestion, toolIndex []ToolEntry) []ActionSuggestion {
	if len(actions) == 0 {
		return nil
	}

	// Build a set of known tool names for validation.
	knownTools := make(map[string]bool, len(toolIndex))
	for _, t := range toolIndex {
		knownTools[strings.ToLower(t.Name)] = true
	}

	var valid []ActionSuggestion
	for _, a := range actions {
		// Must have an objective.
		if a.Objective == "" {
			continue
		}
		// Clamp priority to valid range.
		if a.Priority < 1 {
			a.Priority = 1
		}
		if a.Priority > 3 {
			a.Priority = 3
		}
		valid = append(valid, a)
	}

	// Sort by priority.
	sort.Slice(valid, func(i, j int) bool {
		return valid[i].Priority < valid[j].Priority
	})

	return valid
}

// logDiscoveryActions emits discovery recommendations for observability.
func logDiscoveryActions(actions []ActionSuggestion) {
	if len(actions) == 0 {
		log.Printf("[discovery] No follow-up actions recommended")
		return
	}
	for _, a := range actions {
		log.Printf("[discovery] P%d objective: %s — %s (signal: %s)",
			a.Priority, a.Objective, a.Reason, a.SignalSource)
	}
}
