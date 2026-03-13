package agent

import (
	"fmt"
	"sync"
	"time"
)

// ── Failure tracking and tool blacklisting ─────────────────────────────────

// failureTracker monitors consecutive failures per tool and enforces
// temporary blacklisting to prevent the agent from repeatedly selecting
// broken tools.
type failureTracker struct {
	mu sync.Mutex

	// Per-tool failure state.
	failures map[string]*toolFailureState

	// Global consecutive failure count (any tool).
	consecutiveGlobalFailures int

	// Config.
	maxConsecutive int           // failures before blacklisting (default: 3)
	blacklistTTL   time.Duration // how long a tool stays blacklisted (default: 10 min)
	maxRetries     int           // retries per tool execution (default: 1)
}

type toolFailureState struct {
	consecutiveFailures int
	lastFailure         time.Time
	blacklistedUntil    time.Time
	totalFailures       int
	lastError           string
}

func newFailureTracker() *failureTracker {
	return &failureTracker{
		failures:       make(map[string]*toolFailureState),
		maxConsecutive: 3,
		blacklistTTL:   10 * time.Minute,
		maxRetries:     1,
	}
}

// RecordFailure records a tool execution failure.
func (ft *failureTracker) RecordFailure(toolName string, errMsg string) {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	state, ok := ft.failures[toolName]
	if !ok {
		state = &toolFailureState{}
		ft.failures[toolName] = state
	}

	state.consecutiveFailures++
	state.totalFailures++
	state.lastFailure = time.Now()
	state.lastError = errMsg
	ft.consecutiveGlobalFailures++

	// Blacklist if threshold reached.
	if state.consecutiveFailures >= ft.maxConsecutive {
		state.blacklistedUntil = time.Now().Add(ft.blacklistTTL)
	}
}

// RecordSuccess resets consecutive failure count for a tool.
func (ft *failureTracker) RecordSuccess(toolName string) {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	if state, ok := ft.failures[toolName]; ok {
		state.consecutiveFailures = 0
		state.blacklistedUntil = time.Time{} // clear blacklist
	}
	ft.consecutiveGlobalFailures = 0
}

// IsBlacklisted returns true if a tool is temporarily blacklisted.
func (ft *failureTracker) IsBlacklisted(toolName string) bool {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	state, ok := ft.failures[toolName]
	if !ok {
		return false
	}

	if state.blacklistedUntil.IsZero() {
		return false
	}

	// Check TTL expiry.
	if time.Now().After(state.blacklistedUntil) {
		// TTL expired — unblacklist but keep failure count at threshold-1
		// so one more failure re-blacklists immediately.
		state.blacklistedUntil = time.Time{}
		state.consecutiveFailures = ft.maxConsecutive - 1
		return false
	}

	return true
}

// FilterBlacklisted removes blacklisted tools from a list.
func (ft *failureTracker) FilterBlacklisted(toolNames []string) []string {
	filtered := make([]string, 0, len(toolNames))
	for _, name := range toolNames {
		if !ft.IsBlacklisted(name) {
			filtered = append(filtered, name)
		}
	}
	return filtered
}

// GlobalFailureCount returns consecutive failures across all tools.
func (ft *failureTracker) GlobalFailureCount() int {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	return ft.consecutiveGlobalFailures
}

// MaxRetries returns the configured retry count for tool execution.
func (ft *failureTracker) MaxRetries() int {
	return ft.maxRetries
}

// Status returns a summary of failure state for logging/events.
func (ft *failureTracker) Status() map[string]interface{} {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	blacklisted := make([]string, 0)
	for name, state := range ft.failures {
		if !state.blacklistedUntil.IsZero() && time.Now().Before(state.blacklistedUntil) {
			blacklisted = append(blacklisted, name)
		}
	}

	return map[string]interface{}{
		"blacklisted_tools":           blacklisted,
		"consecutive_global_failures": ft.consecutiveGlobalFailures,
	}
}

// ── Zero-yield tracking ────────────────────────────────────────────────────

// yieldTracker tracks tools that succeed (exit 0) but produce zero new findings.
// After maxZeroYield runs on the same (tool, gap) pair, the tool is considered
// exhausted for that gap and excluded from candidate lists.
type yieldTracker struct {
	mu sync.Mutex

	// Key: "tool:gap_type", Value: count of zero-yield runs.
	zeroYieldCounts map[string]int

	// Key: "gap_type", Value: list of exhausted tools.
	exhaustedTools map[string]map[string]bool

	maxZeroYield int // threshold before marking tool exhausted for a gap (default: 2)
}

func newYieldTracker() *yieldTracker {
	return &yieldTracker{
		zeroYieldCounts: make(map[string]int),
		exhaustedTools:  make(map[string]map[string]bool),
		maxZeroYield:    2,
	}
}

// RecordZeroYield records that a tool produced 0 new findings for a gap type.
func (yt *yieldTracker) RecordZeroYield(toolName, gapType string) {
	yt.mu.Lock()
	defer yt.mu.Unlock()

	key := toolName + ":" + gapType
	yt.zeroYieldCounts[key]++

	if yt.zeroYieldCounts[key] >= yt.maxZeroYield {
		if yt.exhaustedTools[gapType] == nil {
			yt.exhaustedTools[gapType] = make(map[string]bool)
		}
		yt.exhaustedTools[gapType][toolName] = true
	}
}

// RecordYield records that a tool produced findings — resets its zero-yield counter.
func (yt *yieldTracker) RecordYield(toolName, gapType string) {
	yt.mu.Lock()
	defer yt.mu.Unlock()

	key := toolName + ":" + gapType
	delete(yt.zeroYieldCounts, key)

	if yt.exhaustedTools[gapType] != nil {
		delete(yt.exhaustedTools[gapType], toolName)
	}
}

// IsExhausted returns true if a tool is exhausted for a gap type.
func (yt *yieldTracker) IsExhausted(toolName, gapType string) bool {
	yt.mu.Lock()
	defer yt.mu.Unlock()

	if yt.exhaustedTools[gapType] == nil {
		return false
	}
	return yt.exhaustedTools[gapType][toolName]
}

// FilterExhausted removes tools that are exhausted for the given gap type.
func (yt *yieldTracker) FilterExhausted(toolNames []string, gapType string) []string {
	yt.mu.Lock()
	defer yt.mu.Unlock()

	exhausted := yt.exhaustedTools[gapType]
	if len(exhausted) == 0 {
		return toolNames
	}

	filtered := make([]string, 0, len(toolNames))
	for _, name := range toolNames {
		if !exhausted[name] {
			filtered = append(filtered, name)
		}
	}
	return filtered
}

// AllExhausted returns true if ALL tools in the list are exhausted for the gap.
func (yt *yieldTracker) AllExhausted(toolNames []string, gapType string) bool {
	yt.mu.Lock()
	defer yt.mu.Unlock()

	exhausted := yt.exhaustedTools[gapType]
	if len(exhausted) == 0 {
		return false
	}

	for _, name := range toolNames {
		if !exhausted[name] {
			return false
		}
	}
	return true
}

// ExhaustedSummary returns a human-readable summary for logging.
func (yt *yieldTracker) ExhaustedSummary() string {
	yt.mu.Lock()
	defer yt.mu.Unlock()

	if len(yt.exhaustedTools) == 0 {
		return "none"
	}

	var parts []string
	for gap, tools := range yt.exhaustedTools {
		for tool := range tools {
			parts = append(parts, fmt.Sprintf("%s(%s)", tool, gap))
		}
	}
	return fmt.Sprintf("%d exhausted: %s", len(parts), fmt.Sprintf("%v", parts))
}
