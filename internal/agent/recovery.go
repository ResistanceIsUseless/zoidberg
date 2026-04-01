package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ErrorCategory classifies errors for appropriate recovery strategies.
type ErrorCategory string

const (
	ErrorTimeout  ErrorCategory = "timeout"
	ErrorAuth     ErrorCategory = "auth"
	ErrorNetwork  ErrorCategory = "network"
	ErrorOutput   ErrorCategory = "output"
	ErrorResource ErrorCategory = "resource"
	ErrorNotFound ErrorCategory = "not_found"
	ErrorUnknown  ErrorCategory = "unknown"
)

// ErrorClassification provides structured error analysis.
type ErrorClassification struct {
	Category    ErrorCategory `json:"category"`
	Recoverable bool          `json:"recoverable"`
	Suggestion  string        `json:"suggestion"`
	Retryable   bool          `json:"retryable"`
}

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

// ── Zero-yield and diminishing-returns tracking ────────────────────────────

// yieldTracker tracks tools that succeed (exit 0) but produce few or zero new
// findings. It uses a two-tier exhaustion model:
//
//  1. Zero-yield: After maxZeroYield consecutive runs with 0 new findings,
//     the tool is exhausted for that gap.
//  2. Diminishing returns: After maxLowYield consecutive runs with fewer than
//     lowYieldThreshold new findings, the tool is soft-exhausted for that gap.
//
// This prevents tools like subscope from being selected repeatedly when they
// keep finding 1-3 items per run (technically non-zero, but not productive).
type yieldTracker struct {
	mu sync.Mutex

	// Key: "tool:gap_type", Value: consecutive low-yield run count.
	lowYieldCounts map[string]int

	// Key: "tool:gap_type", Value: list of recent yield values (ring buffer, last N).
	yieldHistory map[string][]int

	// Key: "gap_type", Value: set of exhausted tools.
	exhaustedTools map[string]map[string]bool

	maxZeroYield      int // consecutive zero-yield runs before exhaustion (default: 2)
	maxLowYield       int // consecutive low-yield runs before soft-exhaustion (default: 3)
	lowYieldThreshold int // findings count at or below which a run is "low yield" (default: 5)
	historySize       int // how many recent yields to track per (tool,gap) (default: 6)
}

func newYieldTracker() *yieldTracker {
	return &yieldTracker{
		lowYieldCounts:    make(map[string]int),
		yieldHistory:      make(map[string][]int),
		exhaustedTools:    make(map[string]map[string]bool),
		maxZeroYield:      2,
		maxLowYield:       3,
		lowYieldThreshold: 5,
		historySize:       6,
	}
}

// RecordZeroYield records that a tool produced 0 new findings for a gap type.
func (yt *yieldTracker) RecordZeroYield(toolName, gapType string) {
	yt.mu.Lock()
	defer yt.mu.Unlock()

	key := toolName + ":" + gapType
	yt.lowYieldCounts[key]++
	yt.appendHistory(key, 0)

	if yt.lowYieldCounts[key] >= yt.maxZeroYield {
		yt.markExhausted(toolName, gapType)
	}
}

// RecordYield records the number of new findings a tool produced.
// Zero is handled by RecordZeroYield; this method is for positive counts.
// Low-yield runs (count <= lowYieldThreshold) increment the diminishing-returns
// counter. High-yield runs reset it.
func (yt *yieldTracker) RecordYield(toolName, gapType string, count int) {
	yt.mu.Lock()
	defer yt.mu.Unlock()

	key := toolName + ":" + gapType
	yt.appendHistory(key, count)

	if count <= yt.lowYieldThreshold {
		yt.lowYieldCounts[key]++
		if yt.lowYieldCounts[key] >= yt.maxLowYield {
			yt.markExhausted(toolName, gapType)
		}
	} else {
		// Significant yield — reset the counter entirely.
		yt.lowYieldCounts[key] = 0
		// Un-exhaust if it was soft-exhausted.
		if yt.exhaustedTools[gapType] != nil {
			delete(yt.exhaustedTools[gapType], toolName)
		}
	}
}

// appendHistory adds a yield count to the ring buffer for (tool, gap).
func (yt *yieldTracker) appendHistory(key string, count int) {
	h := yt.yieldHistory[key]
	if len(h) >= yt.historySize {
		h = h[1:] // drop oldest
	}
	yt.yieldHistory[key] = append(h, count)
}

// markExhausted marks a tool as exhausted for a gap type.
func (yt *yieldTracker) markExhausted(toolName, gapType string) {
	if yt.exhaustedTools[gapType] == nil {
		yt.exhaustedTools[gapType] = make(map[string]bool)
	}
	yt.exhaustedTools[gapType][toolName] = true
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

// YieldSummary returns a per-tool yield history string for inclusion in LLM prompts.
// Format: "subscope(domain): [214, 8, 6, 4, 4, 5] — declining"
func (yt *yieldTracker) YieldSummary() string {
	yt.mu.Lock()
	defer yt.mu.Unlock()

	if len(yt.yieldHistory) == 0 {
		return ""
	}

	var parts []string
	for key, history := range yt.yieldHistory {
		if len(history) < 2 {
			continue // not enough data to summarize
		}
		trend := classifyTrend(history)
		parts = append(parts, fmt.Sprintf("%s: %v — %s", key, history, trend))
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("Yield history: %s", strings.Join(parts, "; "))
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

// ── Serialization for session resume ───────────────────────────────────────

// failureTrackerState is the JSON-serializable snapshot of a failureTracker.
type failureTrackerState struct {
	Failures          map[string]*failureStateEntry `json:"failures"`
	ConsecutiveGlobal int                           `json:"consecutive_global_failures"`
	SerializedAt      time.Time                     `json:"serialized_at"`
}

type failureStateEntry struct {
	ConsecutiveFailures int       `json:"consecutive_failures"`
	TotalFailures       int       `json:"total_failures"`
	LastError           string    `json:"last_error"`
	BlacklistedUntil    time.Time `json:"blacklisted_until,omitempty"`
}

// MarshalJSON serializes the failureTracker state for persistence.
func (ft *failureTracker) MarshalJSON() ([]byte, error) {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	state := failureTrackerState{
		Failures:          make(map[string]*failureStateEntry),
		ConsecutiveGlobal: ft.consecutiveGlobalFailures,
		SerializedAt:      time.Now(),
	}
	for name, s := range ft.failures {
		state.Failures[name] = &failureStateEntry{
			ConsecutiveFailures: s.consecutiveFailures,
			TotalFailures:       s.totalFailures,
			LastError:           s.lastError,
			BlacklistedUntil:    s.blacklistedUntil,
		}
	}
	return json.Marshal(state)
}

// RestoreFrom deserializes a failureTracker snapshot. Blacklist TTLs are
// preserved as absolute timestamps — expired ones are automatically cleared
// by IsBlacklisted() on next check.
func (ft *failureTracker) RestoreFrom(data []byte) error {
	var state failureTrackerState
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("unmarshal failure tracker: %w", err)
	}

	ft.mu.Lock()
	defer ft.mu.Unlock()

	ft.consecutiveGlobalFailures = state.ConsecutiveGlobal
	for name, entry := range state.Failures {
		ft.failures[name] = &toolFailureState{
			consecutiveFailures: entry.ConsecutiveFailures,
			totalFailures:       entry.TotalFailures,
			lastError:           entry.LastError,
			blacklistedUntil:    entry.BlacklistedUntil,
		}
	}
	return nil
}

// yieldTrackerState is the JSON-serializable snapshot of a yieldTracker.
type yieldTrackerState struct {
	LowYieldCounts map[string]int             `json:"low_yield_counts"`
	YieldHistory   map[string][]int           `json:"yield_history"`
	ExhaustedTools map[string]map[string]bool `json:"exhausted_tools"`
	SerializedAt   time.Time                  `json:"serialized_at"`
}

// MarshalJSON serializes the yieldTracker state for persistence.
func (yt *yieldTracker) MarshalJSON() ([]byte, error) {
	yt.mu.Lock()
	defer yt.mu.Unlock()

	state := yieldTrackerState{
		LowYieldCounts: yt.lowYieldCounts,
		YieldHistory:   yt.yieldHistory,
		ExhaustedTools: yt.exhaustedTools,
		SerializedAt:   time.Now(),
	}
	return json.Marshal(state)
}

// RestoreFrom deserializes a yieldTracker snapshot.
func (yt *yieldTracker) RestoreFrom(data []byte) error {
	var state yieldTrackerState
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("unmarshal yield tracker: %w", err)
	}

	yt.mu.Lock()
	defer yt.mu.Unlock()

	if state.LowYieldCounts != nil {
		yt.lowYieldCounts = state.LowYieldCounts
	}
	if state.YieldHistory != nil {
		yt.yieldHistory = state.YieldHistory
	}
	if state.ExhaustedTools != nil {
		yt.exhaustedTools = state.ExhaustedTools
	}
	return nil
}

// ClassifyError analyzes a tool RunResult and categorizes the error for recovery.
func ClassifyError(result *tools.RunResult) *ErrorClassification {
	if result == nil || result.Error == nil {
		if result != nil && result.ExitCode != 0 {
			return &ErrorClassification{
				Category:    ErrorOutput,
				Recoverable: true,
				Suggestion:  "Tool exited with error code, may have partial output",
				Retryable:   true,
			}
		}
		return &ErrorClassification{
			Category:    ErrorUnknown,
			Recoverable: false,
			Suggestion:  "No error information available",
			Retryable:   false,
		}
	}

	errMsg := result.Error.Error()
	errLower := strings.ToLower(errMsg)

	switch {
	// Timeout errors
	case strings.Contains(errLower, "timeout"), strings.Contains(errLower, "deadline"):
		return &ErrorClassification{
			Category:    ErrorTimeout,
			Recoverable: true,
			Suggestion:  "Tool timed out. Consider reducing scope or using quicker flags",
			Retryable:   true,
		}

	// Auth/permission errors
	case strings.Contains(errLower, "auth"), strings.Contains(errLower, "unauthorized"),
		strings.Contains(errLower, "api key"), strings.Contains(errLower, "permission denied"),
		strings.Contains(errLower, "forbidden"), strings.Contains(errLower, "rate limit"):
		return &ErrorClassification{
			Category:    ErrorAuth,
			Recoverable: false,
			Suggestion:  "Authentication or API key issue. Check credentials",
			Retryable:   false,
		}

	// Network errors
	case strings.Contains(errLower, "connection"), strings.Contains(errLower, "network"),
		strings.Contains(errLower, "no such host"), strings.Contains(errLower, "temporary failure"),
		strings.Contains(errLower, "i/o timeout"), strings.Contains(errLower, "refused"):
		return &ErrorClassification{
			Category:    ErrorNetwork,
			Recoverable: true,
			Suggestion:  "Network issue. Retry may succeed",
			Retryable:   true,
		}

	// Resource errors
	case strings.Contains(errLower, "out of memory"), strings.Contains(errLower, "oom"),
		strings.Contains(errLower, "no space"), strings.Contains(errLower, "disk full"),
		strings.Contains(errLower, "resource"):
		return &ErrorClassification{
			Category:    ErrorResource,
			Recoverable: false,
			Suggestion:  "System resource issue. Reduce scope or wait",
			Retryable:   false,
		}

	// Not found errors
	case strings.Contains(errLower, "not found"), strings.Contains(errLower, "no such file"),
		strings.Contains(errLower, "does not exist"), strings.Contains(errLower, "binary not found"):
		return &ErrorClassification{
			Category:    ErrorNotFound,
			Recoverable: true,
			Suggestion:  "Tool or resource not found. May need installation",
			Retryable:   true,
		}

	// Output/parsing errors - check stderr for clues
	case strings.Contains(errLower, "parse"), strings.Contains(errLower, "invalid"),
		strings.Contains(errLower, "format"):
		return &ErrorClassification{
			Category:    ErrorOutput,
			Recoverable: true,
			Suggestion:  "Output parsing issue. Check tool output format",
			Retryable:   false,
		}

	// Default unknown
	default:
		return &ErrorClassification{
			Category:    ErrorUnknown,
			Recoverable: true,
			Suggestion:  "Unknown error: " + errMsg,
			Retryable:   true,
		}
	}
}

// classifyTrend labels a yield history as declining, stable, or growing.
func classifyTrend(history []int) string {
	if len(history) < 2 {
		return "unknown"
	}
	// Compare average of first half vs second half.
	mid := len(history) / 2
	var firstSum, secondSum int
	for i := 0; i < mid; i++ {
		firstSum += history[i]
	}
	for i := mid; i < len(history); i++ {
		secondSum += history[i]
	}
	firstAvg := float64(firstSum) / float64(mid)
	secondAvg := float64(secondSum) / float64(len(history)-mid)

	if secondAvg < firstAvg*0.5 {
		return "declining"
	}
	if secondAvg > firstAvg*1.5 {
		return "growing"
	}
	return "stable"
}
