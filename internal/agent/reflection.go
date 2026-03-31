package agent

import (
	"context"
	"fmt"

	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ReflectionResult contains the agent's self-evaluation after tool execution.
type ReflectionResult struct {
	QualityScore  float64  `json:"quality_score"` // 0-1
	Issues        []string `json:"issues"`
	Suggestions   []string `json:"suggestions"`
	ShouldRetry   bool     `json:"should_retry"`
	YieldEstimate string   `json:"yield_estimate"` // "high", "medium", "low"
}

// ReflectOnResult analyzes a tool execution result and provides self-evaluation.
// This implements the Reflection pattern from Agentic Design Patterns.
func (a *Agent) ReflectOnResult(ctx context.Context, decision *ToolDecision, result *tools.RunResult, findingsCount int, entityCounts []store.EntityCount) (*ReflectionResult, error) {
	classification := ClassifyError(result)

	// Build reflection prompt
	prompt := fmt.Sprintf(`You are a security researcher evaluating your own tool execution.
Analyze this tool execution and provide a self-evaluation.

TOOL: %s
COMMAND: %s
EXIT CODE: %d
DURATION: %vms
FINDINGS COUNT: %d
ERROR: %v

ERROR CATEGORY: %s (recoverable: %v, retryable: %v)

CURRENT ENTITY COUNTS:
%s

Provide your analysis as JSON with these fields:
- quality_score: float 0-1 (how good was this execution)
- issues: array of strings (what went wrong)
- suggestions: array of strings (how to improve)
- should_retry: boolean (should we retry this or similar tool)
- yield_estimate: "high", "medium", or "low" (expected future yield)

Respond with ONLY valid JSON.`, decision.Tool, result.Command, result.ExitCode,
		result.Duration.Milliseconds(), findingsCount, nilOrString(result.Error),
		classification.Category, classification.Recoverable, classification.Retryable,
		formatEntityCounts(entityCounts))

	messages := []llm.Message{
		{Role: "system", Content: "You are a security tool execution evaluator. Provide honest, critical self-evaluation."},
		{Role: "user", Content: prompt},
	}

	reflection, err := llm.CompleteStructured[ReflectionResult](llm.WithPurpose(ctx, "reflection"), a.router, "cheap", messages)
	if err != nil {
		return nil, fmt.Errorf("reflection failed: %w", err)
	}

	// Apply classification-based suggestions if LLM didn't provide them
	if len(reflection.Issues) == 0 && classification.Suggestion != "" {
		if !classification.Recoverable || classification.Category == ErrorAuth {
			reflection.Issues = append(reflection.Issues, classification.Suggestion)
			reflection.ShouldRetry = false
		}
	}

	return &reflection, nil
}

// formatEntityCounts formats entity counts for the reflection prompt.
func formatEntityCounts(counts []store.EntityCount) string {
	if len(counts) == 0 {
		return "  (no entities recorded)"
	}
	result := ""
	for _, ec := range counts {
		result += fmt.Sprintf("  %s: %d\n", ec.EntityType, ec.Count)
	}
	return result
}

// nilOrString safely converts error to string.
func nilOrString(err error) string {
	if err == nil {
		return "none"
	}
	return err.Error()
}

// CheckStagnation uses reflection to detect if the agent is stuck.
func (a *Agent) CheckStagnation(ctx context.Context, recentResults []ToolExecutionSummary) (bool, string) {
	if len(recentResults) < 3 {
		return false, ""
	}

	// Check for patterns indicating stagnation
	zeroYieldCount := 0
	totalFindings := 0
	toolSet := make(map[string]int)

	for _, r := range recentResults {
		if r.FindingsCount == 0 {
			zeroYieldCount++
		}
		totalFindings += r.FindingsCount
		toolSet[r.ToolName]++
	}

	// All recent runs had zero yield
	if zeroYieldCount >= len(recentResults) {
		return true, fmt.Sprintf("all %d recent runs produced zero findings", zeroYieldCount)
	}

	// Very low total findings with many tools
	if totalFindings < 3 && len(recentResults) >= 5 {
		return true, fmt.Sprintf("only %d total findings from %d runs", totalFindings, len(recentResults))
	}

	// Same tool repeating without progress
	for tool, count := range toolSet {
		if count >= 4 && totalFindings < 5 {
			return true, fmt.Sprintf("tool %s run %d times with little progress", tool, count)
		}
	}

	return false, ""
}

// ToolExecutionSummary holds recent execution data for stagnation checking.
type ToolExecutionSummary struct {
	ToolName      string
	FindingsCount int
	ExitCode      int
	HasError      bool
}
