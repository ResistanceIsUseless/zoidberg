package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ReflectionResult contains the agent's self-evaluation after tool execution.
// Used by the existing non-plan reflection path (ReflectOnResult).
type ReflectionResult struct {
	QualityScore  float64  `json:"quality_score"` // 0-1
	Issues        []string `json:"issues"`
	Suggestions   []string `json:"suggestions"`
	ShouldRetry   bool     `json:"should_retry"`
	YieldEstimate string   `json:"yield_estimate"` // "high", "medium", "low"
}

// PlanReflectionResult is the output of a plan-aware post-tool quality check.
// Returned by ReflectOnPlanStep — includes action routing for the plan loop.
type PlanReflectionResult struct {
	// QualityScore from 0.0 (useless) to 1.0 (excellent output).
	QualityScore float64 `json:"quality_score"`

	// MeetsExpectation indicates whether the output aligns with what the
	// plan step expected. False triggers retry or plan revision.
	MeetsExpectation bool `json:"meets_expectation"`

	// Issues describes problems detected in the tool output.
	Issues []string `json:"issues,omitempty"`

	// Action is what the agent should do next.
	// Values: "continue" (move to next step), "retry" (same tool, different
	// args), "retry_alternative" (different tool for same step), "revise_plan"
	Action string `json:"action"`

	// RetryArgs is populated when Action is "retry" — suggested argument
	// changes.
	RetryArgs map[string]string `json:"retry_args,omitempty"`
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

// ReflectOnPlanStep performs a plan-aware post-tool reflection. Unlike
// ReflectOnResult (which fires only on zero-yield/error), this runs after
// every plan-guided tool execution and returns an action the plan loop
// can use to retry, pivot, or continue.
//
// Uses the cheap LLM tier by default (~$0.001 per call). The tier is
// configurable via ReflectionConfig.Tier.
func (a *Agent) ReflectOnPlanStep(ctx context.Context, decision *ToolDecision, result *tools.RunResult, findingsCount int, findingsByType map[string]int, step *PlanStep) (*PlanReflectionResult, error) {
	// Build findings-by-type string for the prompt.
	findingsTypeStr := "none"
	if len(findingsByType) > 0 {
		parts := make([]string, 0, len(findingsByType))
		for k, v := range findingsByType {
			parts = append(parts, fmt.Sprintf("%s=%d", k, v))
		}
		findingsTypeStr = strings.Join(parts, ", ")
	}

	// Build stderr excerpt (truncated to avoid blowing context).
	stderr := "none"
	if len(result.Stderr) > 0 {
		stderr = string(result.Stderr)
		if len(stderr) > 1000 {
			stderr = stderr[:1000] + "...(truncated)"
		}
	}

	// Expected output from plan step.
	expectedOutput := "any"
	if len(step.ExpectedOutput) > 0 {
		expectedOutput = strings.Join(step.ExpectedOutput, ", ")
	}

	// Load the reflection prompt template; fall back to a built-in default.
	promptTemplate := a.loadPrompt("reflection.md", defaultReflectionPrompt)

	// Simple template expansion (not using text/template to stay consistent
	// with how other prompts are loaded as plain strings).
	prompt := promptTemplate
	prompt = strings.ReplaceAll(prompt, "{{.Tool}}", decision.Tool)
	prompt = strings.ReplaceAll(prompt, "{{.Phase}}", step.Phase)
	prompt = strings.ReplaceAll(prompt, "{{.ExpectedOutput}}", expectedOutput)
	prompt = strings.ReplaceAll(prompt, "{{.ExitCode}}", fmt.Sprintf("%d", result.ExitCode))
	prompt = strings.ReplaceAll(prompt, "{{.Duration}}", fmt.Sprintf("%dms", result.Duration.Milliseconds()))
	prompt = strings.ReplaceAll(prompt, "{{.FindingsCount}}", fmt.Sprintf("%d", findingsCount))
	prompt = strings.ReplaceAll(prompt, "{{.FindingsByType}}", findingsTypeStr)
	prompt = strings.ReplaceAll(prompt, "{{.Stderr}}", stderr)
	prompt = strings.ReplaceAll(prompt, "{{.RetryCount}}", fmt.Sprintf("%d", step.retryCount))

	// Determine which tier to use for reflection.
	tier := "cheap"
	if a.config.Agent.Reflection.Tier != "" {
		tier = a.config.Agent.Reflection.Tier
	}

	messages := []llm.Message{
		{Role: "system", Content: "You are a security tool execution evaluator. Evaluate whether the tool output meets the plan step expectations. Respond only with valid JSON."},
		{Role: "user", Content: prompt},
	}

	reflection, err := llm.CompleteStructured[PlanReflectionResult](
		llm.WithPurpose(ctx, "plan_reflection"),
		a.router, tier, messages,
		planReflectionValidator,
	)
	if err != nil {
		return nil, fmt.Errorf("plan reflection failed: %w", err)
	}

	return &reflection, nil
}

// planReflectionValidator ensures the Action field is one of the allowed values.
func planReflectionValidator(r PlanReflectionResult) error {
	switch r.Action {
	case "continue", "retry", "retry_alternative", "revise_plan":
		return nil
	default:
		return fmt.Errorf("invalid reflection action %q (must be continue|retry|retry_alternative|revise_plan)", r.Action)
	}
}

// defaultReflectionPrompt is the fallback when prompts/reflection.md is not found.
const defaultReflectionPrompt = `Evaluate this tool execution result.

Tool: {{.Tool}}
Plan step phase: {{.Phase}}
Expected output types: {{.ExpectedOutput}}
Exit code: {{.ExitCode}}
Duration: {{.Duration}}
Findings produced: {{.FindingsCount}} ({{.FindingsByType}})
Errors/warnings: {{.Stderr}}

Previous attempt count for this step: {{.RetryCount}}

Evaluate:
1. Did the tool produce the expected entity types?
2. If findings count is 0 or very low, why? (tool misconfigured, target
   requires auth, network error, target simply has nothing to find)
3. Should we retry with different arguments, try an alternative tool, or
   accept the result and move on?

Respond as JSON:
{
  "quality_score": 0.0-1.0,
  "meets_expectation": true/false,
  "issues": ["...", ...],
  "action": "continue|retry|retry_alternative|revise_plan",
  "retry_args": {"key": "value"} or null
}`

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
