Evaluate this tool execution result.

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
}
