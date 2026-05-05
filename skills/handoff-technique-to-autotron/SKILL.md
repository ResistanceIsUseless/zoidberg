---
name: handoff-technique-to-autotron
description: >-
  Recognize when a planned action is a multi-step technique with
  branching logic and hand it off as an autotron chain definition rather
  than attempting to execute it step-by-step in the Claude Code session.
  Triggers whenever the operator's next action involves three or more
  sequential tool calls with conditional logic between them, or any
  pattern that will be reused across targets. Do NOT use for single tool
  invocations (call the tool directly via fieldkit-mcp) or for
  open-ended investigation (that's what the Claude Code session is for).
tools_required: []
---

# Technique Handoff to Autotron

The zoidberg architecture splits work across three layers:

- **Investigation** (this session): open-ended reasoning about what to try
- **Technique** (autotron chain): multi-step procedure with branching
- **Scanner** (fieldkit-mcp tool): single deterministic invocation

When you find yourself planning something that fits the *Technique*
shape, write it as an autotron chain instead of executing it inline.

## When to hand off

Hand off when ANY of the following is true:

- The plan has three or more sequential tool calls
- The plan contains conditional branching ("if N findings then X else Y")
- The plan will be reusable across targets (worth saving)
- The plan is the kind of thing a junior analyst would write a runbook for

Execute inline only when:

- It's a single tool call
- You're exploring and don't yet know what comes next
- The branching depends on natural-language judgment that an LLM has to
  make each time (e.g., "decide if this looks like a real vuln or a
  honeypot")

## Handoff format

Emit a chain definition as YAML. Do not invoke the chain yourself; the
operator will review and run it. Reference existing tools by their
fieldkit-mcp tool name.

```yaml
name: <kebab-case-name>
description: <one-line purpose>
scope_required: true
active_required: false  # set true if any step sends bytes
inputs:
  target: "Target domain, IP, or URL"
steps:
  - id: <short-id>
    tool: <fieldkit-mcp tool name>
    args:
      - "{{ .Target }}"
    capture:
      key_name: "regex pattern"
  - id: <next-step>
    tool: <tool>
    args:
      - "{{ .Steps.prev_step.Captured.key_name }}"
    if: "{{ .Steps.prev_step.Captured.key_name }}"
```

## Hard rules

- Never invent a fieldkit-mcp tool name — only reference tools that
  actually exist (check the tool list at session start).
- Never embed credentials or secrets in the chain definition.
- Always include conditional checks (`if` clauses) for steps that depend
  on prior output; silent fallthrough on empty data is a bug.
- If a step requires active scanning, set `active_required: true` on
  the chain and mark the step with `active: true` so the operator knows
  to verify scope.
- Use `capture` rules to extract structured data from stdout for use in
  later step templates, rather than piping raw output.
