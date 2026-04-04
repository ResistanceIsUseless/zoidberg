# Zoidberg — Changes Document

**Fixing: Agent goes too broad, skips steps**

This document is a sequenced implementation plan. Each change builds on the
previous one. Work top-down — later changes assume earlier ones are in place.

---

## Problem Statement

The agent's current behavior has two failure modes:

1. **Goes too broad** — The gap heuristic chases the lowest entity count
   globally. If there are 47 domains and 0 port scans, it fills the ports gap
   across all 47 hosts rather than focusing on the 3 that matter for the
   objective. The cheap LLM makes locally-rational tool picks that drift from
   the goal.

2. **Skips steps** — Without an explicit plan, the agent jumps between
   reconnaissance phases. It might run subscope, then nuclei, skipping the
   webscope analysis in between because the gap heuristic saw a different
   entity type with a lower count. There's no enforcement of logical ordering.

3. **Nonsensical tool/target combinations** — The agent runs subdomain
   enumeration against an IP address, feeds a domain to a tool that expects a
   URL, or passes a CIDR range to a web crawler. The cheap LLM doesn't
   validate whether the entity type it's handing to a tool is something that
   tool can actually consume. There's no type-checking between findings and
   tool inputs.

4. **Cheap model hallucinations** — Azure model-router in cost mode routes
   the cheap tier to the smallest available model (nano/mini class). These
   models see Zoidberg's tool index as freeform text and don't reliably treat
   it as a closed option set. They hallucinate that tools aren't available,
   invent tool names that don't exist, or produce malformed arguments.

**Root causes**:

- The agent loop is *reactive* (fill the biggest gap) when it should be
  *deliberate* (follow a plan, adjust when findings warrant it). The
  intelligence layers and output profiles in `config.yaml` help with signal
  analysis after tools run, but they don't constrain *which* tools run or *in
  what order*.
- Azure model-router's cost mode picks the cheapest model per-request based
  on perceived prompt complexity. Zoidberg's tool selection prompt *looks*
  simple (short, asks for JSON) so it gets routed to models too weak for
  reliable structured output. The router doesn't know this is an agentic
  tool-selection task.
- Tool manifests declare `requires` (what entity types they need as input)
  but this isn't enforced at runtime. The cheap LLM can ignore it, and
  there's no validation layer between the LLM's decision and tool execution.

---

## Change 0: LLM Tier Routing & Input Validation

**Priority**: Critical — do this first. The planning and reflection changes in
later sections depend on the cheap model producing reliable structured output.
If the cheap tier hallucinates, nothing downstream works.

### 0.1 Pin the Cheap Tier to a Reliable Model

The core problem: Azure model-router in cost mode selects the cheapest model
it thinks can handle the prompt. For Zoidberg's short, structured tool
selection prompts, that's often a nano-class model that can't reliably parse
a tool index and return valid JSON. The smart and parse tiers work well with
model-router because their prompts are more complex, so the router selects
larger models.

**Fix**: Pin the cheap tier to a specific model. Use Azure model-router with
a constrained model subset (Option 1) and add Groq as the primary fallback
(Option 2).

**File**: `config.yaml`

```yaml
llm:
  providers:
    # ... existing providers unchanged ...

    # NEW: Dedicated cheap-tier Azure deployment with model subset.
    # Deploy a second model-router instance in Azure with a custom model
    # subset that excludes nano-class models. Set routing mode to "Cost"
    # but with a floor of gpt-4o-mini.
    #
    # Azure portal steps:
    # 1. Go to Azure AI Foundry > Deployments > Deploy model > model-router
    # 2. Choose "Custom deploy"
    # 3. Routing mode: Cost
    # 4. Model subset: UNCHECK gpt-4.1-nano, gpt-5-nano, any nano variants.
    #    KEEP: gpt-4o-mini, gpt-4.1-mini, gpt-5-mini, DeepSeek-V3.
    # 5. Name the deployment "model-router-cheap"
    azure_openai_cheap:
      api_key: "${AZURE_OPENAI_API_KEY}"
      base_url: "https://oai-matttesting.openai.azure.com/openai/deployments/model-router-cheap"
      api_version: "2025-04-01-preview"

  tiers:
    cheap:
      # Option A (preferred): Azure model-router with nano models excluded.
      # Still gets cost optimization but the floor is mini-class, not nano.
      provider: azure_openai_cheap
      model: "model-router-cheap"
      max_tokens: 1024
      temperature: 0.3  # Lower temperature for more deterministic tool selection.

      # Option B (alternative): Pin directly to Groq.
      # Uncomment these and comment out Option A if you don't want to
      # manage a second Azure deployment.
      # provider: groq
      # model: "llama-3.3-70b-versatile"
      # max_tokens: 1024
      # temperature: 0.3

    smart:
      # Keep model-router for smart tier — works well because the prompts
      # are complex enough that the router selects quality models.
      provider: azure_openai
      model: "model-router"
      max_tokens: 4096
      temperature: 0.7

    parse:
      provider: azure_openai
      model: "model-router"
      max_tokens: 512
      temperature: 0.1

    chat:
      provider: azure_openai
      model: "model-router"
      max_tokens: 2048
      temperature: 0.5

  fallbacks:
    # Cheap tier fallback: if Azure cheap deployment fails, try Groq
    # (fast inference, reliable structured output), then Gemini Flash.
    - { from: azure_openai_cheap, to: groq, model: "llama-3.3-70b-versatile" }
    - { from: azure_openai_cheap, to: gemini, model: "gemini-2.5-flash" }

    # Smart tier fallbacks unchanged.
    - { from: azure_openai, to: claude, model: "claude-sonnet-4-5" }
    - { from: azure_openai, to: bedrock, model: "us.anthropic.claude-sonnet-4-20250514-v1:0" }
    - { from: azure_openai, to: groq, model: "llama-3.3-70b-versatile" }
    - { from: azure_openai, to: gemini, model: "gemini-2.5-flash" }
    # ... rest of fallback chain unchanged ...
```

### 0.2 Log Which Model Azure Actually Selected

Every Azure model-router response includes the actual model in
`response.model` (e.g., `gpt-5-mini-2025-08-07`). Zoidberg should log this
so you can see exactly which models are causing problems.

**File**: `internal/llm/openai.go`

In the response handling, after parsing the completion response:

```go
// After parsing the API response:
func (c *OpenAIClient) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
    // ... existing HTTP call and JSON parsing ...

    resp := &CompletionResponse{
        Content:      extractContent(apiResp),
        ToolCalls:    extractToolCalls(apiResp),
        Usage:        extractUsage(apiResp),
        Model:        apiResp.Model, // This is the ACTUAL model selected by router
        FinishReason: apiResp.Choices[0].FinishReason,
    }

    // NEW: Log the actual model selected when using model-router.
    // This is critical for diagnosing cheap-tier failures.
    if req.Model != apiResp.Model {
        log.Printf("[llm] model-router selected: %s (requested: %s, tier: %s)",
            apiResp.Model, req.Model, req.Tier)
    }

    return resp, nil
}
```

Also store the actual model in the `llm_calls` table:

**File**: `internal/store/store.go`

```sql
-- Add actual_model column to llm_calls table.
-- "model" is what was requested, "actual_model" is what the router selected.
ALTER TABLE llm_calls ADD COLUMN actual_model TEXT;
```

```go
// When saving LLM call records:
func (s *Store) SaveLLMCall(sessionID, tier, provider, requestedModel, actualModel string,
    promptTokens, completionTokens int, cost float64, purpose string) error {
    _, err := s.db.Exec(`
        INSERT INTO llm_calls (session_id, tier, provider, model, actual_model,
            prompt_tokens, completion_tokens, cost, purpose)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        sessionID, tier, provider, requestedModel, actualModel,
        promptTokens, completionTokens, cost, purpose)
    return err
}
```

### 0.3 Input Type Validation

This is the fix for "subdomain enum on an IP." Tool manifests already declare
`requires` (what entity types they need as input), but this isn't enforced.
Add a validation layer between the LLM's tool decision and actual execution.

**File**: `internal/tools/validator.go` (new file)

```go
package tools

import (
    "fmt"
    "net"
    "net/url"
    "regexp"
    "strings"
)

// EntityType represents a classified input type.
type EntityType string

const (
    EntityDomain EntityType = "domain"   // example.com, sub.example.com
    EntityIP     EntityType = "ip"       // 192.168.1.1
    EntityCIDR   EntityType = "cidr"     // 192.168.0.0/24
    EntityURL    EntityType = "url"      // https://example.com/path
    EntityPort   EntityType = "port"     // 80, 443
    EntityEmail  EntityType = "email"    // user@example.com
    EntityRepo   EntityType = "repo"     // github.com/org/repo
    EntityFile   EntityType = "file"     // /path/to/file
    EntityUnknown EntityType = "unknown"
)

// ClassifyTarget determines the entity type of a given input string.
// This prevents the agent from feeding domains to port scanners or
// IPs to subdomain enumerators.
func ClassifyTarget(input string) EntityType {
    input = strings.TrimSpace(input)

    // Check URL first (most specific).
    if strings.HasPrefix(input, "http://") || strings.HasPrefix(input, "https://") {
        return EntityURL
    }

    // Check repo patterns.
    if strings.Contains(input, "github.com/") || strings.Contains(input, "gitlab.com/") {
        return EntityRepo
    }

    // Check file paths.
    if strings.HasPrefix(input, "/") || strings.HasPrefix(input, "./") {
        return EntityFile
    }

    // Check CIDR notation.
    if _, _, err := net.ParseCIDR(input); err == nil {
        return EntityCIDR
    }

    // Check bare IP.
    if net.ParseIP(input) != nil {
        return EntityIP
    }

    // Check email.
    if strings.Contains(input, "@") && strings.Contains(input, ".") {
        return EntityEmail
    }

    // Check if it looks like a port number.
    if matched, _ := regexp.MatchString(`^\d{1,5}$`, input); matched {
        return EntityPort
    }

    // Check domain — must have at least one dot and valid TLD pattern.
    if strings.Contains(input, ".") && !strings.Contains(input, " ") {
        // Validate it's not an IP we missed.
        parts := strings.Split(input, ".")
        if len(parts) >= 2 {
            return EntityDomain
        }
    }

    return EntityUnknown
}

// ValidateToolInput checks whether the target's entity type is compatible
// with what the tool's manifest says it requires. Returns an error with
// a clear explanation if there's a mismatch.
func ValidateToolInput(manifest *ToolManifest, target string) error {
    targetType := ClassifyTarget(target)

    // If the manifest doesn't declare requirements, allow anything.
    if len(manifest.Requires) == 0 {
        return nil
    }

    // Check if the target type matches any of the tool's required types.
    for _, req := range manifest.Requires {
        if EntityType(req) == targetType {
            return nil
        }
        // Allow URL targets for tools that require domains (URL contains domain).
        if EntityType(req) == EntityDomain && targetType == EntityURL {
            return nil
        }
        // Allow domain targets for tools that require endpoints (domain is
        // a valid starting point for web tools).
        if EntityType(req) == EntityURL && targetType == EntityDomain {
            return nil
        }
    }

    return fmt.Errorf(
        "input type mismatch: tool %q requires %v but target %q is type %q — "+
        "the agent tried to run a %s tool against a %s input",
        manifest.Name, manifest.Requires, target, targetType,
        describeToolPurpose(manifest), describeEntityType(targetType))
}

// describeToolPurpose returns a human-readable description of what the
// tool does based on its manifest, for clear error messages.
func describeToolPurpose(m *ToolManifest) string {
    if contains(m.Produces, "domain") {
        return "subdomain enumeration"
    }
    if contains(m.Produces, "port") {
        return "port scanning"
    }
    if contains(m.Produces, "endpoint") {
        return "web content discovery"
    }
    return m.Description
}

// describeEntityType returns a human-readable explanation of the input type.
func describeEntityType(t EntityType) string {
    switch t {
    case EntityIP:
        return "IP address (use a port scanner or service enumerator, not a subdomain tool)"
    case EntityCIDR:
        return "CIDR range (use a network scanner, not a web tool)"
    case EntityDomain:
        return "domain name"
    case EntityURL:
        return "URL"
    default:
        return string(t)
    }
}
```

### 0.4 Wire Validation into the Agent Loop

**File**: `internal/agent/agent.go`

Before executing any tool, validate the input:

```go
// --- After cheap LLM selects tool, before execution ---

// Load the tool manifest.
manifest := a.registry.GetTool(decision.Tool)
if manifest == nil {
    a.emit(Event{Type: "tool_not_found", Data: decision.Tool})
    // IMPORTANT: Feed this back to the cheap LLM on the next iteration
    // so it stops picking nonexistent tools.
    a.recordBadDecision(session.ID, decision, "tool not found in registry")
    continue
}

// Validate input type compatibility.
target := a.resolveTarget(session, currentStep)
if err := tools.ValidateToolInput(manifest, target); err != nil {
    a.emit(Event{Type: "input_validation_failed", Data: map[string]string{
        "tool":    decision.Tool,
        "target":  target,
        "error":   err.Error(),
    }})
    // Record the bad decision so context builder can include it in the
    // next prompt — this teaches the cheap LLM what NOT to do.
    a.recordBadDecision(session.ID, decision, err.Error())

    // Don't execute. Let the loop retry with the validation error
    // in context.
    continue
}
```

### 0.5 Bad Decision Feedback Loop

When the cheap LLM makes a bad call (nonexistent tool, type mismatch), record
it and feed it back in the next tool selection prompt. This is cheaper than
full reflection — it's a simple "don't do this" signal.

**File**: `internal/store/store.go`

```sql
-- Track bad decisions for feedback to the cheap LLM.
CREATE TABLE bad_decisions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL REFERENCES sessions(id),
    tool        TEXT NOT NULL,
    target      TEXT,
    reason      TEXT NOT NULL,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);
```

**File**: `internal/agent/context.go`

When building the cheap LLM's prompt, include recent bad decisions:

```go
// In the context builder, add recent bad decisions if any exist.
func (a *Agent) buildToolSelectContext(session *Session, step *PlanStep) *ToolSelectContext {
    ctx := &ToolSelectContext{
        // ... existing fields ...
    }

    // Include last 3 bad decisions so the cheap LLM avoids repeating them.
    badDecisions := a.store.RecentBadDecisions(session.ID, 3)
    if len(badDecisions) > 0 {
        ctx.Mistakes = badDecisions
    }

    return ctx
}
```

Then in the tool selection prompt templates, add:

```markdown
{{if .Mistakes}}
IMPORTANT — Previous tool selection errors in this session (DO NOT repeat):
{{range .Mistakes}}
- Tried {{.Tool}} on {{.Target}}: REJECTED because {{.Reason}}
{{end}}
{{end}}
```

### 0.6 Structured Output Validation in the LLM Client

Add a validation step in `structured.go` specifically for tool selection
responses. If the cheap model returns a tool name that's not in the registry,
retry immediately rather than letting it propagate.

**File**: `internal/llm/structured.go`

```go
// ValidateToolDecision checks whether a ToolDecision from the cheap LLM
// references a real tool. This catches hallucinated tool names before they
// reach the agent loop.
func ValidateToolDecision(decision *ToolDecision, registry *tools.Registry) error {
    if decision.Tool == "" {
        return fmt.Errorf("empty tool name in decision")
    }

    // Check if the tool exists in the registry.
    if registry.GetTool(decision.Tool) == nil {
        // Build a list of valid tool names for the error message.
        validTools := registry.ListToolNames()
        return fmt.Errorf(
            "tool %q does not exist — valid tools: %v",
            decision.Tool, validTools)
    }

    return nil
}

// In CompleteStructured, after parsing the response:
func CompleteStructured[T any](ctx context.Context, router *Router, tier string,
    messages []Message, validators ...func(T) error) (T, error) {
    
    // ... existing structured output logic ...

    var result T
    for attempt := 0; attempt < maxRetries; attempt++ {
        result, err = parseResponse[T](response)
        if err != nil {
            continue // Retry on parse failure (existing behavior).
        }

        // NEW: Run any provided validators.
        valid := true
        for _, validate := range validators {
            if err := validate(result); err != nil {
                // Log the validation failure and retry with the error
                // appended to the prompt.
                log.Printf("[llm] structured output validation failed: %v (attempt %d)", err, attempt)
                messages = append(messages, Message{
                    Role:    "user",
                    Content: fmt.Sprintf("Your previous response was invalid: %s. Try again.", err),
                })
                valid = false
                break
            }
        }
        if valid {
            return result, nil
        }
    }

    return result, fmt.Errorf("structured output validation failed after %d retries", maxRetries)
}
```

Usage from the agent:

```go
// In selectTool() or selectToolForStep():
decision, err := llm.CompleteStructured[ToolDecision](ctx, a.router, "cheap",
    messages,
    func(d ToolDecision) error {
        return llm.ValidateToolDecision(&d, a.registry)
    },
)
```

### 0.7 WebUI: Model Routing Visibility

Add model selection visibility to the WebUI event stream so you can see
exactly which model is handling each tier in real-time.

**New WebSocket events**:

```json
{"type": "llm_call", "tier": "cheap", "requested_model": "model-router-cheap", "actual_model": "gpt-4o-mini-2024-07-18", "tokens": 180, "cost": 0.00012, "purpose": "tool_select"}
{"type": "llm_call", "tier": "smart", "requested_model": "model-router", "actual_model": "gpt-5-2025-06-03", "tokens": 1450, "cost": 0.0087, "purpose": "plan_revision"}
{"type": "validation_failed", "tool": "subfinder", "target": "192.168.1.1", "reason": "input type mismatch: subdomain enumeration tool against IP address"}
{"type": "bad_decision", "tool": "nonexistent-tool", "reason": "tool not found in registry", "actual_model": "gpt-4.1-nano"}
```

This lets you correlate bad decisions with the specific models producing
them. If you see all the `bad_decision` events come from nano-class models,
you know the model subset needs tightening.

---

## Change 1: Planning Phase

**Priority**: Critical — this is the primary fix for both failure modes.

**What**: Before the tool selection loop begins, the smart LLM generates an
ordered execution plan scoped to the objective. The cheap LLM's job changes
from "pick the best tool for the biggest gap" to "execute the current step in
the plan." The smart LLM revises the plan on periodic evaluation or when
findings materially change the situation.

### 1.1 New Struct: `Plan`

Add to `internal/agent/planner.go` (new file):

```go
// Plan represents a sequenced execution strategy generated by the smart LLM.
// The agent follows the plan step-by-step rather than chasing entity gaps.
type Plan struct {
    // Steps is the ordered list of phases the agent should execute.
    Steps []PlanStep `json:"steps"`

    // Reasoning is the smart LLM's explanation of why this plan was chosen.
    Reasoning string `json:"reasoning"`

    // FocusTargets narrows scope — only these targets/entities matter for
    // the current plan. Empty means "all discovered targets."
    FocusTargets []string `json:"focus_targets,omitempty"`

    // CreatedAt records when this plan version was generated.
    CreatedAt time.Time `json:"created_at"`

    // Revision tracks how many times the plan has been revised mid-session.
    Revision int `json:"revision"`
}

type PlanStep struct {
    // Phase is a human-readable label: "subdomain_enum", "web_analysis",
    // "port_scan", "vuln_scan", etc.
    Phase string `json:"phase"`

    // Tool is the preferred tool name. Can be empty if the cheap LLM should
    // choose from tools that produce the needed entity types.
    Tool string `json:"tool,omitempty"`

    // Preset is the tool preset to use (e.g., "quick", "in-depth", "intense"
    // for webscope). Empty means default.
    Preset string `json:"preset,omitempty"`

    // TargetFilter limits this step to a subset of discovered entities.
    // Examples: "api.*", "*.staging.*", or specific domains/IPs.
    // Empty means "use plan-level FocusTargets" or "all targets."
    TargetFilter string `json:"target_filter,omitempty"`

    // ExpectedOutput describes what entity types this step should produce.
    // Used by the reflection check (Change 3) to evaluate step quality.
    ExpectedOutput []string `json:"expected_output"`

    // DependsOn lists phase names that must complete before this step runs.
    // Enforces ordering — the agent cannot skip ahead.
    DependsOn []string `json:"depends_on,omitempty"`

    // Status tracks execution state.
    // Values: "pending", "running", "complete", "skipped", "failed"
    Status string `json:"status"`
}
```

### 1.2 New Prompt Template: `prompts/plan.md`

```markdown
You are a security reconnaissance planner. Given a target, mode, and objective,
produce an ordered execution plan.

Target: {{.Target}}
Mode: {{.Mode}}
Objective: {{.Objective}}
Target Type: {{.TargetType}}

Available compound tools (prefer these):
{{range .CompoundTools}}
- {{.Name}}: {{.Description}}
  Presets: {{range .Presets}}{{.Name}} ({{.Description}}), {{end}}
  Produces: {{.Produces}}
{{end}}

Available individual tools:
{{range .IndividualTools}}
- {{.Name}}: {{.Description}} → produces {{.Produces}}
{{end}}

Rules:
- Produce 3-7 steps. Fewer is better if the objective is narrow.
- Each step must have a clear phase name, expected output, and dependencies.
- Prefer compound tools (subscope, webscope) over calling individual tools
  separately.
- Set focus_targets to narrow scope when the objective targets specific
  subdomains, services, or endpoints. Don't scan everything if the objective
  says "find vulns on the API."
- Order matters: enumeration before analysis, analysis before exploitation.
- For domain targets: subdomain enum → DNS/IP resolution → HTTP probing →
  content analysis → vulnerability scanning is the standard flow.
  Compress steps that compound tools handle together.
- For URL targets: skip domain enumeration, start with content analysis.
- For CIDR targets: skip domain enumeration, start with host/port discovery.

Respond ONLY as JSON matching this schema:
{
  "steps": [
    {
      "phase": "string",
      "tool": "string or empty",
      "preset": "string or empty",
      "target_filter": "string or empty",
      "expected_output": ["entity_type", ...],
      "depends_on": ["phase_name", ...]
    }
  ],
  "reasoning": "string",
  "focus_targets": ["pattern", ...] or []
}
```

### 1.3 Planner Integration into Agent Loop

**File**: `internal/agent/agent.go`

Before the main loop, add plan generation:

```go
func (a *Agent) Run(ctx context.Context, session *Session) error {
    // --- NEW: Generate plan before entering tool loop ---
    plan, err := a.generatePlan(ctx, session)
    if err != nil {
        // Fallback: run without a plan (current behavior).
        // Log warning — plan generation failure is not fatal.
        a.emit(Event{Type: "plan_failed", Data: err.Error()})
        plan = nil
    } else {
        a.store.SavePlan(session.ID, plan)
        a.emit(Event{Type: "plan_created", Data: plan})
    }

    for {
        // --- CHANGED: Step selection replaces pure gap heuristic ---
        var decision *ToolDecision
        if plan != nil {
            // Plan-guided: find the next pending step whose dependencies
            // are satisfied, then let the cheap LLM fill in details.
            step := a.nextPlanStep(plan)
            if step == nil {
                // All steps complete — trigger done evaluation.
                done, reason := a.evaluateDone(a.buildContext(session), session)
                if done {
                    a.emit(Event{Type: "done", Data: reason})
                    return nil
                }
                // Smart LLM says keep going — revise the plan.
                plan, err = a.revisePlan(ctx, session, plan)
                if err != nil || plan == nil {
                    break // Can't revise, stop.
                }
                continue
            }
            decision, err = a.selectToolForStep(ctx, session, step)
        } else {
            // No plan — fall back to current gap-based selection.
            agentCtx := a.buildContext(session)
            gap := a.identifyGap(agentCtx)
            decision, err = a.selectTool(agentCtx, gap)
        }

        // ... rest of loop (tool execution, parsing, reflection) unchanged ...

        // --- NEW: After tool completes, update plan step status ---
        if plan != nil {
            a.updatePlanStep(plan, decision, findings)
        }

        // --- CHANGED: Plan revision replaces pure periodic smart eval ---
        if plan != nil && a.shouldRevisePlan(session, plan) {
            plan, _ = a.revisePlan(ctx, session, plan)
        }
    }
}
```

### 1.4 Modified Cheap LLM Prompt for Plan-Guided Selection

When a plan exists, the cheap LLM prompt changes from "what tool fills this
gap?" to "execute this plan step":

**File**: `prompts/tool_select_planned.md`

```markdown
Execute the current plan step.

Target: {{.Target}}
Current plan step:
  Phase: {{.Step.Phase}}
  Preferred tool: {{.Step.Tool}}
  Preset: {{.Step.Preset}}
  Target filter: {{.Step.TargetFilter}}
  Expected output: {{.Step.ExpectedOutput}}

Current findings relevant to this step:
{{.RelevantFindings}}

Available tools for this step:
{{range .AvailableTools}}
- {{.Name}}: {{.Description}}
{{end}}

Select the tool and construct arguments. If the plan specifies a tool, use it
unless there's a concrete reason not to (tool not installed, target requires
different approach). Respond as JSON:
{"tool": "...", "args": [...], "reason": "..."}
```

### 1.5 Plan Revision Prompt

**File**: `prompts/plan_revise.md`

```markdown
You are revising an execution plan based on findings so far.

Target: {{.Target}}
Mode: {{.Mode}}
Objective: {{.Objective}}

Current plan (revision {{.Plan.Revision}}):
{{range .Plan.Steps}}
- [{{.Status}}] {{.Phase}}: {{.Tool}} → expects {{.ExpectedOutput}}
{{end}}

Findings since last plan revision:
{{.NewFindings}}

Key signals from intelligence layers:
{{.Signals}}

Questions to answer:
1. Should any remaining steps be reordered based on new findings?
2. Should focus_targets be narrowed or expanded?
3. Should new steps be added (e.g., a finding suggests a new attack surface)?
4. Should any remaining steps be skipped (objective partially met)?
5. Is the objective fully met? (Set all remaining steps to "skipped" if so.)

Respond as the same JSON plan schema with updated steps and reasoning.
```

### 1.6 Config Addition

**File**: `config.yaml`

```yaml
agent:
  # ... existing fields ...

  planning:
    enabled: true
    # Maximum number of plan revisions before forcing completion.
    max_revisions: 5
    # Revise plan after this many iterations (in addition to stagnation trigger).
    revise_interval: 5
    # If true, the plan is required — agent won't fall back to gap-based
    # selection if plan generation fails.
    strict: false
```

### 1.7 SQLite Schema Addition

**File**: `internal/store/store.go`

```sql
-- Execution plans (one active plan per session, revision history kept)
CREATE TABLE plans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL REFERENCES sessions(id),
    revision    INTEGER NOT NULL DEFAULT 0,
    plan_json   TEXT NOT NULL,          -- full Plan struct as JSON
    status      TEXT DEFAULT 'active',  -- active, superseded, completed
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_plans_session ON plans(session_id, status);
```

### 1.8 WebUI Event Additions

New WebSocket events for plan visibility:

```json
{"type": "plan_created", "steps": [...], "reasoning": "...", "focus_targets": [...]}
{"type": "plan_step_start", "phase": "web_analysis", "tool": "webscope", "step_index": 2}
{"type": "plan_step_complete", "phase": "web_analysis", "findings_count": 14}
{"type": "plan_revised", "revision": 2, "changes": "narrowed focus to api.* subdomains"}
```

---

## Change 2: Focus Filter on Gap Heuristic

**Priority**: High — directly prevents "too broad" behavior.

**What**: The plan's `FocusTargets` and per-step `TargetFilter` constrain what
the gap heuristic considers. Instead of counting all 47 domains, it counts
only the ones matching the focus filter. Tools receive filtered target lists.

### 2.1 Modify Gap Heuristic

**File**: `internal/agent/decider.go`

The `identifyGap` function currently queries all findings globally. Add a
filter parameter:

```go
// identifyGap examines entity counts and returns the biggest gap.
// When focusFilter is non-empty, only findings matching the filter are counted.
func (a *Agent) identifyGap(agentCtx *AgentContext, focusFilter []string) *GapAnalysis {
    var counts map[string]int

    if len(focusFilter) > 0 {
        // Query only findings whose value matches one of the focus patterns.
        // Patterns support simple glob: "api.*", "*.staging.*", "192.168.1.*"
        counts = a.store.CountFindingsFiltered(agentCtx.SessionID, focusFilter)
    } else {
        counts = a.store.CountFindings(agentCtx.SessionID)
    }

    // ... rest of gap logic unchanged, but operates on filtered counts ...
}
```

### 2.2 Filtered Target Passing to Tool Runner

**File**: `internal/tools/runner.go`

When executing a tool with a focus filter, the runner should construct the
target argument from filtered findings rather than the raw session target:

```go
// resolveTarget returns the appropriate target string for a tool execution.
// If the plan step has a target filter, it queries matching findings and
// passes those as the target (e.g., a file of filtered domains).
func (a *Agent) resolveTarget(session *Session, step *PlanStep) (string, error) {
    if step == nil || step.TargetFilter == "" {
        return session.Target, nil
    }

    // Query findings matching the filter pattern.
    filtered := a.store.FindingsMatching(session.ID, step.TargetFilter)
    if len(filtered) == 0 {
        // No matches — fall back to session target with a warning.
        a.emit(Event{Type: "focus_filter_empty", Data: step.TargetFilter})
        return session.Target, nil
    }

    // Write filtered targets to a temp file for tools that accept -i/--input.
    tmpFile, err := a.writeTargetFile(filtered)
    if err != nil {
        return session.Target, err
    }
    return tmpFile, nil
}
```

### 2.3 Store Query Addition

**File**: `internal/store/store.go`

```go
// CountFindingsFiltered returns entity counts for findings whose value
// matches any of the provided glob patterns.
func (s *Store) CountFindingsFiltered(sessionID string, patterns []string) map[string]int {
    // Build SQL WHERE clause with GLOB matching for each pattern.
    // SQLite supports GLOB natively.
    // Example: WHERE (value GLOB 'api.*' OR value GLOB '*.staging.*')
}

// FindingsMatching returns finding values matching any of the glob patterns,
// deduplicated, for use as tool input.
func (s *Store) FindingsMatching(sessionID string, pattern string) []string {
    // SELECT DISTINCT value FROM findings
    // WHERE session_id = ? AND value GLOB ?
}
```

---

## Change 3: Post-Tool Reflection

**Priority**: High — catches "skipped steps" by detecting when a tool
underperforms.

**What**: After each tool completes, a fast LLM call evaluates whether the
output meets expectations. If a tool produces nothing useful (misconfigured,
target requires auth, tool errored silently), the agent retries or adjusts
rather than blindly moving to the next step.

### 3.1 New Struct: `ReflectionResult`

**File**: `internal/agent/reflection.go` (new file)

```go
// ReflectionResult is the output of a post-tool-execution quality check.
type ReflectionResult struct {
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
```

### 3.2 Reflection Prompt

**File**: `prompts/reflection.md`

```markdown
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
```

### 3.3 Reflection Integration

**File**: `internal/agent/agent.go`

After tool execution and parsing, before moving to the next iteration:

```go
// --- After parsing findings ---

// Reflect on tool output quality (uses cheap LLM — fast, low cost).
if plan != nil {
    reflection, err := a.reflect(ctx, decision, result, findings, currentStep)
    if err == nil {
        a.emit(Event{Type: "reflection", Data: reflection})
        a.store.SaveReflection(session.ID, currentStep.Phase, reflection)

        switch reflection.Action {
        case "retry":
            // Don't advance the plan step. Modify args and re-run.
            if currentStep.retryCount < 2 { // Max 2 retries per step.
                currentStep.retryCount++
                // Apply retry_args to the decision and loop again.
                continue
            }
            // Exhausted retries — fall through to continue.
        case "retry_alternative":
            // Mark the current tool as "tried" for this step so the
            // cheap LLM picks a different one next iteration.
            currentStep.triedTools = append(currentStep.triedTools, decision.Tool)
            if currentStep.retryCount < 2 {
                currentStep.retryCount++
                continue
            }
        case "revise_plan":
            plan, _ = a.revisePlan(ctx, session, plan)
            continue
        case "continue":
            // Normal flow — update step status and proceed.
        }
    }
}
```

### 3.4 Config Addition

```yaml
agent:
  reflection:
    enabled: true
    # Use cheap tier for reflection (fast + low cost). Switch to "smart"
    # if cheap model reflection quality is poor.
    tier: "cheap"
    # Maximum retries per plan step before the agent accepts the result.
    max_retries_per_step: 2
```

---

## Change 4: Scope Guardrails

**Priority**: Medium — prevents out-of-scope scanning, especially in bounty mode.

**What**: Before any tool executes, validate that all targets are within the
defined scope. Block execution if an out-of-scope target is detected.

### 4.1 Scope Definition

**File**: `internal/agent/guardrails.go` (new file)

```go
// Scope defines what the agent is allowed to target.
type Scope struct {
    // InScope are glob patterns for allowed targets.
    // Examples: "*.example.com", "192.168.1.0/24", "https://example.com/*"
    InScope []string `yaml:"in_scope"`

    // OutOfScope are glob patterns for explicitly denied targets.
    // Takes precedence over InScope.
    OutOfScope []string `yaml:"out_of_scope"`

    // BlockDestructive prevents tools tagged as "destructive" in their
    // manifest from running. Tools like sqlmap, hydra get blocked.
    BlockDestructive bool `yaml:"block_destructive"`
}

// CheckTarget returns an error if the target is out of scope.
func (s *Scope) CheckTarget(target string) error {
    // 1. Check out_of_scope first (deny takes precedence).
    for _, pattern := range s.OutOfScope {
        if globMatch(pattern, target) {
            return fmt.Errorf("target %q matches out_of_scope pattern %q", target, pattern)
        }
    }

    // 2. If in_scope is defined, target must match at least one pattern.
    if len(s.InScope) > 0 {
        for _, pattern := range s.InScope {
            if globMatch(pattern, target) {
                return nil // Allowed.
            }
        }
        return fmt.Errorf("target %q does not match any in_scope pattern", target)
    }

    return nil // No scope defined — allow everything.
}

// CheckDecision validates a full tool decision before execution.
func (s *Scope) CheckDecision(decision *ToolDecision, manifest *ToolManifest) error {
    // Check all targets in the decision args.
    for _, arg := range decision.Args {
        if looksLikeTarget(arg) {
            if err := s.CheckTarget(arg); err != nil {
                return err
            }
        }
    }

    // Check destructive tool block.
    if s.BlockDestructive && manifest.HasTag("destructive") {
        return fmt.Errorf("tool %q is tagged destructive and block_destructive is enabled", decision.Tool)
    }

    return nil
}
```

### 4.2 Guardrail Integration

**File**: `internal/agent/agent.go`

Before tool execution:

```go
// --- Before running tool ---
if a.config.Scope != nil {
    if err := a.config.Scope.CheckDecision(decision, manifest); err != nil {
        a.emit(Event{Type: "scope_blocked", Data: err.Error()})
        // Don't execute. Mark step as "skipped" with reason.
        if plan != nil {
            currentStep.Status = "skipped"
        }
        continue
    }
}
```

### 4.3 Config Addition

```yaml
# Scope can also be set via CLI: --scope "*.example.com" --out-of-scope "admin.*"
scope:
  in_scope:
    - "*.example.com"
    - "192.168.1.0/24"
  out_of_scope:
    - "*.prod.example.com"
    - "payments.example.com"
  block_destructive: true
```

### 4.4 Tool Manifest Addition

Add a `tags` field to tool manifests for destructive classification. Some
manifests already have `tags` — add `destructive` where appropriate:

```yaml
# tools/sqlmap.yaml
tags: [web, vuln, destructive]

# tools/hydra.yaml
tags: [brute, auth, destructive]

# tools/nmap.yaml
tags: [network, recon]  # NOT destructive — passive scanning
```

---

## Change 5: Semantic Handoff (SubScope → Zoidberg → WebScope)

**Priority**: Medium — improves tool selection intelligence without modifying
subscope or webscope.

**What**: When subscope or webscope output is parsed, extract contextual
annotations (cloud provider, CNAME chains, response patterns) that influence
how the plan selects tools and presets for subsequent steps. This is purely a
Zoidberg-side change — subscope and webscope remain as-is.

### 5.1 Enhanced SubScope Parser

**File**: `tools/subscope.yaml` — modify the extractors section.

Add a new extractor that produces **target annotations** stored as finding
metadata:

```yaml
parsing:
  extractors:
    # ... existing extractors unchanged ...

    # NEW: Target annotation extractor — enriches findings with context
    # that influences downstream tool selection.
    target_annotations:
      enabled: true
      json_path: ".resolved_domains[]"
      annotations:
        # If CLOUD_SERVICE contains "API Gateway" or "Lambda", annotate
        # the domain as an API target → webscope should use "intense" preset.
        - condition: '.dns_records.CLOUD_SERVICE | test("API.Gateway|Lambda|Cloud.Run|App.Engine")'
          annotation: "api_backend"
          priority: "high"

        # If CLOUD_SERVICE is a CDN/static host, annotate as low-priority
        # → webscope should use "quick" preset.
        - condition: '.dns_records.CLOUD_SERVICE | test("CloudFront|Cloudflare|Fastly|S3|Static")'
          annotation: "static_content"
          priority: "low"

        # If domain name contains api/admin/internal/staging/dev, annotate
        # as high-value target.
        - condition: '.domain | test("api|admin|internal|staging|dev|qa")'
          annotation: "high_value_target"
          priority: "high"
```

### 5.2 Annotation-Aware Plan Generation

Modify the plan generation prompt to include target annotations:

```markdown
# Addition to prompts/plan.md:

Target annotations from initial enumeration:
{{range .Annotations}}
- {{.Target}}: {{.Annotation}} (priority: {{.Priority}})
{{end}}

Use annotations to set appropriate presets and target filters:
- "api_backend" targets → webscope intense preset, nuclei with API templates
- "static_content" targets → webscope quick preset, lower priority
- "high_value_target" targets → include in focus_targets
```

### 5.3 Annotation-Aware WebScope Preset Selection

When the plan step specifies webscope but no preset, the cheap LLM should
select the preset based on target annotations. This is handled by including
annotation data in the tool selection prompt:

```markdown
# Addition to prompts/tool_select_planned.md:

Target annotations for entities in scope:
{{range .TargetAnnotations}}
- {{.Value}}: {{.Annotation}}
{{end}}

When selecting webscope presets:
- Targets annotated "api_backend" or "high_value_target" → use "intense" preset
- Targets annotated "static_content" → use "quick" preset
- No annotation → use "in-depth" preset (default)
```

### 5.4 Store Schema for Annotations

Annotations are stored as finding metadata (existing `metadata` JSON column).
No schema change needed — just a convention:

```json
{
  "entity_type": "domain",
  "value": "api.example.com",
  "metadata": {
    "cname": "api-prod.execute-api.us-east-1.amazonaws.com",
    "cloud_service": "AWS-API-Gateway",
    "annotation": "api_backend",
    "annotation_priority": "high"
  }
}
```

---

## Implementation Sequence

Work through these in order. Each is independently testable.

### Phase 0: LLM Routing & Input Validation (Changes 0.1–0.7)

**Estimated effort**: 1 session — do this FIRST.

1. Create a second Azure model-router deployment with nano models excluded
   (or pin cheap tier to Groq `llama-3.3-70b-versatile`).
2. Update `config.yaml` with the new cheap tier provider and fallbacks.
3. Add `actual_model` column to `llm_calls` table. Update `SaveLLMCall()`.
4. Add model logging in `internal/llm/openai.go` response handler.
5. Create `internal/tools/validator.go` with `ClassifyTarget()` and
   `ValidateToolInput()`.
6. Create `bad_decisions` table in SQLite schema.
7. Wire input validation into `agent.go` before tool execution.
8. Add bad decision feedback to context builder and tool selection prompts.
9. Add validator callback support to `CompleteStructured()` in `structured.go`.

**Test**: Run a session and check `llm_calls` table — verify `actual_model`
is never a nano-class model for the cheap tier. Then manually set a target
to an IP and verify the agent does NOT try to run subfinder/subscope on it.
Check the WebUI event stream for `validation_failed` and `bad_decision` events.

**Quick smoke test**:
```bash
# Should see port scanning / service enum tools, NOT subdomain tools.
zoidberg --target 192.168.1.100 --mode pentest

# Should see web analysis tools, NOT network scanners.
zoidberg --target https://api.example.com/v1 --mode bounty
```

### Phase A: Planning (Changes 1.1–1.8)

**Estimated effort**: 2–3 sessions

1. Create `internal/agent/planner.go` with `Plan` and `PlanStep` structs.
2. Create `prompts/plan.md` and `prompts/plan_revise.md` templates.
3. Create `prompts/tool_select_planned.md` template.
4. Add the `plans` table to SQLite schema.
5. Add `planning` section to `config.yaml`.
6. Wire `generatePlan()` into `agent.go` before the main loop.
7. Modify the main loop to use `nextPlanStep()` + `selectToolForStep()`.
8. Wire `revisePlan()` to the periodic smart eval trigger.
9. Add WebSocket events for plan lifecycle.

**Test**: Run `zoidberg --target example.com --mode recon` and verify:
- A plan is generated before any tools run.
- Tools execute in plan order, not gap-chasing order.
- The smart LLM revision fires and can adjust the plan.
- Fallback to gap-based selection works when `planning.enabled: false`.

### Phase B: Focus Filter (Changes 2.1–2.3)

**Estimated effort**: 1 session

1. Add `CountFindingsFiltered()` and `FindingsMatching()` to store.
2. Modify `identifyGap()` to accept and apply focus patterns.
3. Add `resolveTarget()` to pass filtered target lists to tool runner.

**Test**: Set `focus_targets: ["api.*"]` in a plan and verify:
- The gap heuristic only counts api.* findings.
- Tools receive a filtered target list, not all 47 domains.

### Phase C: Reflection (Changes 3.1–3.4)

**Estimated effort**: 1–2 sessions

1. Create `internal/agent/reflection.go` with `ReflectionResult`.
2. Create `prompts/reflection.md` template.
3. Wire reflection into the main loop after tool parsing.
4. Implement retry logic with `max_retries_per_step`.
5. Add `reflection` section to `config.yaml`.

**Test**: Deliberately misconfigure a tool (wrong args) and verify:
- Reflection detects low quality score.
- Agent retries with adjusted args or tries an alternative tool.
- After max retries, agent moves on rather than looping forever.

### Phase D: Guardrails (Changes 4.1–4.4)

**Estimated effort**: 0.5 session

1. Create `internal/agent/guardrails.go` with `Scope`.
2. Wire `CheckDecision()` into the main loop before tool execution.
3. Add `scope` section to `config.yaml`.
4. Add `destructive` tag to relevant tool manifests.

**Test**: Set `out_of_scope: ["*.prod.example.com"]` and verify:
- Any tool targeting a prod subdomain is blocked.
- The event stream shows `scope_blocked` events.
- `block_destructive: true` prevents sqlmap/hydra from running.

### Phase E: Semantic Handoff (Changes 5.1–5.4)

**Estimated effort**: 1 session

1. Add `target_annotations` extractor to `tools/subscope.yaml`.
2. Modify plan generation prompt to include annotations.
3. Modify tool selection prompt to use annotations for preset selection.

**Test**: Run against a target with mixed infrastructure and verify:
- API-backed subdomains get webscope intense preset.
- Static/CDN subdomains get webscope quick preset.
- Plan focuses on high-value targets first.

---

## Files Changed Summary

| File | Change Type | Change |
|------|-------------|--------|
| `internal/tools/validator.go` | **NEW** | ClassifyTarget(), ValidateToolInput(), entity type system |
| `internal/agent/planner.go` | **NEW** | Plan struct, generatePlan(), revisePlan(), nextPlanStep() |
| `internal/agent/reflection.go` | **NEW** | ReflectionResult struct, reflect() |
| `internal/agent/guardrails.go` | **NEW** | Scope struct, CheckTarget(), CheckDecision() |
| `internal/llm/openai.go` | **MODIFY** | Log actual model selected by Azure model-router |
| `internal/llm/structured.go` | **MODIFY** | Validator callback support in CompleteStructured() |
| `internal/agent/agent.go` | **MODIFY** | Input validation, plan-guided loop, reflection hook, guardrail check |
| `internal/agent/decider.go` | **MODIFY** | Focus filter parameter on identifyGap() |
| `internal/agent/context.go` | **MODIFY** | Bad decision feedback, plan state, annotations |
| `internal/store/store.go` | **MODIFY** | Plans table, bad_decisions table, actual_model column, filtered queries |
| `internal/tools/runner.go` | **MODIFY** | resolveTarget() for filtered target lists |
| `prompts/plan.md` | **NEW** | Plan generation prompt |
| `prompts/plan_revise.md` | **NEW** | Plan revision prompt |
| `prompts/tool_select_planned.md` | **NEW** | Plan-guided tool selection prompt |
| `prompts/reflection.md` | **NEW** | Post-tool reflection prompt |
| `tools/subscope.yaml` | **MODIFY** | Target annotation extractor |
| `config.yaml` | **MODIFY** | Cheap tier routing, planning, reflection, scope sections |

**New files**: 7 (4 Go, 3 prompt templates)
**Modified files**: 10

---

## What This Does NOT Change

- **subscope** and **webscope** remain untouched. They're good tools — the
  intelligence improvements are all in Zoidberg's orchestration layer.
- **The tool manifest format** gets a minor addition (annotations in subscope)
  but the schema is backward-compatible.
- **The WebUI** gets new event types but no structural changes to the frontend.
- **The intelligence layers** (output profiles, discovery engine) in config.yaml
  continue to function as-is — they complement the planning system rather than
  being replaced by it.
- **No new Go dependencies.** All changes use stdlib, existing SQLite, and
  existing LLM client interfaces.

---

## Risk Notes

**Azure model subset requires a second deployment.** Option 1 means creating
and managing a separate model-router deployment in Azure for the cheap tier.
If that's too much overhead, Option 2 (pin to Groq) is zero-config and Groq's
inference speed is excellent. You can always migrate to the Azure subset
approach later.

**Groq rate limits.** If using Groq for the cheap tier, be aware of their
rate limits (varies by plan). Zoidberg's tool selection calls are small (~200
tokens in, ~50 out) so you'd need to be running very fast iterations to hit
limits. The fallback chain to Gemini Flash covers this.

**Input validation is heuristic-based.** The `ClassifyTarget()` function uses
pattern matching — there are edge cases (e.g., a domain that looks like an IP,
or a URL without a scheme). The error messages are descriptive enough that the
cheap LLM should learn from them via the bad decision feedback loop. If you
find persistent misclassifications, extend the patterns.

**Bad decision feedback can pollute context.** If the cheap model makes many
bad decisions in a row, the "don't do this" list grows and consumes tokens.
Capped at 3 recent entries, which uses ~60 tokens. If the model is making more
than 3 bad decisions in a session, the problem is the model, not the feedback
— switch to a pinned model (Option 2).

**Plan quality depends on smart LLM quality.** If the smart model generates a
bad plan (wrong ordering, too narrow focus), the agent will follow it faithfully
into a dead end. Mitigation: plan revision fires on stagnation, and
`planning.strict: false` allows fallback to gap-based selection.

**Reflection adds latency.** Each tool execution now has an additional LLM call.
Using the cheap tier keeps cost low (~$0.001/call), but adds 1-2 seconds per
iteration. Set `reflection.enabled: false` if speed matters more than accuracy.

**Focus filters can be too narrow.** If the plan sets `focus_targets: ["api.*"]`
but the actual interesting target is `backend-service.example.com`, it'll be
missed. The plan revision prompt explicitly asks the smart LLM to evaluate
whether focus should be widened.

**Scope guardrails are glob-based.** Complex scope boundaries (e.g., "port 443
only on prod, all ports on staging") aren't supported. This covers 90% of
bounty scope definitions. Expand later if needed.
