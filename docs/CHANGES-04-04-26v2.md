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

## Change 6: Entity Graph & Enrichment Tracking

**Priority**: High — this replaces the flat findings table with a structure
that models how security reconnaissance actually works. Every entity knows
what it is, what it belongs to, and what enrichment steps have and haven't
been run against it.

**What**: Replace the flat `findings` table with a hierarchical entity graph
where entities have parent-child relationships and track their own enrichment
state. The agent's job changes from "fill entity type gaps" to "find
under-enriched entities and expand them." This is the structural foundation
that makes the plan templates (Change 6.4) work correctly.

### 6.1 Entity Graph Schema

**File**: `internal/store/store.go` — replace the flat `findings` table.

The current schema stores findings as flat rows:
```sql
-- CURRENT (flat, no relationships, no enrichment tracking)
CREATE TABLE findings (
    id, session_id, entity_type, value, source_tool, confidence, metadata
);
```

Replace with a graph that tracks parent relationships and enrichment state:

```sql
-- NEW: Entity graph with parent relationships and enrichment tracking.
-- Each entity knows what produced it and what has been run against it.
CREATE TABLE entities (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL REFERENCES sessions(id),

    -- What this entity is.
    entity_type TEXT NOT NULL,     -- domain, subdomain, ip, cidr, port,
                                  -- service, url, endpoint, parameter,
                                  -- technology, secret, vulnerability,
                                  -- email, repo, certificate
    value       TEXT NOT NULL,     -- The entity itself: "api.example.com",
                                  -- "192.168.1.1", "443", "https://api.example.com/v1"

    -- Where this entity sits in the graph.
    parent_id   INTEGER REFERENCES entities(id),  -- NULL for root targets.
                                  -- subdomain's parent = domain.
                                  -- port's parent = ip or subdomain.
                                  -- url's parent = port/service or subdomain.
                                  -- parameter's parent = url.

    -- Who found it.
    source_tool TEXT NOT NULL,     -- "subscope", "nmap", "webscope", "manual"
    confidence  TEXT DEFAULT 'medium',

    -- Rich metadata (JSON). Varies by entity type.
    -- Examples:
    --   domain:    {"registrar": "...", "whois_org": "...", "asn": "..."}
    --   subdomain: {"cname": "...", "cloud_service": "AWS-CloudFront",
    --               "a_records": ["1.2.3.4"], "cdn": true}
    --   port:      {"protocol": "tcp", "service": "https", "version": "nginx/1.21"}
    --   url:       {"status": 200, "content_type": "text/html", "title": "Admin",
    --               "content_length": 4521, "tech": ["PHP", "Laravel"]}
    --   parameter: {"type": "query", "reflected": true}
    --   secret:    {"secret_type": "aws_key", "context": "found in main.js"}
    --   vulnerability: {"severity": "high", "template": "CVE-2024-xxxx",
    --                    "verified": false}
    metadata    TEXT,              -- JSON blob

    -- Lifecycle.
    status      TEXT DEFAULT 'discovered',  -- discovered, enriching, enriched, dead
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME DEFAULT CURRENT_TIMESTAMP,

    UNIQUE(session_id, entity_type, value)
);
CREATE INDEX idx_entities_session ON entities(session_id, entity_type);
CREATE INDEX idx_entities_parent ON entities(parent_id);
CREATE INDEX idx_entities_status ON entities(session_id, status);

-- NEW: Tracks which enrichment techniques have been run on each entity.
-- This is how the agent knows "api.example.com has been port scanned but
-- not crawled" vs "static.example.com has been crawled but not vuln scanned."
CREATE TABLE enrichments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id   INTEGER NOT NULL REFERENCES entities(id),
    session_id  TEXT NOT NULL REFERENCES sessions(id),

    -- What enrichment was performed.
    technique   TEXT NOT NULL,     -- "port_scan", "web_probe", "crawl",
                                  -- "js_analysis", "vuln_scan", "xss_test",
                                  -- "leak_check", "google_dork", "postleaks",
                                  -- "wayback", "nuclei", "whois", "certgraph",
                                  -- "auth_test", "repo_scan", "screenshot"
    tool        TEXT NOT NULL,     -- actual tool used: "nmap", "webscope", etc.

    -- Results.
    status      TEXT DEFAULT 'pending',  -- pending, running, complete, failed, skipped
    findings_count INTEGER DEFAULT 0,    -- how many child entities this produced
    notes       TEXT,                    -- LLM reflection notes or error messages

    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    completed_at DATETIME
);
CREATE INDEX idx_enrichments_entity ON enrichments(entity_id);
CREATE INDEX idx_enrichments_technique ON enrichments(session_id, technique, status);
CREATE UNIQUE INDEX idx_enrichments_unique ON enrichments(entity_id, technique, tool);
```

### 6.2 Entity Type Hierarchy

The entity graph has a natural hierarchy. Parent-child relationships
determine what enrichment techniques are applicable:

```
target (root)
├── domain
│   ├── subdomain
│   │   ├── ip
│   │   │   └── port
│   │   │       └── service
│   │   ├── url (from HTTP probing)
│   │   │   ├── endpoint (from crawling/JS analysis)
│   │   │   │   └── parameter
│   │   │   ├── secret (from JS analysis)
│   │   │   └── vulnerability
│   │   └── technology
│   └── certificate
├── cidr
│   └── ip
│       └── (same as above)
├── repo
│   ├── secret
│   └── vulnerability
└── email
```

### 6.3 Enrichment Techniques Per Entity Type

This is the mapping derived from your 12-phase Goose pipeline. It defines
which enrichment techniques are applicable to each entity type. The agent
uses this to find "under-enriched" entities.

**File**: `config.yaml` (or a dedicated `enrichments.yaml`)

```yaml
# Enrichment techniques applicable to each entity type.
# The agent uses this to identify what hasn't been done yet.
# Order within each type suggests priority (top = do first).
enrichment_map:

  domain:
    - technique: whois
      tools: [whoxyrm]
      description: "WHOIS intelligence, registrar, org data"
    - technique: cert_graph
      tools: [certgraph]
      description: "Certificate transparency graph traversal"
    - technique: passive_enum
      tools: [subscope, subfinder, amass, assetfinder, chaos]
      description: "Passive subdomain enumeration from third-party sources"
    - technique: dns_brute
      tools: [subscope, shuffledns, puredns]
      description: "DNS brute force with wordlists and permutations"
    - technique: asn_map
      tools: [asnmap]
      description: "ASN/CIDR mapping for the domain"
    - technique: archive_enum
      tools: [gau, waybackurls]
      description: "Historical subdomain discovery from web archives"
    - technique: repo_scan
      tools: [trufflehog, gitleaks, gitgraber]
      description: "Scan GitHub/GitLab org for secrets"
    - technique: google_dork
      tools: [manual]  # Agent constructs dork queries
      description: "Google dork for exposed resources"

  subdomain:
    - technique: dns_resolve
      tools: [dnsx]
      description: "DNS resolution — A, AAAA, CNAME, TXT records"
    - technique: port_scan
      tools: [nmap, naabu]
      description: "Port scan with service detection"
    - technique: web_probe
      tools: [httpx]
      description: "HTTP probing — status, title, tech, headers"
    - technique: screenshot
      tools: [gowitness, webscreenshot]
      description: "Visual screenshot for manual triage"
    - technique: cdn_check
      tools: [cdncheck]
      description: "CDN/WAF detection — filter for direct targets"
    - technique: tech_fingerprint
      tools: [webanalyze]
      description: "Technology stack identification"
    - technique: postleaks
      tools: [postleaks]
      description: "Postman workspace leak check"
    - technique: wayback
      tools: [waybackurls, gau]
      description: "Historical URL discovery"
    - technique: google_dork
      tools: [manual]
      description: "Google dork for this specific subdomain"

  ip:
    - technique: port_scan
      tools: [nmap, naabu, zmap]
      description: "Port scan with service detection"
    - technique: reverse_dns
      tools: [hakrevdns]
      description: "Reverse DNS to find other domains on this IP"
    - technique: ipv6_scan
      tools: [nmap]
      description: "IPv6 scan if applicable"

  cidr:
    - technique: host_discovery
      tools: [nmap, zmap]
      description: "Discover live hosts in the CIDR range"
    - technique: reverse_dns
      tools: [hakrevdns, prips]
      description: "Reverse DNS sweep of the range"

  url:
    - technique: crawl
      tools: [webscope, katana, gospider]
      description: "Deep crawling for endpoints, forms, JS files"
    - technique: js_analysis
      tools: [webscope, subjs]
      description: "JavaScript static analysis for secrets and endpoints"
    - technique: vuln_scan
      tools: [nuclei]
      description: "Vulnerability scanning with template matching"
    - technique: xss_test
      tools: [kxss, dalfox]
      description: "XSS reflection and injection testing"
    - technique: leak_check
      tools: [nuclei, gf]
      description: "Token/secret exposure checks"
    - technique: param_mining
      tools: [arjun, paramspider]
      description: "Hidden parameter discovery"

  endpoint:
    - technique: vuln_scan
      tools: [nuclei]
      description: "Vulnerability scanning"
    - technique: fuzz
      tools: [ffuf, gobuster]
      description: "Directory/file fuzzing"
    - technique: xss_test
      tools: [dalfox]
      description: "XSS testing on endpoints with parameters"
    - technique: sqli_test
      tools: [sqlmap, gf]
      description: "SQL injection testing (requires auth context)"
    - technique: ssrf_test
      tools: [proxyhawk]
      description: "SSRF detection via proxy validation"

  parameter:
    - technique: reflection_check
      tools: [kxss]
      description: "Check if parameter value is reflected in response"
    - technique: type_fuzz
      tools: [dalfox, qsreplace]
      description: "Fuzz with type-specific payloads"

  service:
    - technique: version_check
      tools: [nuclei, nmap]
      description: "Check service version against CVE databases"
    - technique: default_creds
      tools: [nuclei]
      description: "Test for default credentials"
    - technique: dast
      tools: [dastardly, zap]
      description: "Full DAST scan for web services"
    - technique: auth_test
      tools: [authz0]
      description: "Authorization testing (requires credential setup)"

  secret:
    - technique: validate
      tools: [manual, trufflehog]
      description: "Verify the secret is live/usable"
    - technique: impact_assess
      tools: [manual]
      description: "Determine access scope of the credential"
```

### 6.4 How the Agent Uses the Entity Graph

The gap heuristic changes fundamentally. Instead of counting entity types,
it queries for **under-enriched entities** — entities where applicable
techniques haven't been run yet.

**File**: `internal/agent/decider.go`

```go
// EnrichmentGap represents an entity that needs more work.
type EnrichmentGap struct {
    Entity      Entity       // The entity that needs enrichment.
    Technique   string       // Which technique hasn't been run.
    Tools       []string     // Which tools can perform this technique.
    Priority    int          // Based on entity type, annotation, and technique order.
    Reason      string       // Human-readable: "api.example.com has been port
                             //  scanned but not crawled"
}

// FindEnrichmentGaps queries the entity graph for entities that have
// applicable techniques not yet performed. Returns gaps sorted by priority.
func (a *Agent) FindEnrichmentGaps(sessionID string) []EnrichmentGap {
    // 1. Get all entities for this session.
    // 2. For each entity, look up applicable techniques from enrichment_map.
    // 3. Check the enrichments table — which techniques are already done?
    // 4. For each missing technique, create an EnrichmentGap.
    // 5. Sort by priority:
    //    - High-value annotations (api_backend, high_value_target) first.
    //    - Earlier techniques in the enrichment_map order first.
    //    - Entities closer to the root first (breadth before depth).
    //    - Newly discovered entities before old ones.
}
```

The SQL query at the core:

```sql
-- Find entities with missing enrichments.
-- Returns entity + technique pairs where no enrichment record exists
-- or the enrichment failed and hasn't been retried.
SELECT
    e.id, e.entity_type, e.value, e.parent_id, e.metadata,
    et.technique, et.tools, et.description
FROM entities e
CROSS JOIN enrichment_techniques et  -- from config, loaded into temp table
LEFT JOIN enrichments en
    ON en.entity_id = e.id
    AND en.technique = et.technique
    AND en.status IN ('complete', 'running', 'skipped')
WHERE e.session_id = ?
    AND et.entity_type = e.entity_type
    AND en.id IS NULL              -- no enrichment record = not done yet
    AND e.status != 'dead'         -- skip dead entities
ORDER BY
    -- Priority: high-value annotations first
    CASE WHEN json_extract(e.metadata, '$.annotation_priority') = 'high' THEN 0 ELSE 1 END,
    -- Breadth first: lower depth in tree first
    CASE e.entity_type
        WHEN 'domain' THEN 0 WHEN 'subdomain' THEN 1 WHEN 'ip' THEN 2
        WHEN 'url' THEN 3 WHEN 'endpoint' THEN 4 WHEN 'parameter' THEN 5
        ELSE 6
    END,
    -- Technique priority: earlier in enrichment_map first
    et.priority_order,
    -- Newer entities first
    e.created_at DESC
LIMIT 10;
```

### 6.5 Tool Selection with Entity Context

When the cheap LLM selects a tool, it now receives the specific entity
being enriched and the technique to apply — not just a generic gap:

**Modified tool selection prompt**:

```markdown
Enrich this entity.

Target entity: {{.Entity.Value}} ({{.Entity.EntityType}})
Parent: {{.Entity.ParentValue}} ({{.Entity.ParentType}})
Technique to apply: {{.Technique}}
Technique description: {{.TechniqueDescription}}

Entity metadata:
{{.Entity.Metadata}}

Enrichments already completed on this entity:
{{range .CompletedEnrichments}}
- {{.Technique}} via {{.Tool}} → {{.FindingsCount}} findings
{{end}}

Tools that can perform "{{.Technique}}":
{{range .AvailableTools}}
- {{.Name}}: {{.Description}}
  Command pattern: {{.CommandHint}}
{{end}}

Select the tool and construct arguments for THIS SPECIFIC ENTITY.
The target argument must be "{{.Entity.Value}}" — not the session target,
not a file of all entities.

Respond as JSON:
{"tool": "...", "args": [...], "reason": "..."}
```

This is dramatically more constrained than the current prompt. The cheap
model can't go broad because it's given *one entity and one technique*.
It can't skip steps because the enrichment tracking ensures every
applicable technique gets suggested eventually. It can't feed wrong input
types because the entity's type is explicit and the validator (Change 0.3)
checks it.

### 6.6 Entity Graph Visualization in WebUI

Add entity graph state to the WebUI dashboard:

```json
{"type": "entity_created", "entity": {"id": 42, "type": "subdomain",
  "value": "api.example.com", "parent": "example.com",
  "source": "subscope", "metadata": {"cloud_service": "AWS-API-Gateway"}}}

{"type": "enrichment_started", "entity_id": 42,
  "technique": "web_probe", "tool": "httpx"}

{"type": "enrichment_complete", "entity_id": 42,
  "technique": "web_probe", "tool": "httpx", "findings_count": 3,
  "children_created": [
    {"type": "url", "value": "https://api.example.com", "status": 200},
    {"type": "technology", "value": "nginx/1.21"},
    {"type": "technology", "value": "Express"}
  ]}

{"type": "enrichment_gap", "entity_id": 42,
  "value": "api.example.com", "technique": "crawl",
  "reason": "web probed (3 findings) but not crawled yet"}
```

### 6.7 Batch Enrichment for Efficiency

Some tools naturally operate on lists (nuclei, httpx, nmap). The agent
should batch entities of the same type that need the same technique:

```go
// BatchEnrichmentGaps groups individual gaps into batches where a single
// tool invocation can cover multiple entities.
func BatchEnrichmentGaps(gaps []EnrichmentGap) []BatchedGap {
    // Group by (technique, preferred_tool).
    // nmap can scan 50 IPs in one call — don't run it 50 times.
    // nuclei can scan a list of URLs — don't run it per-URL.
    // But dalfox on a specific reflected parameter should be per-entity.
    //
    // The tool manifest declares whether it supports batch mode:
    //   batch_mode: true   → feed it a list
    //   batch_mode: false  → run per-entity
}
```

Tool manifest addition:

```yaml
# tools/nmap.yaml
batch_mode: true
batch_input: "file"   # accepts -iL with a file of targets
max_batch_size: 100

# tools/dalfox.yaml
batch_mode: true
batch_input: "file"   # accepts file input
max_batch_size: 50

# tools/webscope.yaml
batch_mode: true
batch_input: "stdin"  # accepts piped URLs
max_batch_size: 20

# tools/certgraph.yaml
batch_mode: false      # runs per-domain
```

### 6.8 Plan Templates Become Enrichment Strategies

With the entity graph, the planning phase (Change 1) changes from "ordered
list of tool executions" to "enrichment strategy." The smart LLM decides:

- **Enrichment depth**: How many techniques deep to go per entity type.
  Full recon = all techniques. Quick recon = only passive + web probe.
  Targeted = deep on high-value entities, shallow on everything else.
- **Enrichment priority**: Which entity types to enrich first. For bounty
  mode, prioritize subdomains with "api" or "admin" in the name. For
  pentest mode, prioritize IPs with non-standard ports.
- **Technique gating**: Some techniques should only run after others
  complete. Don't vuln scan a URL that hasn't been crawled. Don't XSS
  test a parameter that hasn't been reflection-checked.

**File**: `prompts/plan.md` (modified to use enrichment language)

```markdown
You are planning an enrichment strategy for a security engagement.

Target: {{.Target}}
Target Type: {{.TargetType}}
Mode: {{.Mode}}
Objective: {{.Objective}}

Current entity graph summary:
{{range .EntityCounts}}
- {{.Type}}: {{.Total}} total, {{.Enriched}} fully enriched, {{.Pending}} need work
{{end}}

Top under-enriched entities:
{{range .TopGaps}}
- {{.Entity.Value}} ({{.Entity.EntityType}}): missing {{.Technique}}
{{end}}

Available enrichment techniques per entity type:
{{.EnrichmentMap}}

Decide:
1. Which entities should be prioritized for enrichment? (focus_targets)
2. What enrichment depth is appropriate? (full / targeted / quick)
3. Are there technique dependencies to enforce? (e.g., must web_probe
   before crawl, must crawl before vuln_scan)
4. Should any entities be marked as low-priority or skipped?
   (CDN-hosted static sites, parked domains, etc.)

Respond as JSON:
{
  "focus_entities": ["entity_value", ...],
  "depth": "full|targeted|quick",
  "technique_gates": {
    "crawl": ["web_probe"],
    "vuln_scan": ["crawl"],
    "xss_test": ["crawl"],
    "auth_test": ["web_probe"]
  },
  "skip_entities": ["entity_value", ...],
  "skip_reasons": {"entity_value": "reason", ...},
  "reasoning": "..."
}
```

### 6.9 Migration from Flat Findings

For backward compatibility, the flat `findings` table can be kept as a
view over the entity graph:

```sql
-- Backward-compatible view for code that still queries findings.
CREATE VIEW findings_compat AS
SELECT
    e.id,
    e.session_id,
    e.entity_type,
    e.value,
    e.source_tool,
    e.confidence,
    e.metadata,
    e.created_at
FROM entities e;
```

The `tool_runs`, `raw_output`, and `llm_calls` tables remain unchanged.

### 6.10 Example: How campuscloud.io Flows Through the Entity Graph

```
Session start: target = "campuscloud.io", mode = "bounty"

1. Root entity created:
   entities: {type: "domain", value: "campuscloud.io", parent: NULL}

2. Agent finds enrichment gap: domain needs passive_enum.
   Runs subscope -a → discovers 47 subdomains.
   entities: 47 new rows, each {type: "subdomain", parent: campuscloud.io}
   enrichments: {entity: campuscloud.io, technique: passive_enum, status: complete,
                 findings_count: 47}

3. Agent finds enrichment gap: 47 subdomains need dns_resolve.
   Batches them → runs dnsx on all 47.
   Entities updated with A records in metadata. 12 unique IPs created as
   children of their respective subdomains.
   enrichments: 47 rows {technique: dns_resolve, status: complete}

4. Agent finds gap: subdomains need web_probe.
   Batches → runs httpx on all 47.
   23 return live responses → 23 URL entities created as children.
   Metadata includes status codes, titles, tech stacks.
   api.example.com gets annotation: {annotation: "api_backend", priority: "high"}
   enrichments: 47 rows {technique: web_probe, status: complete}

5. Smart LLM evaluates: "api.campuscloud.io is high-value. Focus enrichment
   there. Skip CDN-hosted static.campuscloud.io."
   Plan: focus_entities = ["api.campuscloud.io", "admin.campuscloud.io"]
         depth = "targeted"

6. Agent finds gap: api.campuscloud.io URL needs crawl.
   Runs webscope -flow intense → 14 endpoints, 3 JS files, 1 secret found.
   Each becomes a child entity of the URL.
   enrichments: {entity: api.campuscloud.io URL, technique: crawl, complete}

7. Agent finds gap: 14 endpoints need vuln_scan.
   Batches → nuclei on all 14.
   2 vulnerabilities found → child entities with severity metadata.

8. Agent finds gap: api.campuscloud.io endpoints with parameters need xss_test.
   Runs kxss first (reflection check) → 3 parameters reflect.
   Runs dalfox on the 3 reflected parameters.

9. Meanwhile, admin.campuscloud.io returned 403. Agent notes this.
   Enrichment gap: needs fuzz (directory brute force behind the 403).
   Runs ffuf with common admin wordlist.

10. Smart LLM periodic review: "Found 2 high vulns on API, exposed secret in
    JS, admin panel behind 403 partially enumerated. Objective met for
    targeted depth. Suggest expanding to remaining subdomains at quick depth
    or stopping."
```

At every step, the agent is asking "what entity needs what enrichment?"
not "what entity type count is lowest?" The entity graph tracks exactly
what's been done and what hasn't. No steps get skipped because the
enrichment table is the source of truth.

### 6.11 New Tool Manifests Needed

From the Goose pipeline, these tools need Zoidberg manifests. Group by
what enrichment technique they serve:

```
Domain recon:     whoxyrm, certgraph, asnmap
DNS:              puredns, hakrevdns, prips
Web analysis:     webanalyze, cdncheck, gowitness
URL/crawl:        gospider, subjs, unfurl, qsreplace
Vuln testing:     kxss, dalfox, gf
Leak detection:   postleaks, gitleaks, gitgraber, github-endpoints.py
DAST:             dastardly (docker), zap (docker)
Auth:             authz0
```

Each manifest should declare:
- `entity_types`: what entity type this tool operates on
- `technique`: which enrichment technique it performs
- `batch_mode`: true/false
- `produces`: what child entity types it creates
- `requires_enrichment`: what techniques must be complete on the entity
  before this tool can run (technique gating)

Example:

```yaml
# tools/dalfox.yaml
name: dalfox
description: "XSS scanner — reflection detection and payload injection"
entity_types: [url, endpoint]
technique: xss_test
requires_enrichment: [crawl]  # Don't XSS test URLs that haven't been crawled
batch_mode: true
batch_input: "file"
max_batch_size: 50
produces: [vulnerability]
install: "go install github.com/hahwul/dalfox/v2@latest"
command: "dalfox file {input_file} --no-color --no-spinner --only-poc='g,v' --report-format json --report {output_file}"
timeout: 600
tags: [web, xss, vuln]

parsing:
  format: "json"
  extractors:
    vulnerabilities:
      enabled: true
      json_path: ".[]"
      entity_mappings:
        - field: ".url"
          entity_type: "vulnerability"
          metadata_fields: [".type", ".severity", ".payload", ".poc"]
```

---

## Change 7: Intelligence Layer Restructure — Spend Tokens Where They Matter

**Priority**: High — this determines whether the AI is adding real value or
just burning tokens on things parsers already handle.

**What**: Restructure the intelligence profiles from "tool output type"
categories to "analysis objective" categories, and create a clear separation
between mechanical parsing (no LLM, free) and AI analysis (smart LLM,
expensive but valuable). The goal: zero tokens on "should I run nmap next?"
and maximum tokens on "what does a pentester see in this web service data?"

### 7.1 The Token Spend Problem

The current intelligence layer has two sub-layers:
- **Layer 1 (output profiles)**: LLM reviews tool output looking for signals.
- **Layer 2 (discovery engine)**: LLM suggests pivots based on signals.

Both fire after every tool run. That means the LLM reviews nmap XML
(which is perfectly parseable by the structural extractors), dnsx JSON
(same), and subfinder output (same) — burning smart-tier tokens on data
that a regex handles better and faster.

Meanwhile, the profiles for web data (`web_crawl` and `http_response`)
are split by tool output format instead of by analytical objective, so
the LLM gets confused about what to look for when a tool like webscope
produces both types of data.

**Rule**: The LLM should only review data that structural parsers *cannot*
adequately handle. Structured, schema-defined output (nmap XML, dnsx JSON,
nuclei findings) gets parsed mechanically. Unstructured, context-dependent
output (HTTP headers across multiple hosts, JS source analysis, response
body patterns, crawl results requiring correlation) gets AI analysis.

### 7.2 Enrichment-Tier Classification

Add a classification to each enrichment technique that determines whether
AI analysis fires after it completes:

**File**: `config.yaml` — extend the enrichment_map from Change 6.3

```yaml
enrichment_map:
  domain:
    - technique: passive_enum
      ai_review: false          # Structured tool output, parser handles it.
      tools: [subscope, subfinder, amass]
    - technique: dns_brute
      ai_review: false          # Same — structured DNS results.
      tools: [subscope, shuffledns, puredns]
    - technique: whois
      ai_review: smart          # WHOIS output is semi-structured, LLM can
      tools: [whoxyrm]          # extract org relationships humans would miss.
    - technique: cert_graph
      ai_review: false
      tools: [certgraph]

  subdomain:
    - technique: dns_resolve
      ai_review: false          # dnsx JSON is fully parseable.
      tools: [dnsx]
    - technique: port_scan
      ai_review: false          # nmap XML is fully parseable.
      tools: [nmap, naabu]
    - technique: web_probe
      ai_review: smart          # THIS IS WHERE AI ADDS VALUE.
      tools: [httpx]            # Headers, status codes, tech detection —
                                # the LLM spots patterns across hosts that
                                # individual parsing misses.
    - technique: cdn_check
      ai_review: false          # Boolean result per host.
      tools: [cdncheck]
    - technique: tech_fingerprint
      ai_review: cheap          # Semi-structured, quick LLM pass to catch
      tools: [webanalyze]       # version-specific insights parsers miss.

  url:
    - technique: crawl
      ai_review: smart          # THIS IS THE HIGHEST-VALUE AI REVIEW.
      tools: [webscope, katana] # Crawl output is broad, unstructured, and
                                # full of signals that require pentester
                                # pattern recognition.
    - technique: js_analysis
      ai_review: smart          # JS analysis findings need context to assess.
      tools: [webscope, subjs]  # "Is this API key in a minified bundle real
                                # or a placeholder? Does this internal hostname
                                # correlate with anything we've seen?"
    - technique: vuln_scan
      ai_review: cheap          # Nuclei output is structured, but a quick
      tools: [nuclei]           # LLM pass can assess false positive likelihood
                                # and identify chaining opportunities.
    - technique: xss_test
      ai_review: smart          # XSS results need exploit chain analysis.
      tools: [kxss, dalfox]
    - technique: leak_check
      ai_review: smart          # Leaked secrets need validation and impact
      tools: [nuclei, gf]       # assessment — "is this key live? what does
                                # it grant access to?"
    - technique: fuzz
      ai_review: smart          # Fuzz results need content-length anomaly
      tools: [ffuf, gobuster]   # analysis and correlation with known paths.

  # ... etc for other entity types
```

The `ai_review` field values:
- `false` — No LLM review. Structural parsers handle everything. Zero tokens.
- `cheap` — Quick cheap-tier LLM pass. Used for semi-structured output where
  a fast model can catch things parsers miss, but deep analysis isn't needed.
  ~100-200 tokens per call.
- `smart` — Full smart-tier LLM analysis. Used for unstructured, context-rich
  output where pentester-level pattern recognition adds real value. ~500-1500
  tokens per call. This is where the budget should go.

### 7.3 Restructured Intelligence Profiles

Replace the current tool-output-type profiles with analysis-objective profiles.
These only fire when `ai_review` is `smart` or `cheap`.

**File**: `config.yaml` — replace the current `profiles` section

```yaml
intelligence:
  enabled: true
  min_output_bytes: 100

  # RESTRUCTURED: Profiles organized by analytical objective, not tool output type.
  # The agent selects profiles based on what the enrichment technique produced,
  # not which tool ran.
  profiles:

    # ─────────────────────────────────────────────────────────────────────
    # INFRASTRUCTURE ANALYSIS
    # Fires after: web_probe, tech_fingerprint, dns_resolve (if ai_review set)
    # Purpose: Understand what's deployed and how systems connect.
    # This informs WHAT to test next — not how to exploit it.
    # ─────────────────────────────────────────────────────────────────────
    infrastructure:
      guidance: |
        You are reviewing enrichment data for infrastructure intelligence.
        Your job: identify what technology is running, how services connect,
        and where the interesting boundaries between systems are.

        Focus on PATTERNS ACROSS ENTITIES, not individual data points.
        The structural parsers already extracted the individual values —
        you're looking for what they can't see: correlations, anomalies,
        and architectural insights.
      examples:
        - "Server header on api.* subdomains is nginx, but admin.* returns Apache — different backend infrastructure, possibly different security controls"
        - "Three subdomains CNAME to the same CloudFront distribution but one has a different origin — worth probing the odd one out"
        - "Port 8080 on 192.168.1.50 returns a Jenkins header but 443 returns a corporate proxy — Jenkins is behind the proxy, test direct 8080 access"
        - "Redirect chain: /app → /auth/saml → external-idp.com → /app/callback — SAML flow, check for relay state manipulation"
        - "dev.example.com and staging.example.com resolve to the same IP as prod but return different Server headers — shared hosting with different configs"
        - "All subdomains return X-Request-Id headers except payments.* — different infrastructure stack for payment processing"
      priorities:
        - "Dangling CNAME / subdomain takeover candidate — CRITICAL"
        - "Database port exposed without auth evidence — CRITICAL"
        - "Management interface (Jenkins, Grafana, phpMyAdmin) accessible — HIGH"
        - "Internal/dev/staging environment reachable from outside — HIGH"
        - "Different backend behind reverse proxy (path-based routing) — HIGH: may have different auth controls"
        - "Known vulnerable service version in banner — HIGH"

    # ─────────────────────────────────────────────────────────────────────
    # ATTACK SURFACE ANALYSIS
    # Fires after: crawl, js_analysis, fuzz
    # Purpose: Find testable inputs, interesting paths, exposed functionality.
    # This is the HIGHEST TOKEN VALUE analysis — web content is where
    # automation fails and AI pattern recognition shines.
    # ─────────────────────────────────────────────────────────────────────
    attack_surface:
      guidance: |
        You are a penetration tester reviewing web content discovery results.
        This is your most important analysis task. The structural parsers
        extracted URLs, endpoints, and parameters. YOUR job is to see what
        a human tester would see:

        1. CORRELATION: Connect findings across different sources.
           A JS file referencing /api/internal/users + a 403 on /api/internal
           = there's a gated API behind that 403, and the JS tells you the paths.

        2. ANOMALIES: Spot the thing that's different.
           If 50 endpoints return 200 but 3 return 500, those 3 are processing
           input differently — potential injection points.

        3. ATTACK CHAINS: Think in sequences, not individual findings.
           Open redirect + missing CSP = potential XSS via redirect chain.
           Exposed Swagger + API key in JS = full API access.

        4. DEPTH INDICATORS: Identify where to dig deeper.
           A /graphql endpoint with introspection enabled is worth 10x more
           analysis than a static marketing page.

        Do NOT list every URL. Focus on the 3-5 most significant patterns
        or findings that should change what the agent does next.
      examples:
        - "/api/v2/users returns 200, /api/v1/users returns 403 — version downgrade bypasses the new access control. Test v1 endpoints with v2 auth tokens"
        - "JavaScript bundle references internal-api.corp.example.com:8443 — not in our subdomain list, add as new entity and probe"
        - "Three JS files all import from /static/config.js which contains REACT_APP_API_KEY — extract and test against discovered API endpoints"
        - "Crawl found /admin/login returning 200 but /admin/dashboard returning 302→/admin/login — auth exists but the login page is reachable, test for default creds and brute force"
        - "GraphQL endpoint at /graphql with introspection enabled — full schema available, enumerate all mutations for auth bypass"
        - "File upload at /api/documents accepts POST with multipart — test for unrestricted upload, path traversal in filename, SSRF via URL parameter"
        - "Wayback shows /api/debug was accessible 6 months ago, currently 404 — try /api/v1/debug, /debug, /api/debug/ with trailing slash"
        - "Response to /search?q=test reflects the parameter in 3 places: title tag, body, and a hidden input — multiple XSS vectors, test each context"
      priorities:
        - "Source control exposure (.git/HEAD accessible) — CRITICAL: enables full source dump"
        - "Environment/config file accessible (.env, web.config) — CRITICAL: likely contains secrets"
        - "GraphQL with introspection + no auth — CRITICAL: full API surface exposed"
        - "Internal hostname/IP discovered in client-side code — HIGH: new attack surface"
        - "API version downgrade possible — HIGH: older versions may lack security controls"
        - "File upload endpoint — HIGH: test for RCE, path traversal"
        - "Admin panel login page accessible — HIGH: test default creds, brute force"
        - "Reflected parameter in multiple response contexts — HIGH: likely XSS"

    # ─────────────────────────────────────────────────────────────────────
    # SECURITY POSTURE ANALYSIS
    # Fires after: web_probe (as secondary analysis alongside infrastructure)
    # Purpose: Identify defensive gaps that guide WHERE testing will succeed.
    # ─────────────────────────────────────────────────────────────────────
    security_posture:
      guidance: |
        Analyze HTTP response data for defensive configuration gaps.
        These aren't exploitable on their own, but they indicate where
        security controls are weak and testing is more likely to succeed.
        Focus on findings that CHANGE TESTING STRATEGY, not checkbox items.
      examples:
        - "CORS Access-Control-Allow-Origin: * on /api/* endpoints — cross-origin requests accepted, test for auth token theft via malicious page"
        - "No rate limiting on /auth/login — brute force is viable"
        - "Session cookie missing SameSite attribute — CSRF may be possible"
        - "CSP header absent on pages with user input — XSS payloads won't be blocked"
        - "HSTS missing on login subdomain — SSL stripping possible on the auth flow"
        - "Verbose error pages with stack traces — framework version and code paths exposed"
        - "Different TLS configurations across subdomains — oldest config is the weakest link"
      priorities:
        - "Debug/verbose error mode enabled — HIGH"
        - "CORS wildcard on authenticated API — HIGH"
        - "No rate limiting on auth endpoint — HIGH"
        - "Missing CSP on input-accepting pages — MEDIUM (enables XSS)"
        - "Missing HSTS on auth pages — MEDIUM"

    # ─────────────────────────────────────────────────────────────────────
    # VULNERABILITY ASSESSMENT
    # Fires after: vuln_scan, xss_test, sqli_test, ssrf_test, auth_test
    # Purpose: Validate findings, assess real impact, identify chains.
    # ─────────────────────────────────────────────────────────────────────
    vulnerability:
      guidance: |
        Assess vulnerability scan results for real-world impact.
        Scanner output contains false positives and duplicate findings.
        Your job: determine what's actually exploitable, what chains
        together, and what the realistic impact is.

        For each significant finding, consider:
        - Is this confirmed or theoretical?
        - What's the blast radius? (one endpoint vs. systemic)
        - Does it chain with other findings to increase impact?
        - What would you need to prove exploitability?
      examples:
        - "Nuclei found CVE-2024-XXXX on /api — confirmed by response pattern. Same service version on 3 other endpoints means systemic, not isolated"
        - "Dalfox reports reflected XSS on /search?q= but the response has CSP with script-src 'self' — XSS is real but CSP blocks execution, need CSP bypass or alternative context"
        - "SQL injection on /products?id= confirmed by time-based detection — combine with the DB port (3306) being open to assess whether direct DB access is also possible"
        - "SSRF via /proxy?url= parameter — test against cloud metadata (169.254.169.254), internal services found during port scan"
        - "Auth bypass on /api/v1/* (from version downgrade finding) — test whether v1 auth tokens work on v2 endpoints too"
      priorities:
        - "Confirmed RCE — CRITICAL"
        - "Auth bypass confirmed — CRITICAL"
        - "SSRF with demonstrated internal access — CRITICAL"
        - "SQL injection confirmed — HIGH"
        - "Stored XSS — HIGH"
        - "Vulnerability chain (two mediums = one high) — assess combined impact"

    # ─────────────────────────────────────────────────────────────────────
    # SECRETS ANALYSIS
    # Fires after: js_analysis, leak_check, repo_scan
    # Purpose: Validate secrets, assess access scope, correlate with services.
    # ─────────────────────────────────────────────────────────────────────
    secrets:
      guidance: |
        Assess discovered secrets for real impact. Most exposed keys are
        either rotated, scoped to dev environments, or placeholder values.
        Your job: determine which ones are likely live and dangerous.

        For each secret, consider:
        - Is this a real key or a placeholder/example? (look at entropy,
          format, surrounding context)
        - Does it correlate with any discovered service? (AWS key +
          CloudFront CNAME = test S3 access)
        - Is it in current code or only in historical/archived sources?
        - What's the maximum access scope if the key is live?
      examples:
        - "AWS access key in main.js matches AKIA format with high entropy — likely real. Correlate with the CloudFront CNAME on cdn.example.com to test S3 bucket access"
        - "JWT_SECRET in .env.bak from wayback archive — may be rotated, but test against current JWT tokens on /api endpoints"
        - "Google Maps API key in page source — low impact, likely restricted to specific referrers. Don't waste time validating"
        - "Internal API base URL in config.js: https://internal-api.corp:8443 — not a secret per se, but a new target entity. Add to entity graph and probe"
        - "Three different API keys found across two JS files — test each against the /api/v1 endpoints discovered during crawl"
      priorities:
        - "Cloud provider credentials (AWS/GCP/Azure) — CRITICAL: test immediately"
        - "Database connection strings — CRITICAL"
        - "JWT signing secrets — CRITICAL: enables token forgery"
        - "Admin/service account tokens — HIGH"
        - "Third-party SaaS API keys — MEDIUM (depends on service)"
        - "Internal hostnames/IPs (not a secret, but a new attack vector) — HIGH"

    # ─────────────────────────────────────────────────────────────────────
    # SOURCE CODE ANALYSIS
    # Fires after: repo_scan, source analysis tools
    # Purpose: Assess code-level findings in context of the running application.
    # ─────────────────────────────────────────────────────────────────────
    source_analysis:
      guidance: |
        Assess source code findings for exploitability in the deployed app.
        Static analysis tools produce many findings — focus on what's
        reachable and exploitable given what we know about the running services.
      examples:
        - "Hardcoded DB password in config.py — cross-reference with the exposed MySQL on port 3306 found in port scan"
        - "SQL injection in /api/search handler (semgrep) — we found /api/search in the crawl, test it live"
        - "Vulnerable dependency: lodash < 4.17.21 in package.json — check if the prototype pollution is reachable from any discovered endpoint"
        - "Debug flag set to true in settings.py — explains the verbose error pages we saw during web probing"
      priorities:
        - "Hardcoded production secrets in current code — CRITICAL"
        - "CVE with public exploit in dependency — HIGH (if reachable)"
        - "RCE-class code pattern — HIGH (if endpoint is accessible)"
```

### 7.4 Profile Selection Logic

The agent selects which profile to use based on the enrichment technique
that just completed, not the tool that ran:

**File**: `internal/agent/intelligence.go` (new or modified)

```go
// profileForEnrichment maps enrichment techniques to intelligence profiles.
// Multiple techniques can map to the same profile. A technique can trigger
// multiple profiles (e.g., web_probe triggers both infrastructure and
// security_posture).
var profileMapping = map[string][]string{
    // Technique           → Profiles to run
    "web_probe":           {"infrastructure", "security_posture"},
    "crawl":               {"attack_surface"},
    "js_analysis":         {"attack_surface", "secrets"},
    "fuzz":                {"attack_surface"},
    "vuln_scan":           {"vulnerability"},
    "xss_test":            {"vulnerability"},
    "sqli_test":           {"vulnerability"},
    "ssrf_test":           {"vulnerability"},
    "auth_test":           {"vulnerability"},
    "leak_check":          {"secrets"},
    "repo_scan":           {"secrets", "source_analysis"},
    "tech_fingerprint":    {"infrastructure"},
    "whois":               {"infrastructure"},
    // These don't trigger AI review — structural parsers handle them:
    // "passive_enum", "dns_brute", "dns_resolve", "port_scan",
    // "cdn_check", "cert_graph", "screenshot"
}
```

### 7.5 Context-Rich AI Review Prompt

When the AI review fires, it should receive not just the current tool's
output, but the **full entity context** — everything known about this
entity from previous enrichments. This is what enables cross-correlation.

**File**: `prompts/intelligence_review.md` (new)

```markdown
## Entity Under Review

**Entity**: {{.Entity.Value}} ({{.Entity.EntityType}})
**Parent**: {{.Entity.ParentValue}} ({{.Entity.ParentType}})

### What We Know (from previous enrichments)
{{range .CompletedEnrichments}}
**{{.Technique}}** (via {{.Tool}}):
{{.Summary}}
{{end}}

### New Data (from {{.CurrentTechnique}} via {{.CurrentTool}})
{{.TruncatedOutput}}

### Related Entities
{{range .SiblingEntities}}
- {{.Value}} ({{.EntityType}}): {{.QuickSummary}}
{{end}}

---

{{.ProfileGuidance}}

### Your Analysis

Based on ALL context above (not just the new data), what does a
penetration tester see? Focus on:
1. Patterns that only become visible with this new data combined with
   what was already known.
2. New entities to add to the graph (internal hostnames, API endpoints,
   credentials found in output).
3. Specific next actions — not generic "investigate further" but concrete
   "test /api/v1/users with the Bearer token found in config.js."

Respond as JSON:
{
  "signals": [
    {
      "finding": "Description of what you found",
      "severity": "critical|high|medium|low|info",
      "evidence": "Specific data point(s) supporting this",
      "action": "Concrete next step for the agent",
      "new_entities": [
        {"type": "endpoint", "value": "/api/internal/users", "parent": "api.example.com"}
      ]
    }
  ],
  "focus_recommendation": "Should the agent go deeper on this entity, move to siblings, or is this entity fully explored?",
  "token_worthy": true/false  // Self-assessment: was this analysis worth the tokens?
}
```

The `token_worthy` field is a feedback signal. If the smart model
consistently says its own analysis wasn't worth the tokens for a
particular technique, that's a signal to downgrade that technique's
`ai_review` from `smart` to `cheap` or `false`.

### 7.6 Token Budget Allocation

With the `ai_review` tiers, you can predict and control token spend:

```yaml
intelligence:
  # Token budget per session for AI review.
  # Mechanical enrichments (ai_review: false) cost zero LLM tokens.
  # This budget covers only the smart + cheap review calls.
  token_budget:
    # Maximum smart-tier tokens per session for intelligence analysis.
    max_smart_tokens: 50000   # ~$0.50 at typical rates
    # Maximum cheap-tier tokens per session.
    max_cheap_tokens: 20000   # ~$0.02

    # If budget is exhausted, fall back to structural parsing only.
    # The agent keeps running tools but stops AI review.
    on_budget_exhausted: "parse_only"
```

For a typical bounty recon session with 50 subdomains, the token spend
distribution would roughly be:

```
Mechanical (0 tokens):
  - passive_enum: 50 subdomains parsed structurally
  - dns_resolve: 50 subdomains parsed structurally
  - port_scan: 12 IPs parsed structurally
  - cdn_check: 50 subdomains parsed structurally

Cheap tier (~5,000 tokens):
  - tech_fingerprint: 23 live hosts × ~200 tokens = ~4,600
  - vuln_scan: batch review of nuclei findings × ~400 tokens = ~400

Smart tier (~25,000 tokens):
  - web_probe: 23 live hosts reviewed for infrastructure + security
    posture = ~5,000 tokens (batched by similar characteristics)
  - crawl: 5 high-value targets × ~2,000 tokens = ~10,000
  - js_analysis: 3 targets with JS findings × ~2,000 = ~6,000
  - xss_test/leak_check: ~4,000 tokens total

Total: ~30,000 tokens (~$0.30-0.50)
vs. current: every tool run gets reviewed = ~100,000+ tokens (~$1-2)
```

That's a 3-5x reduction in token spend while putting ALL the savings
into the analysis that actually matters.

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

### Phase F: Entity Graph & Enrichment Tracking (Changes 6.1–6.11)

**Estimated effort**: 3–4 sessions — this is the biggest structural change.

This is the shift from "flat findings + file-based pipeline" to "entity
graph with enrichment state tracking." It changes how the agent thinks
about its work. Do this after Phases 0–C are working so you have a
stable foundation.

1. Design and implement the `entities` and `enrichments` tables (6.1).
   Add the `findings_compat` view for backward compatibility (6.9).
2. Create the `enrichment_map` in config.yaml (6.3). Start with just
   the entity types and techniques your current tool manifests cover.
   Add the Goose pipeline tools incrementally.
3. Implement `FindEnrichmentGaps()` in decider.go (6.4). This replaces
   the current `identifyGap()` as the primary decision driver.
4. Implement `BatchEnrichmentGaps()` (6.7) so tools that accept lists
   don't get called per-entity.
5. Modify the tool selection prompt to be entity+technique specific (6.5).
6. Modify the plan generation prompt to use enrichment strategy
   language (6.8).
7. Add entity graph WebSocket events (6.6).
8. Write tool manifests for the ~20 missing tools from the Goose
   pipeline (6.11). Don't try to do all at once — start with the
   highest-impact ones:
   - Tier 1: cdncheck, webanalyze, kxss, dalfox, gf (web testing flow)
   - Tier 2: certgraph, asnmap, hakrevdns, puredns (recon flow)
   - Tier 3: postleaks, gitleaks, authz0, gospider (specialized)
   - Tier 4: dastardly, zap (docker-based DAST)
9. Update parsers to create entity children with parent_id relationships
   instead of flat findings rows.

**Test**: Run `zoidberg --target example.com --mode bounty` and verify:
- Entities are created with parent-child relationships (subdomain → URL → endpoint).
- Enrichments table tracks what techniques have been run on each entity.
- The agent asks "what entity needs enrichment?" not "what entity type count is lowest?"
- A newly discovered subdomain gets dns_resolve → web_probe → crawl in order,
  not random gap-chasing.
- Batch mode works: httpx probes 47 subdomains in one call, not 47 calls.
- The smart LLM can say "focus on api.* entities" and only those get deep enrichment.

### Phase G: Intelligence Layer Restructure (Changes 7.1–7.6)

**Estimated effort**: 2 sessions — do this alongside or immediately after Phase F.

Phase F gives you the entity graph. Phase G tells the AI *when* and *how*
to analyze what's in it. These are tightly coupled.

1. Add `ai_review` field to enrichment_map techniques in config.yaml (7.2).
   Start conservative: only `web_probe`, `crawl`, `js_analysis`, and
   `xss_test` get `smart`. Everything else gets `false` or `cheap`.
2. Replace the current `profiles` section with the objective-based profiles
   (7.3). Delete `web_crawl` and `http_response`. Add `infrastructure`,
   `attack_surface`, `security_posture`, `vulnerability`, `secrets`.
3. Implement `profileMapping` in intelligence.go (7.4) — maps enrichment
   techniques to which profiles fire.
4. Create `prompts/intelligence_review.md` with the context-rich review
   prompt (7.5). This is the prompt that gets the full entity context,
   not just the current tool's output.
5. Add `token_budget` section to config.yaml (7.6).
6. Wire the `ai_review` gating into the post-enrichment flow — if
   `ai_review: false`, skip LLM review entirely for that enrichment.

**Test**: Run a session and compare token usage before/after:
- Verify zero LLM tokens spent on dns_resolve, port_scan, passive_enum.
- Verify smart-tier tokens are concentrated on crawl and js_analysis.
- Check that `attack_surface` profile fires after webscope completes
  and produces actionable signals (not just restating what parsers found).
- Check the `token_worthy` self-assessment — if the LLM says its own
  analysis wasn't worth it for a technique, consider downgrading that
  technique's `ai_review` tier.
- Confirm total session token spend is 3-5x lower than before with
  the same or better signal quality.

---

## Files Changed Summary

| File | Change Type | Change |
|------|-------------|--------|
| `internal/tools/validator.go` | **NEW** | ClassifyTarget(), ValidateToolInput(), entity type system |
| `internal/agent/planner.go` | **NEW** | Plan struct, generatePlan(), revisePlan(), nextPlanStep() |
| `internal/agent/reflection.go` | **NEW** | ReflectionResult struct, reflect() |
| `internal/agent/guardrails.go` | **NEW** | Scope struct, CheckTarget(), CheckDecision() |
| `internal/store/entities.go` | **NEW** | Entity graph schema, CreateEntity(), FindEnrichmentGaps(), BatchGaps() |
| `internal/agent/intelligence.go` | **NEW** | Profile selection, ai_review gating, token budget tracking |
| `internal/llm/openai.go` | **MODIFY** | Log actual model selected by Azure model-router |
| `internal/llm/structured.go` | **MODIFY** | Validator callback support in CompleteStructured() |
| `internal/agent/agent.go` | **MODIFY** | Entity-centric loop, input validation, reflection, guardrails |
| `internal/agent/decider.go` | **MODIFY** | FindEnrichmentGaps() replaces identifyGap() |
| `internal/agent/context.go` | **MODIFY** | Entity context, bad decision feedback, enrichment state |
| `internal/store/store.go` | **MODIFY** | Plans, bad_decisions, actual_model, enrichments tables |
| `internal/tools/runner.go` | **MODIFY** | Batch mode, entity-targeted execution |
| `internal/tools/parser.go` | **MODIFY** | Create child entities with parent_id relationships |
| `prompts/plan.md` | **NEW** | Enrichment strategy prompt |
| `prompts/plan_revise.md` | **NEW** | Plan revision prompt |
| `prompts/tool_select_planned.md` | **NEW** | Entity+technique specific tool selection |
| `prompts/reflection.md` | **NEW** | Post-tool reflection prompt |
| `prompts/intelligence_review.md` | **NEW** | Context-rich entity analysis prompt |
| `tools/subscope.yaml` | **MODIFY** | Entity-aware extractors, target annotations |
| `tools/webscope.yaml` | **MODIFY** | Entity-aware extractors |
| `tools/*.yaml` (new manifests) | **NEW** | ~20 new tool manifests from Goose pipeline |
| `config.yaml` | **MODIFY** | Cheap tier, planning, reflection, scope, enrichment_map, restructured profiles, token_budget |

**New files**: 9+ Go, 5 prompt templates, ~20 tool manifests
**Modified files**: 12

---

## What This Does NOT Change

- **subscope** and **webscope** remain untouched. They're good tools — the
  intelligence improvements are all in Zoidberg's orchestration layer.
- **The tool manifest format** gains new optional fields (`ai_review`,
  `batch_mode`, `entity_types`, `technique`, `requires_enrichment`) but
  existing manifests without these fields continue to work.
- **The WebUI** gets new event types but no structural changes to the frontend.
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

**Entity graph is a significant schema migration.** The shift from flat
findings to the entity graph (Change 6) touches the store, parsers, agent
loop, and context builder. The `findings_compat` view provides backward
compatibility, but existing sessions won't migrate automatically. New sessions
use the entity graph; old session data stays in the flat table. Don't attempt
this change until Phases 0–C are stable.

**Enrichment map maintenance.** The enrichment_map in config.yaml defines what
techniques apply to what entity types. As you add new tools and techniques,
this map needs to stay current. If a technique isn't listed, the agent will
never suggest it. Treat it like a living document alongside the tool manifests.

**Batch mode efficiency vs. granularity tradeoff.** Batching 50 subdomains
into one nmap call is efficient, but you lose per-entity enrichment tracking
granularity. If nmap fails on one host in the batch, the enrichment record
covers all 50. The parser should handle partial results — mark successful
entities as enriched and failed ones as needing retry.
