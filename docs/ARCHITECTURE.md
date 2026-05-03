# Zoidberg — Architecture Document

**Autonomous tool-chaining agent with multimodel routing and context compression**

> A Go binary that runs CLI tools, parses their output, stores compressed findings, and uses LLMs to decide what to run next. Domain-agnostic at its core — the tools could be security scanners, CI/CD utilities, or code analysis. The intelligence is in the loop, not the payload.

---

## 1. Design philosophy

Three principles drive every decision:

**Context is the bottleneck, not compute.** 99% of tokens in agent sessions are accumulated input (AgentDiet, 2025). Raw tool output — nmap XML, katana crawl dumps, nuclei scan results — will overflow any context window within a few iterations. The agent never sends raw output to an LLM. Structural parsers compress first. Findings summaries build minimal prompts. Full raw output is stored in SQLite for reference but never enters context.

**The agent decides, the config guides.** No hardcoded pipelines. No rigid phase definitions. The agent observes what it has found, identifies what's missing, picks the next tool, and runs it. Guidance comes from tunable YAML manifests and prompt templates on disk — not from Go code. You adjust behavior by editing config, not recompiling.

**Cheap models do mechanical work, smart models do reasoning.** Tool selection is a structured decision with a small option space — a cheap model handles it. Security analysis, creative pivots, and "are we done?" evaluation require reasoning — a smart model handles those. The router enforces this split automatically.

---

## 2. High-level architecture

The system has two operating modes, selected by configuration. Both share the same intelligence pipeline.

**Sequential mode** (default — `subagent.enabled: false`):

```
┌──────────────────────────────────────────────────────────────────────┐
│                          Agent loop                                  │
│                                                                      │
│  ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌─────────┐          │
│  │   Gap     │──▶│  Cheap   │──▶│   Tool   │──▶│ Parser  │          │
│  │ heuristic │   │  LLM     │   │  runner  │   │ engine  │          │
│  │           │   │ (select) │   │(subprocess)  │(extract)│          │
│  └──────────┘   └──────────┘   └──────────┘   └────┬────┘          │
│       ▲                                              │               │
│       │    ┌────────────────── Intelligence ──────────┤               │
│       │    │                                         │               │
│       │    │  ┌───────────┐   ┌──────────────┐       │               │
│       │    │  │  Layer 1  │──▶│   Layer 2    │       │               │
│       │    │  │  Signal   │   │  Discovery   │       │               │
│       │    │  │ Analysis  │   │   Engine     │       │               │
│       │    │  │ (parse)   │   │  (smart)     │       │               │
│       │    │  └───────────┘   └──────┬───────┘       │               │
│       │    │                         │               │               │
│       │    │                  ┌──────▼───────┐       │               │
│       │    │                  │ Action Queue │       │               │
│       │    │                  │ (objectives) │       │               │
│       │    │                  └──────┬───────┘       │               │
│       │    │                         │               │               │
│       │    └─────────────────────────┼───────────────┘               │
│       │                              │                               │
│       │         ┌──────────┐         │                               │
│       │         │  Smart   │◀── every N iterations                   │
│       │         │  LLM     │    or on stagnation                     │
│       │         │(analyze) │                                         │
│       │         └────┬─────┘                                         │
│       │              │ done? ──▶ stop                                 │
│       │              │                                               │
│       │         ┌────▼─────┐                                         │
│       └─────────│ Context  │◀────────────────────────────────────────┘
│                 │ builder  │                                          │
│                 └────┬─────┘                                          │
│                      │                                                │
│                 ┌────▼─────┐                                          │
│                 │  SQLite  │  (findings, raw output, runs)            │
│                 └──────────┘                                          │
└──────────────────────────────────────────────────────────────────────┘
          ▲                              ▲
     ┌────┴─────┐                   ┌────┴─────┐
     │  Tool    │                   │  Prompt  │
     │ manifests│                   │ templates│
     │  (YAML)  │                   │   (MD)   │
     └──────────┘                   └──────────┘
```

**Parallel mode** (`subagent.enabled: true`):

```
┌──────────────────────────────────────────────────────────────────────┐
│                         Coordinator                                  │
│                                                                      │
│  ┌────────────────────────────────────────┐  ┌──────────────┐        │
│  │           Main Agent                   │  │ Task Registry │        │
│  │  (same loop as sequential mode above)  │  │ (CRUD + state)│        │
│  │  + L1 signal analysis                  │  └──────┬───────┘        │
│  │  + L2 discovery engine                 │         │                │
│  └──────────────────┬─────────────────────┘         │                │
│                     │                               │                │
│              findReactiveGaps()                      │                │
│                     │                               │                │
│       ┌─────────────┼──────────────┐                │                │
│       ▼             ▼              ▼                │                │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐           │                │
│  │ SubAgent │ │ SubAgent │ │ SubAgent │           │                │
│  │ (scoped  │ │ (scoped  │ │ (scoped  │           │                │
│  │  tools,  │ │  tools,  │ │  tools,  │           │                │
│  │  own mem)│ │  own mem)│ │  own mem)│           │                │
│  └────┬─────┘ └────┬─────┘ └────┬─────┘           │                │
│       │             │            │                  │                │
│       └─────────────┼────────────┘                  │                │
│              Findings Bus                           │                │
│                     │                               │                │
│              monitorFindings()                       │                │
│                     │                               │                │
│                ┌────▼─────┐                         │                │
│                │  SQLite  │◀────────────────────────┘                │
│                │ (shared) │                                          │
│                └──────────┘                                          │
└──────────────────────────────────────────────────────────────────────┘
```

**Runner interface:** Both `Agent` (sequential) and `Coordinator` (parallel) implement the `Runner` interface (`Run()` + `EventsChan()`). The `NewRunner()` factory selects based on config. All consumers — `main.go`, `gateway.go`, `webui` — program against `Runner` and are unaware of which mode is active.

### How one iteration works (sequential mode)

1. **Action queue check**: If the action queue has a pending objective from a prior discovery, it takes priority over the gap heuristic. Two paths: *direct pivot* (valid `ToolHint` — skip LLM entirely) or *objective pivot* (inject objective as priority directive into the LLM tool-select prompt).
2. **Gap heuristic** (if no queued action): Examines findings in SQLite. Identifies the entity type with the biggest gap (e.g., "have 47 domains but 0 port scans"). Provides a hint to the LLM.
3. **Cheap LLM** receives: gap hint (or objective directive), entity counts, tool index, last tool's compressed output. Returns a `ToolDecision` struct. ~200 tokens in, ~50 tokens out.
4. **Tool runner** loads the YAML manifest, constructs the command, executes via subprocess with timeout.
5. **Parser engine** runs YAML-defined extractors against raw output. Produces structured findings.
6. **Layer 1 — Signal analysis** (parse-tier LLM): Classifies the tool output by type (port_scan, web_crawl, etc.), then uses the output-type profile to detect signals — unexpected discoveries that the parser's YAML extractors weren't designed to find. Cheap, runs every iteration.
7. **Layer 2 — Discovery engine** (smart-tier LLM, conditional): If Layer 1 found critical/high signals, the discovery engine evaluates them against the current objective and suggests *objective-focused* pivots ("dump exposed source code", not "run git-dumper"). Suggestions are pushed to the action queue with priority ordering.
8. **Findings** are stored in SQLite. Signals are converted to `store.Finding` entries with freeform `EntityType`.
9. **Context builder** assembles the next iteration's prompt from SQLite. Only counts + notable items + last tool summary.
10. **Smart LLM** fires every N iterations or on stagnation. Authority on termination.

### How parallel mode extends this

After each main agent iteration, the coordinator calls `findReactiveGaps()` — comparing signal-derived entity types against the set of entity types covered by existing gap chains. Entity types that signals introduced but no chain covers represent *reactive gaps*. For each gap, `spawnSubAgent()` creates a goroutine with scoped tools, its own `AgentMemory`, and a budget (max iterations, max cost). Sub-agents report findings back via a channel (`FindingEvent`). The coordinator's `monitorFindings()` goroutine saves them to the shared SQLite store.

---

## 3. Component specifications

### 3.1 LLM client layer (`internal/llm/`)

Custom LiteLLM equivalent. Two provider adapters, one router, one structured output handler.

**Provider adapters:**

| Adapter | Covers | API format |
|---------|--------|------------|
| `openai.go` | OpenAI, OpenRouter, Ollama, LM Studio, Groq, DeepSeek | OpenAI chat completions (`/v1/chat/completions`) |
| `anthropic.go` | Anthropic Claude models | Anthropic messages API (`/v1/messages`) |

The OpenAI-compatible adapter handles ~80% of providers since they all speak the same format. Each adapter implements a shared interface:

```go
type LLMClient interface {
    Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error)
    SupportsToolUse() bool
    Name() string
}

type CompletionRequest struct {
    Model       string
    Messages    []Message
    MaxTokens   int
    Temperature float64
    Tools       []ToolDef    // for function calling
    JSONSchema  *Schema      // for JSON mode fallback
}

type CompletionResponse struct {
    Content    string
    ToolCalls  []ToolCall
    Usage      Usage        // prompt tokens, completion tokens, cost
    Model      string
    FinishReason string
}
```

**Tier router (`client.go`):**

Configuration maps tiers to providers + models:

```yaml
# config.yaml
llm:
  providers:
    openai:
      api_key: "${OPENAI_API_KEY}"
      base_url: "https://api.openai.com/v1"
    anthropic:
      api_key: "${ANTHROPIC_API_KEY}"
    ollama:
      base_url: "http://localhost:11434/v1"

  tiers:
    cheap:
      provider: openai
      model: gpt-4o-mini
      max_tokens: 1024
      temperature: 0.3
    smart:
      provider: anthropic
      model: claude-sonnet-4-20250514
      max_tokens: 4096
      temperature: 0.7
    parse:
      provider: openai
      model: gpt-4o-mini
      max_tokens: 512
      temperature: 0.1

  fallbacks:
    - from: openai
      to: anthropic
  
  cost_tracking: true
```

The router exposes `Cheap()`, `Smart()`, and `Parse()` methods that return the appropriate client. Fallback chains handle provider failures. Cost tracking accumulates per-session token usage and estimated cost.

**Structured output (`structured.go`):**

Two strategies, selected per-provider based on capability:

| Strategy | When used | How it works |
|----------|-----------|--------------|
| Function calling | Provider declares `supports_tool_use: true` | Define tools with JSON schema. LLM returns tool call with validated args. Parse into Go struct. |
| JSON schema fallback | Local models, providers without function calling | Inject JSON schema into system prompt. Parse response as JSON. Validate against schema. Retry up to 3x on failure. |

```go
// Usage from agent code — strategy is transparent
func CompleteStructured[T any](ctx context.Context, router *Router, tier string, messages []Message) (T, error)
```

The generic function handles schema generation from the Go struct type, strategy selection, parsing, validation, and retry. The caller never knows which strategy was used.

### 3.2 Tool system (`internal/tools/`)

**Tool registry (`registry.go`):**

Discovers and loads tool manifests from the `tools/` directory. Lazy-loaded — a manifest is only parsed when the agent needs that tool. The registry provides:

- `ListTools() []ToolSummary` — names + one-line descriptions + entity types produced. This is what enters LLM context for tool selection. Lightweight, always available.
- `GetTool(name string) *ToolManifest` — full manifest including command template, extractors, install command. Loaded on demand.
- `ToolsForGap(entityType string) []ToolSummary` — filters to tools that produce the requested entity type. Reduces the option space for the cheap LLM.
- **Compound tool preference**: When a compound tool (subscope, webscope) is installed and its manifest has a `replaces` field, the registry deprioritizes the individual tools it replaces in `ToolsForGap()` results. The compound tool appears first; replaced tools appear only if the compound tool is unavailable. This prevents the LLM from choosing subfinder when subscope covers the same gap more efficiently.

**Tool manifest format (YAML):**

```yaml
# tools/katana.yaml
name: katana
description: "Web crawler — discovers endpoints, JS files, forms, headers"
install: "go install github.com/projectdiscovery/katana/cmd/katana@latest"
command: "katana -u {target} -d {depth:3} -jc -json -silent"
timeout: 300  # seconds

# What this tool needs as input and what it produces
requires:
  - domain    # needs at least one domain or URL to crawl
  - endpoint  # or an existing endpoint to start from
produces:
  - endpoint
  - technology
  - javascript_source
  - hidden_field
  - header_pattern

# Tags for categorization (not used by agent logic, useful for filtering)
tags: [web, crawl, recon]

# Parsing configuration
parsing:
  # Pass 1: Structural extractors (no LLM, fast, free)
  extractors:
    endpoints:
      enabled: true
      # JSON field to extract (katana -json outputs structured data)
      json_path: ".request.endpoint"
      deduplicate: true
      normalize: "strip_param_values"  # /search?q=foo → /search?q=

    response_headers:
      enabled: true
      json_path: ".response.headers"
      interesting:
        - "x-powered-by"
        - "server"
        - "x-forwarded-*"
        - "x-backend-*"
        - "x-amz-*"
        - "cf-*"
        - "x-debug-*"
        - "x-request-id"
      detect_routing_splits: true

    javascript:
      enabled: true
      json_path: ".response.body"
      extract_js_urls: true
      inline_patterns:
        - "api[._/]"
        - "token"
        - "secret"
        - "password"
        - "admin"
        - "/v[0-9]+/"
        - "amazonaws.com"
        - "firebase"

    forms:
      enabled: true
      json_path: ".response.body"
      hidden_fields: true
      actions_as_endpoints: true

    custom:
      - name: "internal_ips"
        pattern: '(\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|\b172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b|\b192\.168\.\d{1,3}\.\d{1,3}\b)'
        entity_type: "ip"
        
      - name: "email_addresses"
        pattern: '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
        entity_type: "email"

  # Pass 2: Smart LLM reviews truncated raw output (optional)
  llm_review:
    enabled: true
    trigger: "always"           # always | on_new_entity_types | on_anomaly
    sample_strategy: "head_tail"  # head_tail | random | full
    sample_size: 2000           # chars of raw output sent to smart model
    prompt: |
      Review this katana output sample for anything structural parsers
      might miss: unusual headers indicating backend routing, error 
      messages revealing frameworks, authentication patterns, 
      information disclosure, interesting JS variable names.
      Report only genuinely novel findings not already captured.
```

**Extractor types implemented in Go (`parser.go`):**

| Extractor type | What it does | Configured via |
|----------------|-------------|----------------|
| `json_path` | Extract field from JSON-line output | JSON path string |
| `regex` | Match pattern against raw text, capture groups | Regex pattern + entity type |
| `deduplicate` | Remove duplicate values | Boolean toggle |
| `normalize` | Transform values (strip params, lowercase, etc.) | Normalizer name |
| `header_filter` | Keep only interesting HTTP headers | Whitelist with glob support |
| `routing_split` | Detect same URL returning different server headers | Boolean toggle |
| `js_url_extract` | Pull JS file URLs from HTML | Boolean toggle |
| `inline_pattern` | Search for patterns inside response bodies | Pattern list |
| `form_extract` | Parse HTML forms for hidden fields + actions | Boolean toggle |

Each extractor type is a Go function. The YAML manifest declares *which* extractors to run and *how* to configure them. New extractor types require Go code. New extraction rules for existing types require only YAML edits.

**Tool runner (`runner.go`):**

Executes tools as subprocesses:

```go
type RunResult struct {
    Tool     string
    Command  string        // actual command executed
    Stdout   []byte
    Stderr   []byte
    ExitCode int
    Duration time.Duration
    Error    error
}
```

Features:
- Timeout enforcement via `context.WithTimeout`
- Template variable substitution (`{target}`, `{depth:3}` with defaults)
- Stdin piping (for tools that accept input from previous tool's output)
- Environment variable passthrough for API keys tools might need
- Install check — if tool binary not in PATH, run install command from manifest, then retry
- Concurrent execution via goroutines when the agent identifies independent tools (e.g., nmap and httpx can run in parallel on the same target list)

### 3.3 Agent loop (`internal/agent/`)

**Core loop (`agent.go`):**

```go
type Agent struct {
    router   *llm.Router
    registry *tools.Registry
    parser   *tools.ParserEngine
    store    *store.Store
    ctx      *AgentContext
    config   *config.Config
    events   chan Event       // WebSocket event stream for UI
}

type Session struct {
    ID         string
    Target     string
    Mode       string       // bounty | ctf | pentest | recon | code_review
    Objective  string       // user's original instruction
    StartedAt  time.Time
    Status     string       // running | paused | done | failed
    Iteration  int
    TotalCost  float64
    TotalTokens int
}

func (a *Agent) Run(ctx context.Context, session *Session) error {
    for {
        // 1. Build context from findings
        agentCtx := a.buildContext(session)

        // 2. Gap heuristic identifies missing entity type
        gap := a.identifyGap(agentCtx)

        // 3. Check done conditions
        if a.shouldEvaluateDone(session, gap) {
            done, reason := a.evaluateDone(agentCtx, session)
            if done {
                a.emit(EventDone{Reason: reason})
                return nil
            }
        }

        // 4. Cheap LLM picks tool + args
        decision, err := a.selectTool(agentCtx, gap)
        // ... handle error, emit event

        // 5. Run tool
        result, err := a.runner.Execute(ctx, decision.Tool, decision.Args)
        // ... handle error, emit event

        // 6. Parse + compress output
        findings := a.parser.Extract(decision.Tool, result)
        // ... store findings, emit event

        // 7. Optional: smart LLM raw review
        if a.shouldReviewRaw(decision.Tool) {
            extras := a.reviewRaw(result, decision.Tool)
            findings = append(findings, extras...)
        }

        // 8. Store everything
        a.store.SaveFindings(session.ID, findings)
        a.store.SaveRawOutput(session.ID, decision.Tool, result)
        a.store.IncrementIteration(session.ID)
        
        session.Iteration++
    }
}
```

**Gap heuristic (`decider.go`):**

The heuristic examines entity counts in SQLite and the target type to determine what's missing:

```go
type GapAnalysis struct {
    GapType      string   // entity type with biggest gap: "ports", "endpoints", etc.
    Reason       string   // "have 47 domains but 0 port scans"
    Available    []string // tool names that produce this entity type
    EntityCounts map[string]int // current counts per entity type
}
```

Logic:
- **Domain target** (e.g., example.com): prioritize domains → IPs → ports → services → endpoints → technologies → vulnerabilities
- **IP/CIDR target** (e.g., 192.168.0.0/24): skip domain discovery, start with hosts → ports → services
- **URL target** (e.g., https://overthewire.org/...): start with endpoint enumeration, source analysis
- **Repo target** (e.g., github.com/org/repo): skip all network tools, start with source files → dependencies → vulnerability patterns
- Priority weighting is configurable, not hardcoded. The above represents defaults.

Target type detection is simple pattern matching: CIDR notation → IP mode, starts with http → URL mode, contains github/gitlab → repo mode, otherwise → domain mode.

**Tool selection prompt (cheap LLM):**

The cheap LLM receives a minimal prompt assembled by the context builder:

```
Target: example.com
Mode: bounty
Objective: find vulnerabilities on related endpoints

Current findings:
- domains: 47 (subfinder)
- ips: 12 (dnsx)  
- live_endpoints: 0
- ports: 0
- technologies: 0
- vulnerabilities: 0

Gap: live_endpoints — have domains and IPs but haven't probed for live web services

Available tools for this gap:
- httpx: HTTP probe, detects live hosts, status codes, technologies
- nmap: Port scanner with service detection (also covers ports gap)

Last tool run: dnsx found 12 unique IPs from 47 domains

Select the next tool and arguments. Respond as JSON:
{"tool": "...", "args": [...], "reason": "..."}
```

Total context: ~150-200 tokens. The cheap model's job is mechanical — pick from a small set of options and construct reasonable arguments.

**Smart LLM analysis prompt (`prompts/analysis.md`):**

Fires every N iterations or on stagnation. Receives a richer context:

```
Target: example.com
Mode: bounty
Objective: find vulnerabilities on related endpoints
Iteration: 12 of 30

Findings summary:
- 47 domains discovered (subfinder)
- 12 unique IPs (dnsx)
- 23 live web endpoints (httpx) — notable: admin.example.com returns 403, api.example.com has swagger
- 156 open ports across 12 hosts (nmap) — notable: 3 hosts run Apache 2.4.29 (outdated)
- 14 technologies detected (httpx headers) — PHP 7.2, Laravel, nginx, CloudFlare on some hosts
- 2 medium-severity findings (nuclei) — exposed .env on staging, directory listing on docs subdomain

Tools executed: subfinder, dnsx, httpx, nmap, nuclei, katana
Stagnation: last 2 tools found 0 new entities

Evaluate:
1. Is the objective met? Should we stop?
2. Are there unexplored attack surfaces worth pursuing?
3. Should we pivot to a different approach?

Respond as JSON:
{"done": bool, "reason": "...", "next_suggestion": "..." or null}
```

**Done conditions (`decider.go`):**

Two conditions, smart model is the authority:

| Condition | Trigger | What happens |
|-----------|---------|--------------|
| Stagnation | No new findings for N iterations (default: 3) | Triggers an early smart model evaluation, even if the periodic interval hasn't been reached |
| Periodic evaluation | Every M iterations (default: 5) | Smart model reviews all findings and decides continue/pivot/done |

The smart model can:
- **Override stagnation**: "No new findings from recent tools, but we haven't tried directory fuzzing on the admin panel. Keep going."
- **Stop before stagnation**: "We have enough findings to meet the bounty recon objective even though tools are still finding things."
- **Suggest a pivot**: "The web surface is well-mapped. Switch to looking at the API endpoints in depth."

### 3.4 Intelligence layers (`internal/agent/intelligence.go`, `discovery.go`)

The original agent loop has a fundamental intelligence gap: the parser only extracts what YAML manifests define (domains, IPs, endpoints), so novel discoveries — `.git/HEAD` in a crawl, exposed MySQL in a port scan, debug headers — become generic entities invisible to the gap heuristic. Layer 1 and Layer 2 close this gap.

**Layer 1 — Output-type signal analysis (`intelligence.go`)**

Runs after every `parser.Extract()` call. Cheap (parse-tier LLM). Three steps:

1. **Output type classification**: `getOutputType()` maps the tool's manifest tags/produces to one of 8 output types: `port_scan`, `web_crawl`, `http_response`, `web_screenshot`, `dns_resolve`, `vuln_scan`, `source_analysis`, `fuzz`. Priority-ordered rules in `outputTypeRules` — first match wins.

2. **Profile lookup**: `getOutputProfile()` returns the matching `OutputTypeProfile` from `config.yaml`. Each profile contains `signal_examples` (what to look for), `noise_examples` (what to ignore), `priority_entities` (entity types that matter most), and `min_output_bytes` (skip tiny outputs).

3. **LLM signal extraction**: `analyzeOutputSignals()` sends a truncated raw output sample plus the profile's examples to the parse-tier LLM. The LLM returns `[]Signal` — each with `Type`, `Value`, `Severity` (critical/high/medium/low), `EntityType`, and `Context`. No hardcoded regexes — the LLM generalizes from profile examples.

Signals are converted to `store.Finding` entries via `signalsToFindings()` and stored alongside parser-extracted findings. This means novel entity types (e.g., `exposed_database`, `git_repository`, `debug_endpoint`) enter SQLite and become visible to the gap heuristic on the next iteration.

**Layer 2 — Discovery engine (`discovery.go`)**

Runs conditionally — only when Layer 1 detects critical or high-severity signals. Smart-tier LLM.

`evaluateDiscovery()` receives the signals, current session state (entity counts, objective, mode, tools run), and available tool descriptions. It returns `[]ActionSuggestion` — each with:

- `Objective` (always set): What to achieve, e.g., "dump exposed source code via .git directory"
- `ToolHint` (optional): Specific tool name when the mapping is obvious, e.g., "git-dumper"
- `Priority`: 1 (critical) through 5 (low)
- `Reason`: Why this action matters

Suggestions are pushed to `ActionQueue` — a thread-safe priority queue (lower number = higher priority). On the next iteration, `selectTool()` in `agent.go` checks the queue before the gap heuristic:

1. **Direct pivot** — when `ToolHint` is set and the tool exists in the registry, skip the LLM entirely. Direct token savings.
2. **Objective pivot** — when no tool hint, inject the objective as a priority directive into the LLM tool-select prompt via `FormatToolSelectWithObjective()`.

This two-path design means obvious pivots (`.git/HEAD` found → run git-dumper) are instant, while ambiguous pivots still use LLM reasoning.

**Layer 3 — Reactive parallelism (coordinator, see 3.5)**

Demand-driven sub-agent spawning based on reactive gaps. Built on top of L1/L2.

**All intelligence prompts are in `config.yaml`**, compiled-in defaults in `config.go`. Tunable without recompiling.

```go
// Signal detected by Layer 1
type Signal struct {
    Type       string  `json:"type"`        // e.g., "exposed_git", "open_database"
    Value      string  `json:"value"`       // e.g., "/.git/HEAD returns 200"
    Severity   string  `json:"severity"`    // critical, high, medium, low
    EntityType string  `json:"entity_type"` // freeform — becomes store.Finding.EntityType
    Context    string  `json:"context"`     // why this matters
}

// Action suggested by Layer 2
type ActionSuggestion struct {
    Objective string `json:"objective"`  // what to achieve
    ToolHint  string `json:"tool_hint"`  // optional — skip LLM if valid
    Priority  int    `json:"priority"`   // 1=critical, 5=low
    Reason    string `json:"reason"`     // why
}
```

### 3.5 Coordinator and sub-agents (`internal/agent/coordinator.go`, `subagent.go`, `task_registry.go`)

When `subagent.enabled: true`, `NewRunner()` creates a `Coordinator` instead of a plain `Agent`. The coordinator runs the main agent loop and reactively spawns sub-agents for gaps that the main loop can't cover efficiently.

**Task Registry (`task_registry.go`)**

Tracks all agent tasks (main + sub-agents) with a full lifecycle:

```go
type TaskState string
const (
    TaskPending    TaskState = "pending"
    TaskRunning    TaskState = "running"
    TaskCompleted  TaskState = "completed"
    TaskFailed     TaskState = "failed"
    TaskCancelled  TaskState = "cancelled"
)

type Task struct {
    ID          string
    Description string
    State       TaskState
    StopReason  StopReason    // why it stopped: objective_met, budget_exhausted, etc.
    Tools       []string      // scoped tool list
    Iterations  int
    MaxIters    int
    Findings    []TaskOutput
    Cancel      context.CancelFunc
}
```

Thread-safe CRUD operations: `CreateTask()`, `UpdateState()`, `RecordOutput()`, `CancelTask()`, `Summary()`.

**Sub-Agent (`subagent.go`)**

A lightweight agent with scoped execution:

- **Scoped tools**: Only tools relevant to the gap (e.g., a `git_repository` gap gets `git-dumper`, `trufflehog`, etc.)
- **Own memory** (`AgentMemory`): Tracks tool history, signals seen, actions taken. Supports `Snapshot()` for context building and `Compact()` for memory management.
- **Own action queue**: Layer 2 discovery within the sub-agent's scope
- **Budget enforcement**: Max iterations and max cost per sub-agent (configurable)
- **Findings bus**: Reports findings back to the coordinator via a `chan FindingEvent`

```go
type SubAgent struct {
    id          string
    task        *Task
    tools       []tools.ToolSummary
    memory      *AgentMemory
    actionQueue *ActionQueue
    router      *llm.Router
    registry    *tools.Registry
    parser      *tools.ParserEngine
    store       *store.Store
    config      *config.Config
    session     *store.Session
    findingsCh  chan<- FindingEvent
}
```

The sub-agent's `Run()` method implements a turn loop: select tool → execute → parse → L1 signals → L2 discovery → repeat until done or budget exhausted. It calls `notifyFindings()` to send results to the coordinator.

**Coordinator (`coordinator.go`)**

Orchestrates the main agent and sub-agents:

1. Runs the main agent loop (same as sequential mode)
2. After each main iteration, calls `findReactiveGaps()`:
   - Collects all entity types that L1 signals have introduced
   - Compares against `allChainTypes()` — the set of entity types covered by `decider.go`'s priority chains
   - Entity types present in signals but absent from chains are *reactive gaps*
3. For each gap, `spawnSubAgent()` creates a task in the registry, selects scoped tools, and launches a goroutine
4. `monitorFindings()` runs as a background goroutine, receiving findings from the bus and saving them to SQLite
5. Budget enforcement: `isBudgetExhausted()` checks total cost and iteration limits across all agents

**Runner interface (`agent.go`)**

```go
type Runner interface {
    Run(ctx context.Context, session *store.Session) error
    EventsChan() <-chan Event
}

func NewRunner(cfg *config.Config, ...) Runner {
    if cfg.SubAgent.Enabled {
        return NewCoordinator(cfg, ...)
    }
    return NewAgent(cfg, ...)
}
```

All entry points — `main.go`, `gateway.go`, `webui` — use `Runner`. Switching between sequential and parallel mode is a single config toggle.

### 3.6 Context management (`internal/agent/context.go`)

The context builder is the most critical component for token efficiency. It assembles prompts from SQLite data with strict size budgets:

**What enters LLM context (per call type):**

| Call type | Context contents | Budget |
|-----------|-----------------|--------|
| Tool selection (cheap) | Target, mode, entity counts, gap hint, tool index (names only), last tool's compressed summary | ~200 tokens |
| Analysis (smart) | Target, mode, objective, all entity counts with notable items, tools already run, stagnation status | ~500-800 tokens |
| Raw review (smart) | Tool name, truncated raw output sample, extraction prompt | ~2000-2500 tokens |
| Done evaluation (smart) | Same as analysis + explicit done/continue question | ~600-900 tokens |

**What never enters LLM context:**
- Full raw tool output (stored in SQLite, never sent to LLM)
- Complete finding lists (only counts + notable items)
- Previous iteration history (only current state matters)
- Tool manifests (only names + one-liners for selection)

**Notable items selection:** For each entity type, the context builder picks the top 3-5 most "interesting" findings to include as examples. Interestingness is scored by: recency, uniqueness (only instance of that service version), severity (if vulnerability), and anomaly (unexpected status code, unusual header).

### 3.7 Storage (`internal/store/`)

SQLite via `modernc.org/sqlite` (pure Go, no CGO). Single file per session.

**Schema:**

```sql
-- Core session tracking
CREATE TABLE sessions (
    id          TEXT PRIMARY KEY,
    target      TEXT NOT NULL,
    mode        TEXT NOT NULL,
    objective   TEXT NOT NULL,
    status      TEXT DEFAULT 'running',
    iteration   INTEGER DEFAULT 0,
    total_cost  REAL DEFAULT 0,
    total_tokens INTEGER DEFAULT 0,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Compressed findings (what enters LLM context)
CREATE TABLE findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL REFERENCES sessions(id),
    entity_type TEXT NOT NULL,     -- domain, ip, port, endpoint, technology, vulnerability, credential, etc.
    value       TEXT NOT NULL,     -- the finding itself
    source_tool TEXT NOT NULL,     -- which tool found this
    confidence  TEXT DEFAULT 'medium',  -- high, medium, low
    metadata    TEXT,              -- JSON blob for extra context (headers, versions, etc.)
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(session_id, entity_type, value)  -- dedup at storage level
);
CREATE INDEX idx_findings_session_type ON findings(session_id, entity_type);
CREATE INDEX idx_findings_session_tool ON findings(session_id, source_tool);

-- Tool execution log
CREATE TABLE tool_runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL REFERENCES sessions(id),
    tool        TEXT NOT NULL,
    command     TEXT NOT NULL,
    args        TEXT,              -- JSON array of args
    exit_code   INTEGER,
    duration_ms INTEGER,
    findings_count INTEGER DEFAULT 0,
    cost        REAL DEFAULT 0,    -- LLM cost for this iteration
    tokens      INTEGER DEFAULT 0,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Raw tool output (compressed, never enters LLM context)
CREATE TABLE raw_output (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id      INTEGER NOT NULL REFERENCES tool_runs(id),
    stdout      BLOB,             -- zlib compressed
    stderr      BLOB,             -- zlib compressed
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- LLM call log (for cost tracking and debugging)
CREATE TABLE llm_calls (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL REFERENCES sessions(id),
    tier        TEXT NOT NULL,     -- cheap, smart, parse
    provider    TEXT NOT NULL,
    model       TEXT NOT NULL,
    prompt_tokens INTEGER,
    completion_tokens INTEGER,
    cost        REAL,
    purpose     TEXT,              -- tool_select, analysis, done_eval, raw_review
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);
```

**Key queries the agent uses:**

```sql
-- Entity counts for gap heuristic
SELECT entity_type, COUNT(*) as count FROM findings WHERE session_id = ? GROUP BY entity_type;

-- Notable findings for context builder (most recent, unique)
SELECT * FROM findings WHERE session_id = ? AND entity_type = ? ORDER BY created_at DESC LIMIT 5;

-- Stagnation detection
SELECT COUNT(*) FROM findings WHERE session_id = ? AND created_at > (
    SELECT created_at FROM tool_runs WHERE session_id = ? ORDER BY created_at DESC LIMIT 1 OFFSET ?
);

-- Tools already run
SELECT DISTINCT tool FROM tool_runs WHERE session_id = ?;

-- Session cost tracking
SELECT SUM(cost) as total_cost, SUM(prompt_tokens + completion_tokens) as total_tokens 
FROM llm_calls WHERE session_id = ?;
```

### 3.8 Web UI (`internal/webui/`)

Embedded single-file UI served by the Go binary. No separate build step, no npm.

**Backend (`server.go` + `handlers.go`):**

HTTP server (Chi or stdlib) + WebSocket for live streaming:

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `GET /` | — | Serve embedded `index.html` |
| `GET /api/session` | GET | Current session state |
| `GET /api/findings` | GET | Paginated findings, filterable by entity type |
| `GET /api/runs` | GET | Tool execution history with timing + cost |
| `GET /api/cost` | GET | Cost breakdown by tier, provider, purpose |
| `GET /api/config` | GET | Current config.yaml contents |
| `PUT /api/config` | PUT | Update config.yaml (validates before saving) |
| `GET /api/tools` | GET | List tool manifests |
| `GET /api/tools/:name` | GET | Single tool manifest content |
| `PUT /api/tools/:name` | PUT | Update tool manifest |
| `GET /api/prompts` | GET | List prompt templates |
| `GET /api/prompts/:name` | GET | Single prompt template content |
| `PUT /api/prompts/:name` | PUT | Update prompt template |
| `POST /api/session/pause` | POST | Pause agent loop |
| `POST /api/session/resume` | POST | Resume agent loop |
| `POST /api/session/stop` | POST | Stop agent loop |
| `WS /ws` | WebSocket | Live event stream |

**WebSocket events:**

```json
{"type": "iteration_start", "iteration": 12, "gap": "endpoints", "timestamp": "..."}
{"type": "tool_selected", "tool": "katana", "args": ["-u", "..."], "reason": "..."}
{"type": "tool_running", "tool": "katana", "elapsed_ms": 3200}
{"type": "tool_complete", "tool": "katana", "duration_ms": 8400, "exit_code": 0}
{"type": "findings_new", "count": 14, "types": {"endpoint": 10, "javascript_source": 4}}
{"type": "analysis", "done": false, "reason": "unexplored API surface", "next": "nuclei"}
{"type": "cost_update", "session_total": 0.0342, "last_call": 0.0012, "tokens": 14200}
{"type": "done", "reason": "objective met — 3 findings, full surface mapped", "iterations": 18}
{"type": "error", "tool": "nmap", "message": "timeout after 300s"}
```

**Frontend (`static/index.html`):**

Single HTML file with embedded CSS and vanilla JS (or Alpine.js for reactivity). Loaded via `embed.FS` at compile time.

Dashboard panels:
- **Session status**: target, mode, iteration count, status (running/paused/done), elapsed time
- **Live feed**: scrolling log of events (tool selected, running, findings, analysis)
- **Findings**: filterable table — entity type, value, source tool, timestamp. Click to expand metadata.
- **Cost tracker**: total cost, breakdown by tier (cheap/smart), tokens used, cost per iteration chart
- **Tool history**: each tool run with duration, findings count, exit code. Click to view compressed output.
- **Config editor**: tabbed editor for config.yaml, tool manifests, prompt templates. Monaco editor (CDN) for syntax highlighting. Save button validates and writes to disk.
- **Controls**: pause / resume / stop buttons. Adjustable max iterations slider.

---

## 4. Project layout

```
zoidberg/
├── cmd/
│   └── zoidberg/
│       └── main.go                 # CLI entry: parse flags, init components, start Runner + webui
├── internal/
│   ├── agent/
│   │   ├── agent.go                # Core loop, Runner interface, NewRunner() factory, event types
│   │   ├── iteration.go            # Extracted iteration logic: executeIteration(), executeToolWithRetry()
│   │   ├── decider.go              # Gap heuristic, tool selection, done evaluation
│   │   ├── context.go              # Context builder: minimal prompts from findings + FormatToolSelectWithObjective()
│   │   ├── intelligence.go         # Layer 1: Signal struct, output type mapping, analyzeOutputSignals()
│   │   ├── discovery.go            # Layer 2: ActionSuggestion, ActionQueue, evaluateDiscovery()
│   │   ├── coordinator.go          # Coordinator: reactive lifecycle, sub-agent spawning, findings bus
│   │   ├── subagent.go             # SubAgent: scoped tools, AgentMemory, turn loop, budget enforcement
│   │   ├── task_registry.go        # TaskRegistry: CRUD lifecycle for all agent tasks
│   │   ├── concurrent.go           # Parallel tool execution (independent tools in same iteration)
│   │   ├── recovery.go             # failureTracker, yieldTracker (thread-safe)
│   │   ├── reflection.go           # Post-session reflection
│   │   └── guardrails.go           # Safety checks
│   ├── llm/
│   │   ├── client.go               # LLMClient interface, tier router, cost tracking
│   │   ├── openai.go               # OpenAI-compatible adapter (covers OpenAI/OpenRouter/Ollama/etc.)
│   │   ├── anthropic.go            # Anthropic adapter (native message format)
│   │   └── structured.go           # Function calling + JSON fallback, schema gen, retry
│   ├── tools/
│   │   ├── registry.go             # YAML manifest discovery, lazy loading, tool-for-gap filtering
│   │   ├── runner.go               # Subprocess execution, timeout, template vars, install check
│   │   └── parser.go               # Extractor engine: runs YAML-defined extractors on raw output
│   ├── store/
│   │   └── store.go                # SQLite: findings, tool runs, raw output, LLM calls, sessions
│   ├── config/
│   │   └── config.go               # Config loading/validation, env var expansion, intelligence + subagent defaults
│   ├── channel/
│   │   └── gateway.go              # Managed sessions, uses Runner interface
│   └── webui/
│       ├── server.go               # HTTP routes, WebSocket handler, embed.FS for static, uses Runner interface
│       ├── handlers.go             # API: session state, findings, config CRUD, tool manifest editing
│       └── static/
│           └── index.html          # Single-file embedded UI (HTML + CSS + JS)
├── tools/                           # YAML tool manifests (editable without recompile)
│   ├── subscope.yaml               # Compound: subfinder+httpx+shuffledns+alterx (preferred)
│   ├── webscope.yaml               # Compound: katana+waybackurls+httpx deep (preferred)
│   ├── subfinder.yaml              # Fallback if subscope unavailable
│   ├── dnsx.yaml
│   ├── httpx.yaml
│   ├── nmap.yaml
│   ├── katana.yaml                 # Fallback if webscope unavailable
│   ├── nuclei.yaml
│   ├── ffuf.yaml
│   ├── waybackurls.yaml
│   ├── trufflehog.yaml
│   ├── semgrep.yaml
│   ├── pip-audit.yaml
│   └── ...
├── prompts/                         # Editable prompt templates (MD)
│   ├── tool_select.md              # Cheap LLM: pick next tool
│   ├── analysis.md                 # Smart LLM: evaluate findings, suggest pivots
│   ├── done_eval.md                # Smart LLM: is the objective met?
│   └── raw_review.md               # Smart LLM: review truncated raw output
├── docs/
│   ├── ARCHITECTURE.md             # This document
│   └── PARALLEL_SUBAGENT_DESIGN.md # Detailed design spec for intelligence + sub-agent layers
├── config.yaml                      # User config: providers, models, tiers, intelligence profiles, subagent settings
├── go.mod
├── go.sum
└── README.md
```

**File count:** ~20 Go files, 1 HTML file, ~12+ YAML tool manifests, 4 prompt templates, 1 config file, 2 design docs.

**New files (intelligence + sub-agent architecture):**
- `iteration.go` — extracted reusable iteration logic from `agent.go`
- `intelligence.go` — Layer 1 signal analysis
- `discovery.go` — Layer 2 discovery engine + action queue
- `coordinator.go` — parallel orchestration
- `subagent.go` — scoped sub-agent with own memory
- `task_registry.go` — task lifecycle management

**Build:** `go build -o zoidberg ./cmd/zoidberg/` — produces a single binary with embedded static assets.

**Run:**

```bash
# Basic: run with target, auto-detect mode
./zoidberg --target example.com

# CTF mode with specific objective
./zoidberg --target https://overthewire.org/wargames/natas/ --mode ctf --objective "progress through levels"

# With web UI on port 8080
./zoidberg --target 192.168.0.0/24 --mode pentest --webui :8080

# Code review mode
./zoidberg --target https://github.com/org/repo --mode code_review --objective "find p0/p1 bugs in user input handling"

# Override models
./zoidberg --target example.com --cheap-model gpt-4o-mini --smart-model claude-sonnet-4-20250514
```

---

## 5. Dependencies

Minimal. All pure Go where possible.

| Dependency | Purpose | Why this one |
|------------|---------|-------------|
| `modernc.org/sqlite` | SQLite driver | Pure Go, no CGO, single file |
| `gopkg.in/yaml.v3` | YAML parsing | Tool manifests + config |
| `github.com/google/uuid` | Session IDs | Standard, tiny |
| `golang.org/x/sync/errgroup` | Concurrent tool execution | Stdlib-adjacent, goroutine management |
| `nhooyr.io/websocket` | WebSocket for UI | Lightweight, correct, pure Go |
| (optional) `github.com/go-chi/chi/v5` | HTTP router | Clean, minimal — or use stdlib `net/http` mux |

**Not included:** No LangChain. No agent frameworks. No ORM. No React. No npm.

---

## 6. Build plan — implementation order

Based on dependency chain — each phase produces a testable component:

### Phase 1: Foundation (LLM + Storage)
Build the two lowest-level components that everything depends on.

1. `internal/config/config.go` — load config.yaml, validate, expand env vars
2. `internal/store/store.go` — SQLite schema, CRUD for sessions/findings/runs/raw_output/llm_calls
3. `internal/llm/client.go` — interface, tier router, cost tracking
4. `internal/llm/openai.go` — OpenAI-compatible adapter
5. `internal/llm/anthropic.go` — Anthropic adapter
6. `internal/llm/structured.go` — function calling + JSON fallback + retry

**Testable at this point:** Can send prompts to any provider, get structured responses, track cost, store data in SQLite.

### Phase 2: Tool system
Build the tool runner and parser independently of the agent loop.

7. `internal/tools/registry.go` — YAML manifest loader, lazy discovery, tool-for-gap filter
8. `internal/tools/runner.go` — subprocess execution with timeout, template vars, install check
9. `internal/tools/parser.go` — extractor engine (all extractor types from the table in 3.2)
10. Write 3-4 tool manifests: `subfinder.yaml`, `nmap.yaml`, `httpx.yaml`, `katana.yaml`

**Testable at this point:** Can load a tool manifest, run the tool, parse output into findings. No LLM needed.

### Phase 3: Agent loop
Wire everything together.

11. `internal/agent/context.go` — context builder, entity counts, notable items, prompt assembly
12. `internal/agent/decider.go` — gap heuristic, target type detection, tool selection via cheap LLM, done evaluation via smart LLM, stagnation detection
13. `internal/agent/agent.go` — the main loop, event emission
14. `cmd/zoidberg/main.go` — CLI entry point, flag parsing, component wiring

**Testable at this point:** Full agent loop runs against a real target. CLI-only, no web UI.

### Phase 4: Web UI
Add observability and configuration editing.

15. `internal/webui/server.go` — HTTP server, WebSocket handler, embed.FS
16. `internal/webui/handlers.go` — REST API for all endpoints
17. `internal/webui/static/index.html` — embedded dashboard

**Testable at this point:** Full system with web dashboard. Ship it.

### Phase 5: Polish + additional tool manifests
Expand tool coverage and harden edge cases.

18. Write remaining tool manifests: `nuclei.yaml`, `ffuf.yaml`, `waybackurls.yaml`, `dnsx.yaml`, `trufflehog.yaml`, `semgrep.yaml`, `pip-audit.yaml`, etc.
19. Concurrent tool execution (goroutines for independent tools)
20. Prompt tuning based on real-world test runs
21. Error recovery: tool crashes, LLM timeouts, malformed responses
22. Session persistence: resume interrupted scans

---

## 7. Scenario walkthroughs

### 7.1 Natas CTF

**Mode:** ctf | **Target type:** URL

1. Gap heuristic: 0 endpoints, 0 credentials → gap = `endpoints`
2. Cheap LLM: picks `curl` to fetch natas0 with default creds (natas0:natas0)
3. Parser: strips HTML boilerplate, extracts page content + HTML comments
4. Finding: `{type: "credential", value: "natas1:****", source: "curl"}`
5. Smart LLM (periodic): "Pattern: each level embeds next password. Proceed to natas1."
6. Loop: gap shifts to natas1 endpoint → curl with new creds → repeat
7. Escalation: when simple source inspection fails (natas5+), smart LLM suggests different approaches — cookie manipulation, header injection, directory enumeration
8. Done: smart LLM says "stuck on level N, exhausted available techniques" or "no more levels accessible"

**Context per iteration:** ~200 tokens. Current level, credentials found (list), last page content (compressed).

### 7.2 Bug bounty recon on example.com

**Mode:** bounty | **Target type:** domain

1. Gap: 0 domains → subfinder → 47 domains
2. Gap: 0 IPs → dnsx → 12 IPs
3. Gap: 0 live endpoints → httpx → 23 live hosts (admin returns 403, api has swagger)
4. Gap: 0 ports → nmap (concurrent with step 3) → 156 open ports, 3 outdated Apache
5. Smart LLM: "Prioritize API enumeration + nuclei on all live hosts"
6. katana → endpoints + JS files + headers showing routing splits
7. nuclei → 2 medium findings (exposed .env, directory listing)
8. Smart LLM: "Objective met for recon scope. 3 actionable findings."

**Context per iteration:** ~200 tokens for cheap, ~600 for smart model periodic check.

### 7.3 Network pentest of 192.168.0.0/24

**Mode:** pentest | **Target type:** CIDR

1. Gap: 0 hosts (skip domain discovery — CIDR target) → nmap ping sweep → 18 live hosts
2. Gap: 0 ports → nmap service scan → 156 open ports, SSH/HTTP/SMB/MySQL
3. Smart LLM: "Jenkins on .50, exposed MySQL on .20, SMB on 4 hosts. Pursue SMB + Jenkins."
4. Agent pivots: enum4linux (SMB null session) → finds readable shares with config files
5. Smart LLM: "Credentials in config. Test password reuse against SSH."
6. Agent runs hydra/medusa with discovered creds against SSH hosts
7. Done: "Attack surface mapped. 3 critical: exposed MySQL, null SMB with creds, outdated Jenkins."

**Key behavior:** No domain tools loaded. Pivots based on SMB findings — this path wasn't in any predefined pipeline.

### 7.4 Source code review

**Mode:** code_review | **Target type:** repo

1. Gap: 0 source_files → git clone + ripgrep for input handling patterns → prioritized file list
2. Cheap LLM: triages file list by match density, picks highest-priority file
3. Smart LLM: deep review of file content for injection, XSS, SSRF, path traversal
4. Finding: `{type: "vulnerability", severity: "p0", file: "api/upload.py", line: 47}`
5. Cheap LLM: picks pip-audit / npm audit for dependency analysis → parser extracts CVEs ≥ medium
6. Smart LLM: cross-references — "vulnerable dependency X imported in file Y at line Z, creates exploitable chain"
7. Iterate through priority files. Smart model periodically reviews for systemic patterns.
8. Done: "All priority files analyzed. 2 P0, 4 P1, systemic CSRF gap."

**Key behavior:** Zero network tools loaded. Entirely different tool manifests (grep, semgrep, pip-audit). Same loop.

---

## 8. Custom compound tools

Zoidberg ships with manifests for two custom compound tools that merge multiple ProjectDiscovery tools into unified pipelines with structured JSON output. These are preferred over calling individual tools when available, because they handle chaining, deduplication, wildcard filtering, and output normalization internally — reducing the number of iterations the agent needs.

### 8.1 SubScope (`tools/subscope.yaml`)

**Source:** https://github.com/ResistanceIsUseless/subscope

SubScope wraps subfinder + httpx + shuffledns + alterx into a single subdomain enumeration pipeline. For zoidberg, this is significant: instead of the agent needing 4-5 iterations to chain subfinder → dnsx → httpx → alterx, one subscope call covers it all with structured JSON output.

**What subscope provides that individual tools don't:**
- Wildcard detection and filtering (eliminates false positives before they enter findings)
- Cloud service detection (AWS, Azure, GCP, CDN identification from CNAME/SOA records)
- Geographic DNS resolution (finds region-specific subdomains via EDNS or ProxyHawk)
- Organization/RDAP intelligence (IP ownership data)
- Domain persistence tracking (new vs. previously-seen domains across scans)
- Structured JSON output with three categories: `resolved_domains`, `discovered_domains`, `failed_generated`
- Rate limit profiles (stealth/normal/aggressive)
- Multiple output formats for downstream tool chaining (json, csv, massdns, dnsx, aquatone, eyewitness)

**Tool manifest:**

```yaml
# tools/subscope.yaml
name: subscope
description: "Compound subdomain enumeration — wraps subfinder+httpx+shuffledns+alterx with wildcard filtering, cloud detection, geographic DNS, and structured JSON output. Preferred over individual subdomain tools."
install: "go install -v github.com/resistanceisuseless/subscope/cmd/subscope@latest"
command: "subscope -d {target} -o - -f json {flags}"
timeout: 600  # longer timeout — runs a full pipeline internally

# Subscope replaces multiple tools in a single call
replaces:
  - subfinder
  - dnsx
  - httpx   # for subdomain-level HTTP probing (not deep crawling)
  - alterx
  - shuffledns

requires: []  # domain target only, no prior findings needed
produces:
  - domain
  - ip
  - technology
  - cloud_service
  - dns_record
  - organization

# Flag presets based on scan profile
presets:
  quick:
    flags: ""  # default pipeline: passive + zone-transfer + http + rdns
  full:
    flags: "-a --progress"  # all phases including brute force + geodns
  stealth:
    flags: "--profile stealth"
  aggressive:
    flags: "-a --profile aggressive"
  geodns:
    flags: "-g"  # geographic DNS only

parsing:
  # Subscope outputs structured JSON — parse directly, no regex needed
  format: "json"

  extractors:
    resolved_domains:
      enabled: true
      json_path: ".resolved_domains[]"
      entity_mappings:
        - field: ".domain"
          entity_type: "domain"
        - field: ".dns_records.A"
          entity_type: "ip"
        - field: ".dns_records.CNAME"
          entity_type: "dns_record"
          metadata_key: "cname"
        - field: ".dns_records.CLOUD_SERVICE"
          entity_type: "cloud_service"
        - field: ".dns_records.CLOUD_DNS"
          entity_type: "technology"
          metadata_key: "dns_provider"
        - field: ".dns_records.SOA"
          entity_type: "dns_record"
          metadata_key: "soa"

    discovered_unresolved:
      enabled: true
      json_path: ".discovered_domains[]"
      entity_mappings:
        - field: ".domain"
          entity_type: "domain"
          confidence: "low"  # discovered but failed to resolve

    statistics:
      enabled: true
      json_path: ".statistics"
      # Store execution stats as session metadata, not as findings
      store_as: "metadata"

    custom:
      - name: "cloud_provider_filter"
        # Extract cloud-hosted domains as high-priority targets
        json_filter: '.resolved_domains[] | select(.dns_records.CLOUD_SERVICE != null)'
        entity_type: "domain"
        metadata_key: "cloud_hosted"
        confidence: "high"

  llm_review:
    enabled: true
    trigger: "on_new_entity_types"  # only if subscope found entity types we haven't seen
    sample_strategy: "head_tail"
    sample_size: 3000
    prompt: |
      Review this subscope JSON output for patterns the structural
      parsers might miss: unusual cloud service combinations suggesting
      shadow IT, domains resolving to internal IPs, geographic DNS
      anomalies, interesting CNAME chains, or domain naming patterns
      suggesting additional attack surface not yet enumerated.
```

**How the agent uses subscope:**

When the gap heuristic identifies `domain` as the biggest gap and the target is a domain, the cheap LLM sees subscope in the tool list alongside subfinder, amass, etc. Subscope's description says "preferred over individual subdomain tools" — the LLM should pick it first. One call produces domains, IPs, DNS records, cloud mappings, and technology findings. The agent's next iteration starts from a much richer state, skipping 3-4 iterations worth of individual tool calls.

If subscope isn't installed, the agent falls back to individual tools naturally — the install check fails, the manifest's `replaces` field tells the registry to offer subfinder/dnsx/httpx instead.

### 8.2 WebScope (`tools/webscope.yaml`)

**Source:** https://github.com/ResistanceIsUseless/webscope

WebScope v2 is the web-layer counterpart to SubScope. Where subscope handles DNS/subdomain enumeration, webscope handles HTTP content discovery and analysis. It's a standalone Go binary (not a wrapper around external tools) that uses the katana and httpx Go libraries internally, plus BishopFox's jsluice for deep JavaScript static analysis.

**Key capabilities:**
- **Progressive discovery flows**: `quick` (robots.txt + sitemap + basic paths, ~30 requests), `in-depth` (+ crawling + jsluice, ~100 requests), `intense` (+ large wordlists + deep crawling + pattern analysis + GraphQL/WebSocket, ~500+ requests)
- **Built-in crawling**: Uses katana as a Go library — no external katana binary needed
- **JavaScript analysis**: jsluice integration for endpoint extraction, secret detection, GraphQL schema discovery
- **GraphQL/WebSocket discovery**: Endpoint detection, schema introspection, Socket.IO support (intense flow)
- **Pattern detection**: 50+ regex patterns for secrets, serialization objects, injection params, cloud credentials (gf-compatible)
- **Smart path variations**: Intelligent permutations (extensions, backups, versions, environments) with false positive filtering via baseline analysis
- **Streaming output**: JSONL (default) or standard JSON. JSONL streams results in real-time — one JSON record per line
- **Zero goroutine leaks**: Complete v2 rewrite with 2-second per-request timeouts and sequential processing
- **Configurable profiles**: stealth/normal/aggressive/thorough via YAML config (rate limits, thread counts, crawl depth)

**CLI interface:**
```bash
# Quick reconnaissance
echo "https://example.com" | webscope -flow quick -v

# Comprehensive scan (default flow)
webscope -target https://example.com -flow in-depth

# Maximum coverage
webscope -target https://example.com -flow intense -depth 3 -max-requests 1000 -v

# Custom wordlist + config
webscope -target https://example.com -flow intense -wordlist custom.txt -config webscope.yaml

# Pipe from subscope (JSONL or text input)
subscope -d example.com -o subdomains.json
webscope -i subdomains.json -o results.jsonl -of jsonl -v
```

**Output format (JSONL — default streaming):**
Each line is a complete JSON record. The `discovery` object contains `paths`, `endpoints`, `forms`, `secrets`, and `findings`:
```jsonl
{"timestamp":"...","target":{"domain":"example.com","url":"https://example.com"},"discovery":{"domain":"example.com","paths":[{"url":"...","status":200,"content_type":"...","title":"...","source":"robots"}],"endpoints":[{"path":"/api/v1/users","type":"api-endpoint","method":"GET","source":"pattern-analysis"}],"secrets":[{"type":"aws-key","value":"...","context":"...","source":"jsluice"}],"findings":[{"url":"...","type":"form","severity":"medium","details":"..."}]}}
{"timestamp":"...","type":"summary","statistics":{"total_paths":15,"total_endpoints":8,"total_secrets":2,"total_forms":3}}
```

**Output format (JSON — standard):**
```json
{
  "metadata": {"timestamp": "...", "version": "2.0.1", "targets": 1},
  "discoveries": [{
    "domain": "example.com",
    "paths": [{"url": "...", "status": 200, "content_type": "...", "title": "...", "source": "..."}],
    "endpoints": [{"path": "...", "type": "...", "method": "...", "source": "..."}],
    "forms": [...],
    "secrets": [{"type": "...", "value": "...", "context": "...", "source": "..."}]
  }],
  "statistics": {"total_paths": 15, "total_endpoints": 8, "total_secrets": 2, "total_forms": 3}
}
```

**Discovery modules (selectable via `-m` flag):**
- `http` — basic HTTP probing and technology identification
- `robots` — robots.txt parsing
- `sitemap` — XML sitemap discovery
- `paths` — path bruteforcing with smart variations and false positive detection
- `javascript` — JS file analysis for endpoints and secrets
- `advanced-javascript` — deep jsluice analysis for GraphQL, WebSocket, entropy-based secrets
- `patterns` — gf-compatible pattern matching for secrets, serialization, injection params

**Tool manifest:**

```yaml
# tools/webscope.yaml
name: webscope
description: "Compound web analysis — progressive discovery flows with built-in crawling, JS analysis (jsluice), GraphQL/WebSocket detection, pattern matching, and structured JSONL output. Preferred over individual web tools."
install: "go install github.com/resistanceisuseless/webscope@latest"
command: "webscope -target {target} -flow {flow:in-depth} -of jsonl {flags}"
timeout: 600  # longer timeout — runs full discovery pipeline internally

# WebScope replaces multiple individual web analysis tools
replaces:
  - katana       # built-in crawling via katana Go library
  - waybackurls  # historical endpoint discovery covered by in-depth/intense flows
  - httpx        # for web content analysis (not subdomain-level HTTP probing)

requires:
  - domain    # needs a live domain or URL to analyze
  - endpoint  # or existing endpoints to start from

produces:
  - endpoint
  - javascript_source
  - hidden_field
  - header_pattern
  - technology
  - form
  - secret
  - graphql_endpoint
  - websocket_endpoint
  - vulnerability

# Flow presets for the agent to select from
presets:
  quick:
    flags: "-flow quick"
    description: "robots.txt + sitemap + basic paths (~30 requests)"
  in-depth:
    flags: "-flow in-depth"
    description: "Default: + crawling + jsluice + deeper analysis (~100 requests)"
  intense:
    flags: "-flow intense -depth 3 -max-requests 1000"
    description: "Maximum coverage: + large wordlists + deep crawling + GraphQL + WebSocket + patterns (~500+ requests)"
  stealth:
    flags: "-flow in-depth -rate 2 -timeout 30"
    description: "Low rate limit, longer timeouts for stealth"

parsing:
  # WebScope outputs JSONL by default — each line is a self-contained JSON record
  format: "jsonl"

  extractors:
    paths:
      enabled: true
      json_path: ".discovery.paths[]"
      entity_mappings:
        - field: ".url"
          entity_type: "endpoint"
        - field: ".source"
          metadata_key: "discovery_source"
        - field: ".status"
          metadata_key: "status_code"
        - field: ".content_type"
          metadata_key: "content_type"
        - field: ".title"
          metadata_key: "page_title"
      deduplicate: true
      normalize: "strip_param_values"

    endpoints:
      enabled: true
      json_path: ".discovery.endpoints[]"
      entity_mappings:
        - field: ".path"
          entity_type: "endpoint"
        - field: ".type"
          metadata_key: "endpoint_type"
        - field: ".method"
          metadata_key: "http_method"
        - field: ".source"
          metadata_key: "discovery_source"
      deduplicate: true

    secrets:
      enabled: true
      json_path: ".discovery.secrets[]"
      entity_mappings:
        - field: ".value"
          entity_type: "secret"
          confidence: "high"
        - field: ".type"
          metadata_key: "secret_type"
        - field: ".context"
          metadata_key: "context"
        - field: ".source"
          metadata_key: "discovery_source"

    findings:
      enabled: true
      json_path: ".discovery.findings[]"
      entity_mappings:
        - field: ".url"
          entity_type: "vulnerability"
        - field: ".type"
          metadata_key: "finding_type"
        - field: ".severity"
          metadata_key: "severity"
        - field: ".details"
          metadata_key: "details"

    statistics:
      enabled: true
      # Summary record (type: "summary") appears as last JSONL line
      json_filter: 'select(.type == "summary")'
      json_path: ".statistics"
      store_as: "metadata"

  llm_review:
    enabled: true
    trigger: "always"
    sample_strategy: "head_tail"
    sample_size: 3000
    prompt: |
      Review this webscope JSONL output for findings the structural parsers
      might miss: unusual response patterns indicating backend routing or
      WAF behavior, interesting JavaScript variable names or API calls found
      by jsluice, hidden form fields suggesting debug or admin functionality,
      GraphQL introspection results revealing sensitive types, WebSocket
      endpoints with authentication gaps, authentication patterns, secret
      patterns not caught by built-in detectors, and information disclosure
      in error pages or headers.
```

**How the agent uses webscope:**

When the gap heuristic identifies `endpoint` as the biggest gap and the target has live domains/URLs, the cheap LLM sees webscope in the tool list. WebScope's description marks it as preferred over individual web tools. The agent selects the appropriate flow preset based on context:

- **Quick flow** for initial reconnaissance when time is limited or during the first pass
- **In-depth flow** (default) for standard web surface mapping
- **Intense flow** when the smart LLM identifies unexplored web attack surfaces or requests deeper analysis

One webscope call produces endpoints, JS sources, secrets, forms, technologies, and vulnerability findings. The JSONL streaming format means the parser can process results incrementally as they arrive, and partial results are preserved if the scan is interrupted.

**How compound tools change the agent's behavior:**

With subscope and webscope available, the typical bounty recon scenario (scenario 2) compresses significantly:

| Without compound tools | With compound tools |
|----------------------|-------------------|
| 1. subfinder → domains | 1. subscope → domains + IPs + DNS + cloud + tech |
| 2. dnsx → IPs | 2. webscope → endpoints + JS + secrets + forms + GraphQL + tech |
| 3. httpx → live hosts | 3. nmap → ports (only thing not covered) |
| 4. nmap → ports | 4. nuclei → vulnerabilities |
| 5. katana → endpoints | |
| 6. waybackurls → historical | |
| 7. nuclei → vulns | |
| **7 iterations, 7 tool calls** | **4 iterations, 4 tool calls** |

The agent spends fewer iterations on mechanical enumeration and more on analysis and creative pivots.

---

## 9. Exported packages (`pkg/`)

Zoidberg exports three packages under `pkg/` that are imported by
[autotron](https://github.com/ResistanceIsUseless/autotron) and
[fieldkit-mcp](https://github.com/ResistanceIsUseless/fieldkit-mcp).
These are leaf dependencies — they have zero imports from `internal/`.

### 9.1 `pkg/scope` — Engagement scope enforcement

Canonical scope DSL parser and validator. Parses engagement scope YAML
files and validates targets (domains, IPs, URLs, CIDRs) against them.

```go
s, _ := scope.Load("engagement.scope.yaml")
err := s.ValidateTarget(ctx, "app.acme.example")       // nil = in scope
err  = s.RequiresActive(ctx, "app.acme.example")        // checks active_enabled
v   := s.DryRun(ctx, "evil.com")                        // proto.Deny or proto.DryRunVerdict
```

Scope YAML format:
```yaml
engagement: acme-q2-2026
domains: ["*.acme.example", "acme-staging.example"]
excluded_domains: ["billing.acme.example"]
cidrs: ["198.51.100.0/24"]
excluded_cidrs: []
active_enabled: true
allowed_ports: [80, 443, 8080, 8443]
dry_run: false
rate_limit: { rps: 20, burst: 50 }
```

Deny lists always take precedence. Port restrictions are enforced when
the target includes a port. Rate limit config is stored but enforcement
is the consumer's responsibility.

**Integration:** `internal/pipeline/scope.go` delegates to `pkg/scope`
via `NewScopeValidatorFromCanonical()`. `internal/agent/guardrails.go`
delegates via `NewScopeFromCanonical()`. Both retain legacy code paths
for backward compatibility with config-based scope definitions.

### 9.2 `pkg/audit` — Hash-chained JSONL audit log

Append-only, tamper-evident audit trail. Every tool call, chain step,
scope check, and model routing event is recorded as a hash-chained
JSONL entry.

```go
logger, _ := audit.NewLogger("")  // defaults to ~/.zoidberg/audit/
logger.Append(ctx, audit.Event{
    SessionID: "eng_01HXYZ",
    Actor:     "zoidberg",
    EventType: "tool_call",
    Tool:      "subfinder",
    Target:    "example.com",
    ArgsHash:  audit.HashArgs(args),
    ExitCode:  &zero,
    DurationMs: 1234,
})
logger.Close()

audit.Verify("~/.zoidberg/audit/audit-20260502.jsonl")  // nil = chain intact
```

Each entry's hash covers all fields except `hash` itself. `prev_hash`
links to the prior entry, forming a tamper-evident chain. Each daily
file starts a fresh chain and is independently verifiable. Chain
continuity across logger restarts is maintained via a `.prev_hash`
sidecar file.

**Integration:** `internal/store/store.go` has an optional `AuditLog`
field. When set, `SaveToolRun()` and `SaveLLMCall()` emit audit events
alongside SQLite writes (best-effort — audit failures don't block
persistence).

### 9.3 `pkg/proto` — Shared types

Minimal shared vocabulary used across all three Go repos:

- `Verdict` — scope check result (Allow / Deny / DryRunVerdict)
- `Session` — engagement identity (ID, engagement name, target, scope path, status)
- `Job` / `Result` — unit of work and its outcome
- `Status` — session lifecycle enum (pending / running / paused / done / failed)

Stdlib only. No external dependencies.

### 9.4 Module boundary rule

`pkg/*` packages must have zero imports from `internal/`, autotron, or
fieldkit-mcp. They are leaf dependencies — everything imports them,
they import nothing project-internal. If this constraint becomes hard
to maintain, extract them into a standalone module
(`github.com/ResistanceIsUseless/zoidberg-sdk`).

### 9.5 Cross-repo dependency graph

```
zoidberg/pkg/scope  ◄── autotron, fieldkit-mcp
zoidberg/pkg/audit  ◄── autotron, fieldkit-mcp
zoidberg/pkg/proto  ◄── autotron, fieldkit-mcp, pkg/scope
```

See the [build guide](../build-guide.md) for the full 4-repo
architecture and phased roadmap.

---

## 10. Open questions for future consideration

These are explicitly deferred — not blocking the build, but worth revisiting:

- **Multi-target / scope management**: How to handle scope boundaries in bounty mode (don't scan out-of-scope hosts)
- **Human-in-the-loop**: Pause before exploitation tools? Confirm before credential testing?
- **Report generation**: Auto-generate a findings report at session end?
- **Plugin system**: Allow users to add custom extractor types via Go plugins or WASM?
- **Session resume**: SQLite has full state. `AgentMemory` persistence (serialize to JSON) would allow sub-agents to resume. Currently in-memory only — needs real-world testing to determine if persistence adds enough value vs. replaying from SQLite.
- **Parallel sessions**: The `Coordinator` + `Runner` interface supports this at the architecture level. Each session gets its own `Runner` instance. `gateway.go` already manages per-session `Runner` instances via `ManagedSession`. The remaining concern is SQLite write contention under parallel sessions — `PRAGMA busy_timeout=5000` is a first mitigation; a write queue may be needed under real load.
- **Reflection integration**: Post-session reflection (`reflection.go`) could feed back into intelligence profiles — e.g., if a signal type consistently leads to valuable discoveries, auto-boost its priority. Under-specified, deferred.
- **Output type profile tuning**: The 8 default profiles (port_scan, web_crawl, http_response, etc.) cover common cases. Real-world testing may reveal missing profiles or over-triggering on noise examples.
- **Sub-agent tool scoping heuristic**: Currently `findReactiveGaps()` relies on entity types not covered by `decider.go` chains. A smarter approach might consider tool co-occurrence patterns or objective affinity.
