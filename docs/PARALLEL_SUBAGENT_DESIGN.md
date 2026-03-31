# Intelligent Sub-Agent Architecture Design

**Status:** Design proposal v3  
**Author:** AI assistant + human review  
**Date:** 2026-03-31  
**Revision:** v3 — Fundamental rewrite. Replaces plan-based parallelism with intelligence-first architecture: claw-code backbone for agent infrastructure + LLM-guided security intelligence layers. Discovery intelligence is the foundation; parallelism is built on top. All LLM prompts are stored in `config.yaml` for tuning.

---

## 1. Problem statement

Zoidberg's real problem isn't that it's sequential — it's that it's **blind to unexpected discoveries**.

When katana finds a `.git/HEAD` URL, when nmap reveals an exposed MySQL on port 3306 with default creds, when httpx shows a `Server` header changing mid-scan (indicating multiple backends) — the agent doesn't notice. These signals are buried as generic entity types, invisible to the tool selection LLM, and never acted upon.

### 1.1 Root causes

**1. Parsers extract only what YAML manifests define.** A `.git/HEAD` URL found by katana becomes a generic `endpoint` — indistinguishable from hundreds of other endpoints. There is no anomaly scoring or significance classification. The parser is manifest-driven (`parser.go:74` — `Extract()` iterates `manifest.Parsing.Extractors`).

**2. Notable items use recency, not importance.** `GetNotableFindings()` (`store.go:378`) uses `ORDER BY created_at DESC LIMIT ?`. If 50 boring endpoints are found after `.git/HEAD`, it's pushed out of the window and becomes invisible to the tool-select LLM.

**3. Raw review is hobbled.** Only 2000 chars sampled (head+tail). Triggers are conditional per-manifest (`on_anomaly` only fires during stagnation, `on_new_entity_types` only on first run). The review LLM gets no context about available tools or what's been found — just raw output (`agent.go:496-533`).

**4. Gap system is hardcoded chains.** `IdentifyGap()` (`decider.go:116`) walks a fixed priority chain and picks the first entity type with zero count. Novel entity types (e.g., `source_exposure`) created by intelligent analysis would be stored in the DB but never seen by the gap system because they're not in any chain.

**5. The tool-select LLM sees counts, not signals.** `FormatToolSelect()` (`context.go:253`) renders `endpoint: 200 — e.g. /api/v1/users; /login; /admin`. The LLM doesn't know that `/admin` returned 403 (access control), that `.git/HEAD` exists (source exposure), or that the `Server` header changed between requests (multiple backends).

### 1.2 Secondary problem: sequential execution

The main loop (`agent.go:Run()`) is sequential: build context → identify gap → select tool → run tool → parse → store → repeat. A 5-minute nmap scan blocks all other work. This is real, but solving it without solving the intelligence gap produces a fast-but-blind agent.

### 1.3 Goals

1. **Know to go further** — when any tool finds something unexpected, the agent should recognize it and pivot (run git-dumper, test default creds, explore the admin panel, etc.)
2. **Not wasteful with tokens** — compress context, only give each agent what it needs
3. **No constraints** — the agent should handle any target type without being limited to predefined pipelines
4. **Don't skip important steps** — modes (pentest, bounty, ctf, recon) ensure coverage; the system should preserve this safety net
5. **Parallel when beneficial** — independent workstreams should run concurrently

---

## 2. Current architecture (relevant to this design)

### 2.1 Main loop (`agent.go:Run()`)

Sequential `for {}` loop:

```
Context refresh → Gap heuristic → Done check → Circuit breaker →
  (early: concurrent bootstrap) → LLM tool select → Guardrails →
  Tool run (with retry) → Parse → Store → Yield track → Cost update
```

Key state on the `Agent` struct (all mutable, NOT goroutine-safe except where noted):

| Field | Type | Thread-safety |
|-------|------|---------------|
| `currentGap` | `string` | Not safe |
| `lastCostTotal` | `float64` | Not safe |
| `failTracker` | `*failureTracker` | Internal mutex |
| `yieldTracker` | `*yieldTracker` | Internal mutex |
| `Events` | `chan Event` | Buffered channel, safe |

### 2.2 Iteration pipeline (`iteration.go`)

`executeIteration()` is the reusable unit: select → guardrails → run → parse → store → yield. Already extracted from `Run()` in Phase 0. Both legacy loop and future sub-agents call it.

### 2.3 Gap heuristic (`decider.go`)

`IdentifyGap()` walks the priority chain for the target type and mode. Returns the first entity type with zero count, or a ratio gap (10:1+ between adjacent chain items). Falls back to deepening the last chain item.

Priority chains per mode: `priorityChains` (recon), `pentestChains`, `bountyChains`, `ctfChains`. Each maps `TargetType` → `[]string` (entity types in priority order).

### 2.4 Tool selection (`agent.go:405-473`)

Hybrid: the cheap LLM sees ALL available tools (not just gap tools). The gap is a soft hint. If the LLM hallucinates a tool name, it falls back to gap tools. This preserves LLM agency while ensuring progress.

### 2.5 Raw review (`agent.go:496-559`)

Per-manifest LLM review of raw output. Smart tier. Conditional triggers. Returns `[]RawReviewFinding` which become additional `store.Finding` entries. Currently the only intelligence layer, but hobbled by small sample size and lack of context about available tools.

### 2.6 Thread-safe infrastructure

| Component | Thread-safety | Notes |
|-----------|--------------|-------|
| LLM Router | Mutex on cost tracking + client map | Safe for concurrent use |
| SQLite Store | WAL mode + busy_timeout=5000 | Concurrent reads OK; writes serialized |
| Rate Limiter | Semaphore + per-tool cooldowns | Designed for concurrent tool execution |
| Tool Runner | Stateless per-call | Safe for concurrent use |
| Parser Engine | Stateless per-call | Safe for concurrent use |
| Failure Tracker | Internal mutex | Safe for concurrent use |
| Yield Tracker | Internal mutex | Safe for concurrent use |

---

## 3. Architecture overview

Two concerns, one system:

```
┌──────────────────────────────────────────────────────┐
│  BACKBONE (claw-code patterns)                       │
│                                                      │
│  Task Registry ─── Sub-Agent ─── Coordinator         │
│  (CRUD lifecycle)  (scoped memory   (orchestration,  │
│                     turn loop,       gap monitoring,  │
│                     stop reasons,    budget,          │
│                     tool restriction) findings bus)   │
│                                                      │
│  Context Compaction (sliding window on agent memory)  │
├──────────────────────────────────────────────────────┤
│  INTELLIGENCE (security secret sauce)                │
│                                                      │
│  L1: Output-Type     L2: Discovery    L3: Gap-       │
│      Intelligence        Engine           Reactive   │
│      Profiles            (pivot           Parallelism│
│      (LLM-guided         decisions,      (signals →  │
│       signal detect)      action queue)   gaps →     │
│                                           agents)    │
└──────────────────────────────────────────────────────┘
```

**The backbone is the engine. The intelligence layers are the secret sauce.**

The backbone provides production-grade agent infrastructure — task lifecycle, scoped memory, budget control, context management. These patterns come from Claude Code's architecture (see `docs/CLAW_CODE_ARCHITECTURE_ANALYSIS.md`) and are proven at scale.

The intelligence layers make Zoidberg a world-class security agent. They're what distinguish it from a generic tool-chaining framework. Each layer works standalone and improves the agent incrementally.

**All LLM prompts are stored in `config.yaml`** under the `intelligence.prompts` section. This means every system prompt, guidance string, and example list can be tuned without recompiling. See Section 11 for the full config schema.

---

## 4. Intelligence Layer 1: Output-Type Intelligence Profiles

### 4.1 Concept

Every tool produces a certain *type* of output — web crawl data, port scan results, HTTP responses, DNS records, etc. Each output type has characteristic signals that indicate interesting discoveries. These signals are NOT tool-specific (katana and waybackurls both produce `web_crawl` output) and NOT hardcoded regexes (the LLM generalizes from examples to catch novel signals).

### 4.2 Output type mapping

Output types are derived from the tool manifest's `produces` and `tags` fields:

| Output Type | Derived From | Tools |
|---|---|---|
| `web_crawl` | produces: endpoint, tags: [web, crawl] | katana, waybackurls, waymore, webscope |
| `http_response` | produces: technology, tags: [web, active/http] | httpx, curl, wget, headless chrome, browser MCP |
| `web_screenshot` | produces: screenshot, tags: [web, visual] | web screenshot MCP |
| `port_scan` | produces: port/service, tags: [network, ports] | nmap, naabu |
| `dns_resolve` | produces: ip/domain, tags: [dns] | dnsx, subfinder, subscope |
| `vuln_scan` | produces: vulnerability, tags: [vuln] | nuclei |
| `source_analysis` | produces: secret/vulnerability, tags: [code] | trufflehog, semgrep, pip-audit |
| `fuzz` | produces: endpoint, tags: [fuzz] | ffuf, gobuster, feroxbuster |

A tool's output type is determined by a simple priority match on its manifest metadata. Each tool maps to exactly one output type. New tools automatically get an output type from their manifest.

### 4.3 Intelligence profile format

Each output type has an intelligence profile. The profile's **guidance, examples, and priorities** are all stored in `config.yaml` (see Section 11) so they can be tuned without code changes.

```go
// internal/agent/intelligence.go

// OutputTypeProfile defines what to look for in a specific type of tool output.
// Guidance, Examples, and Priorities are loaded from config.yaml.
type OutputTypeProfile struct {
    OutputType   string   `yaml:"output_type"`
    Guidance     string   `yaml:"guidance"`
    Examples     []string `yaml:"examples"`
    Priorities   []string `yaml:"priorities"`
}

// Signal is a classified finding from intelligence analysis.
type Signal struct {
    SignalType  string `json:"signal_type"`
    Value       string `json:"value"`
    Source      string `json:"source"`
    Confidence  string `json:"confidence"`
    Priority    int    `json:"priority"`
    Context     string `json:"context"`
}
```

### 4.4 Execution model

After `parser.Extract()` completes in `executeIteration()`, Layer 1 runs:

```go
// analyzeOutputSignals runs output-type intelligence analysis on tool results.
func (a *Agent) analyzeOutputSignals(
    ctx context.Context,
    manifest *tools.ToolManifest,
    result *tools.RunResult,
    existingFindings []store.Finding,
) ([]Signal, error) {
    profile := a.getOutputProfile(manifest) // maps manifest → output type → profile from config
    if profile == nil {
        return nil, nil
    }

    sample := sampleRawOutput(result.Stdout, "head_tail", 3000)
    parsedSummary := summarizeParsedFindings(existingFindings)

    // All prompt text comes from config — the Go code is just assembly
    prompt := fmt.Sprintf(
        a.config.Intelligence.Prompts.SignalAnalysis, // format string from config
        profile.OutputType, manifest.Name,
        profile.Guidance,
        strings.Join(profile.Examples, "\n"),
        strings.Join(profile.Priorities, "\n"),
        parsedSummary,
        string(sample),
    )

    messages := []llm.Message{
        {Role: "system", Content: a.config.Intelligence.Prompts.SignalAnalysisSystem},
        {Role: "user", Content: prompt},
    }

    signals, err := llm.CompleteStructured[[]Signal](ctx, a.router, "cheap", messages)
    if err != nil {
        return nil, err
    }
    return signals, nil
}
```

### 4.5 Signal storage

Signals are stored as enriched findings in the existing `findings` table:

```go
for _, sig := range signals {
    findings = append(findings, store.Finding{
        EntityType: sig.SignalType,  // "source_exposure", "cms_wordpress", etc.
        Value:      sig.Value,
        SourceTool: manifest.Name + "/intelligence",
        Confidence: sig.Confidence,
        Metadata:   fmt.Sprintf(`{"priority":%d,"context":%q}`, sig.Priority, sig.Context),
    })
}
```

The existing schema supports this — `entity_type` is freeform TEXT, `metadata` is freeform JSON. No schema changes needed.

### 4.6 Cost

~$0.005 per tool run with Haiku. For a 40-iteration session: ~$0.20 total. This replaces the current `llm_review` which costs ~$0.02-0.05 per invocation (smart tier) but runs much less frequently.

**Net effect**: Slightly higher total LLM cost, dramatically better signal detection on every single tool run instead of only on conditional triggers.

### 4.7 Replaces current raw review

Layer 1 replaces `shouldReviewRaw()` and `reviewRaw()` in `agent.go`. The current system:
- Runs conditionally (trigger-based per manifest)
- Uses smart tier (expensive)
- Gets no context about available tools or existing findings
- Returns generic `RawReviewFinding` with no priority or signal classification

Layer 1:
- Runs on every tool completion (always-on)
- Uses cheap tier (Haiku — 10x cheaper)
- Gets output-type-specific guidance with concrete examples
- Gets a summary of what parsers already found (no duplication)
- Returns classified signals with priority and context
- All prompt text tunable via `config.yaml`

---

## 5. Intelligence Layer 2: Discovery Engine

### 5.1 Concept

Layer 1 detects signals. Layer 2 decides what to *do* about them. The Discovery Engine is a context-aware decision maker that generates pivot actions — "we found .git/HEAD, run git-dumper" or "MySQL on 3306 with no auth, try default creds."

### 5.2 Action suggestions

```go
// ActionSuggestion is a pivot action recommended by the Discovery Engine.
type ActionSuggestion struct {
    Tool         string            `json:"tool"`
    Args         map[string]string `json:"args"`
    Reason       string            `json:"reason"`
    Priority     int               `json:"priority"`
    SignalSource string            `json:"signal_source"`
}
```

### 5.3 When it runs

The Discovery Engine runs after Layer 1, only when **high-priority signals** (priority ≤ configured threshold) are detected. This keeps cost low — most tool runs won't produce critical signals.

```go
func (a *Agent) evaluateDiscovery(
    ctx context.Context,
    signals []Signal,
    agentCtx *AgentContext,
) ([]ActionSuggestion, error) {
    highPriority := filterByPriority(signals, a.config.Intelligence.SignalPriorityThreshold)
    if len(highPriority) == 0 {
        return nil, nil
    }

    toolDescriptions := formatToolDescriptions(agentCtx.ToolIndex)

    // All prompt text comes from config
    prompt := fmt.Sprintf(
        a.config.Intelligence.Prompts.DiscoveryEngine, // format string from config
        formatSignals(highPriority),
        formatCurrentState(agentCtx),
        toolDescriptions,
    )

    messages := []llm.Message{
        {Role: "system", Content: a.config.Intelligence.Prompts.DiscoveryEngineSystem},
        {Role: "user", Content: prompt},
    }

    actions, err := llm.CompleteStructured[[]ActionSuggestion](ctx, a.router, "cheap", messages)
    if err != nil {
        return nil, err
    }

    return validateActions(actions, agentCtx.ToolIndex), nil
}
```

### 5.4 Action queue integration

Suggested actions are placed in a priority queue on the agent:

```go
type Agent struct {
    // ... existing fields ...
    actionQueue  *ActionQueue
}

type ActionQueue struct {
    mu      sync.Mutex
    actions []ActionSuggestion // sorted by priority (1=highest)
}

func (q *ActionQueue) Push(actions ...ActionSuggestion) { ... }
func (q *ActionQueue) Pop() (ActionSuggestion, bool) { ... }
func (q *ActionQueue) Len() int { ... }
```

The `selectTool()` function checks the action queue BEFORE calling the LLM:

```go
func (a *Agent) selectTool(ctx context.Context, agentCtx *AgentContext, gap *GapAnalysis) (*ToolDecision, error) {
    // CHECK ACTION QUEUE FIRST — discovery-driven pivots take priority
    if action, ok := a.actionQueue.Pop(); ok {
        log.Printf("[agent] Discovery pivot: %s — %s", action.Tool, action.Reason)
        return &ToolDecision{
            Tool:   action.Tool,
            Args:   action.Args,
            Reason: fmt.Sprintf("[DISCOVERY] %s (signal: %s)", action.Reason, action.SignalSource),
        }, nil
    }

    // Normal LLM-based selection (existing code)
    // ...
}
```

**Token savings**: When the action queue has entries, no LLM call is made for tool selection. The discovery pivot is free after the initial Discovery Engine call.

### 5.5 Cost

~$0.01 per invocation with Haiku. Only runs when high-priority signals are found (estimated 1-5 times per session). Total cost: ~$0.01-0.05 per session.

---

## 6. Intelligence Layer 3: Gap-Reactive Parallelism

### 6.1 Concept

Signals from Layer 1 create new entity types in the store (e.g., `source_exposure`, `cms_wordpress`, `database_exposed`). These entity types have findings but no coverage — no tools have been run specifically for them. The gap system should recognize these as real gaps and the coordinator should spawn sub-agents to investigate them in parallel with the main loop.

### 6.2 Extending the gap system

Currently, `IdentifyGap()` only walks hardcoded priority chains. New entity types from signals are invisible. The fix is a two-pass gap identification:

```go
func IdentifyGapExtended(ctx *AgentContext, registry *tools.Registry) *GapAnalysis {
    // Pass 1: Normal priority chain walk (existing behavior)
    gap := IdentifyGap(ctx, registry)

    // Pass 2: Check for signal-derived entity types with no coverage
    chainTypes := allChainTypes(ctx.Mode)
    for entityType, count := range ctx.EntityCounts {
        if chainTypes[entityType] {
            continue // already in a chain, handled by Pass 1
        }
        if count > 0 {
            available := registry.ToolsForGap(entityType)
            if len(available) > 0 {
                return &GapAnalysis{
                    GapType:      entityType,
                    Reason:       fmt.Sprintf("signal-detected %s (%d findings, no coverage)", entityType, count),
                    Available:    toolNames(available),
                    EntityCounts: ctx.EntityCounts,
                    Reactive:     true, // new field: marks this as a reactive gap
                }
            }
        }
    }

    return gap
}
```

### 6.3 When parallelism kicks in

The coordinator monitors for reactive gaps. When one appears:

1. Check if the main agent is busy with a long-running tool
2. If yes, spawn a sub-agent for the reactive gap (parallel investigation)
3. If no, let the main agent handle it (the action queue from Layer 2 already does this)

This means parallelism is **demand-driven**, not planned. The agent runs sequentially by default and only goes parallel when discoveries create independent workstreams.

---

## 7. Backbone: Task Registry

The task registry provides CRUD lifecycle management for all agents (main and sub). Inspired by Claude Code's `TaskCreate/Get/List/Update/Output/Stop` tools (see `docs/CLAW_CODE_ARCHITECTURE_ANALYSIS.md`, Section 13).

```go
// internal/agent/task_registry.go

type TaskState string

const (
    TaskPending   TaskState = "pending"
    TaskRunning   TaskState = "running"
    TaskComplete  TaskState = "complete"
    TaskFailed    TaskState = "failed"
    TaskCancelled TaskState = "cancelled"
)

type StopReason string

const (
    StopCompleted    StopReason = "completed"
    StopBudget       StopReason = "budget_exhausted"
    StopMaxTurns     StopReason = "max_turns"
    StopGapClosed    StopReason = "gap_closed"
    StopToolsExhaust StopReason = "tools_exhausted"
    StopCancelled    StopReason = "cancelled"
    StopStagnation   StopReason = "stagnation"
)

type Task struct {
    ID          string
    AgentID     string
    GapType     string
    State       TaskState
    StopReason  StopReason
    CreatedAt   time.Time
    StartedAt   time.Time
    FinishedAt  time.Time
    Findings    int
    Iterations  int
    LastTool    string
    Error       error
    Output      []TaskOutput
    cancel      context.CancelFunc
}

type TaskOutput struct {
    Tool     string
    Findings int
    Duration time.Duration
    Error    string
}

type TaskRegistry struct {
    mu    sync.RWMutex
    tasks map[string]*Task
    seq   int
}

func (tr *TaskRegistry) TaskCreate(gapType string) string
func (tr *TaskRegistry) TaskGet(taskID string) (*Task, error)
func (tr *TaskRegistry) TaskList(filter ...TaskState) []*Task
func (tr *TaskRegistry) TaskUpdate(taskID string, update func(*Task)) error
func (tr *TaskRegistry) TaskOutput(taskID string, output TaskOutput) error
func (tr *TaskRegistry) TaskStop(taskID string, reason StopReason) error
func (tr *TaskRegistry) Summary() TaskRegistrySummary
```

---

## 8. Backbone: Sub-Agent with Scoped Memory

Each sub-agent is a focused worker with its own memory scope and turn loop. Modeled after Claude Code's `forkSubagent` + `agentMemory` pattern.

### 8.1 SubAgent struct

```go
// internal/agent/subagent.go

type SubAgent struct {
    id          string
    taskID      string
    gapType     string
    coordinator *Coordinator
    sessionID   string

    // Agent-scoped state (NOT shared)
    memory      *AgentMemory
    tools       []string          // available tools (filtered by gap relevance)
    turnCount   int
    maxTurns    int

    // Action queue (discovery-driven pivots local to this agent)
    actionQueue *ActionQueue

    ctx         context.Context
    cancel      context.CancelFunc
}
```

### 8.2 Scoped memory

```go
type AgentMemory struct {
    ToolHistory  []ToolHistoryEntry
    Decisions    []string
    Findings     []string
    Signals      []Signal

    CompactAfter int // default: 8 turns
}

type ToolHistoryEntry struct {
    Turn     int
    Tool     string
    Args     string
    Findings int
    Duration time.Duration
    Error    string
}

func (m *AgentMemory) Snapshot() AgentMemorySnapshot
func (m *AgentMemory) Compact() string // summarize + truncate old entries
```

### 8.3 Turn loop

```go
func (sa *SubAgent) Run() error {
    sa.coordinator.taskRegistry.TaskUpdate(sa.taskID, func(t *Task) {
        t.State = TaskRunning
        t.StartedAt = time.Now()
    })

    defer sa.finalize()

    for sa.turnCount < sa.maxTurns {
        select {
        case <-sa.ctx.Done():
            sa.setStopReason(StopCancelled)
            return sa.ctx.Err()
        default:
        }

        if sa.coordinator.isBudgetExhausted() {
            sa.setStopReason(StopBudget)
            return nil
        }

        // Compact memory periodically
        if sa.turnCount > 0 && sa.turnCount%sa.memory.CompactAfter == 0 {
            sa.memory.Compact()
        }

        sa.turnCount++

        // Select tool (checks action queue first, then LLM)
        decision, err := sa.selectTool()
        if err != nil {
            sa.setStopReason(StopToolsExhaust)
            break
        }

        // Execute tool
        result := sa.executeTool(decision)

        // Layer 1: Analyze output signals
        signals := sa.analyzeSignals(result)
        sa.memory.Signals = append(sa.memory.Signals, signals...)

        // Layer 2: Discovery engine (if high-priority signals)
        actions := sa.evaluateDiscovery(signals)
        sa.actionQueue.Push(actions...)

        // Record + notify
        sa.recordResult(decision, result)
        sa.notifyCoordinator(result)

        // Check gap closure
        if sa.isGapClosed() {
            sa.setStopReason(StopGapClosed)
            break
        }

        // Prune exhausted tools
        sa.pruneTools()
        if len(sa.tools) == 0 {
            sa.setStopReason(StopToolsExhaust)
            break
        }
    }

    if sa.turnCount >= sa.maxTurns {
        sa.setStopReason(StopMaxTurns)
    }
    return nil
}
```

### 8.4 Tool restriction (simple_mode equivalent)

Sub-agents only receive tools relevant to their gap type. This isn't a permission system — it's efficiency. A sub-agent investigating `source_exposure` shouldn't see port scanning tools.

```go
func toolsForSubAgent(gapType string, registry *tools.Registry) []string {
    available := registry.ToolsForGap(gapType)
    names := make([]string, len(available))
    for i, t := range available {
        names[i] = t.Name
    }
    return names
}
```

---

## 9. Backbone: Coordinator

The coordinator is reactive, not plan-driven. It monitors for signals and gaps, spawns sub-agents when parallel work is identified, and enforces budget.

### 9.1 Structure

```go
// internal/agent/coordinator.go

type Coordinator struct {
    // Shared infrastructure (all thread-safe)
    router       *llm.Router
    registry     *tools.Registry
    runner       *tools.Runner
    parser       *tools.ParserEngine
    store        *store.Store
    config       *config.Config
    promptsDir   string

    // Shared tracking
    failTracker  *failureTracker
    yieldTracker *yieldTracker

    // Task lifecycle
    taskRegistry *TaskRegistry

    // Inter-agent communication
    findingsBus  chan FindingEvent

    // Events for UI
    Events       chan Event
}

type FindingEvent struct {
    TaskID     string
    AgentID    string
    GapType    string
    EntityType string
    Count      int
    ToolName   string
    Signals    []Signal
    Timestamp  time.Time
}
```

### 9.2 Coordinator lifecycle

```go
func (c *Coordinator) Run(ctx context.Context, sessionID string) error {
    // Start findings monitor
    monitorCtx, monitorCancel := context.WithCancel(ctx)
    defer monitorCancel()
    go c.monitorFindings(monitorCtx)

    // Register main agent in task registry
    mainTaskID := c.taskRegistry.TaskCreate("main")

    // Create main agent (runs the normal loop with intelligence layers)
    mainAgent := c.createMainAgent(sessionID, mainTaskID)

    // Main loop
    for {
        select {
        case <-ctx.Done():
            return ctx.Err()
        default:
        }

        if c.isBudgetExhausted() {
            c.Events <- Event{Type: "budget_exhausted"}
            return nil
        }

        // Run one iteration of the main agent
        result := mainAgent.runIteration(ctx)

        // Check for reactive gaps (signal-derived entity types)
        reactiveGaps := c.findReactiveGaps(sessionID)
        for _, gap := range reactiveGaps {
            if !c.hasActiveAgentForGap(gap.GapType) {
                c.spawnSubAgent(ctx, sessionID, gap)
            }
        }

        // Check done
        if mainAgent.isDone(ctx) {
            c.Events <- Event{Type: "done", Data: "objective_met"}
            break
        }
    }

    // Wait for all sub-agents to complete
    c.waitForSubAgents()
    return nil
}
```

### 9.3 Findings monitor

```go
func (c *Coordinator) monitorFindings(ctx context.Context) {
    for {
        select {
        case finding := <-c.findingsBus:
            c.Events <- Event{Type: "finding", Data: finding}

            if c.isBudgetExhausted() {
                for _, task := range c.taskRegistry.TaskList(TaskRunning) {
                    c.taskRegistry.TaskStop(task.ID, StopBudget)
                }
            }

        case <-ctx.Done():
            return
        }
    }
}
```

### 9.4 Backward compatibility

When `subagent.enabled: false` (default), the coordinator wraps the existing `Agent.Run()` loop. Intelligence layers (L1 and L2) still work — they're integrated into `executeIteration()`. Only Layer 3 (parallelism) requires the coordinator.

---

## 10. Context for sub-agents (token efficiency)

Each sub-agent builds a **scoped context** — only the information relevant to its gap type:

```go
func (sa *SubAgent) buildScopedContext(session *store.Session) (*AgentContext, error) {
    ctx := &AgentContext{
        Target:    session.Target,
        Mode:      session.Mode,
        Objective: fmt.Sprintf("Investigate %s findings", sa.gapType),

        // Only entity counts relevant to this gap
        EntityCounts: sa.relevantEntityCounts(session),

        // Only notable items for this gap type
        NotableItems: sa.relevantNotables(session),

        // Only tools for this gap
        ToolIndex: sa.scopedToolIndex(),

        // Agent's own history (from scoped memory, not global)
        RecentRuns: sa.memory.RecentRuns(),
    }
    return ctx, nil
}
```

This is the real token savings — a sub-agent investigating `source_exposure` doesn't need to know about 200 endpoints or 50 domains. It needs the `.git/HEAD` URL, the tools that can investigate it, and its own execution history.

---

## 11. Configuration

All LLM prompts and intelligence tuning live in `config.yaml`. This is the core of the "secret sauce" — tunable without recompiling.

```yaml
# config.yaml additions
agent:
  # ... existing fields ...

  # Intelligence layers
  intelligence:
    enabled: true                       # false = no signal analysis, legacy behavior
    output_profiles: true               # Layer 1: output-type intelligence profiles
    discovery_engine: true              # Layer 2: pivot action suggestions
    signal_priority_threshold: 2        # Layer 2 only runs for signals at or below this priority
    min_output_bytes: 100               # skip Layer 1 if raw output is smaller than this

    # Output type profiles — guidance for the LLM on what to look for
    # Each profile maps to an output category (not a specific tool)
    profiles:
      web_crawl:
        # Tools: katana, waybackurls, waymore, webscope
        guidance: |
          Analyze this web crawl output for signals the structural parsers missed.
          Look beyond individual URLs — consider patterns across the full output.
          This covers active crawlers (katana, webscope), passive/historical sources
          (waybackurls, waymore), and compound discovery tools.
        examples:
          - "Path patterns indicating source exposure: .git/, .svn/, .env, .DS_Store, backup files (.bak, .old, ~)"
          - "CMS signatures: /wp-admin, /wp-content, /administrator, /user/login (Drupal)"
          - "API patterns: /api/v1, /graphql, /swagger, /openapi.json, /rest/"
          - "Authentication surfaces: /login, /auth, /oauth, /sso, /saml"
          - "Configuration exposure: /phpinfo.php, /server-status, /debug, /elmah.axd"
          - "Response code patterns: clusters of 403s suggesting ACL-protected areas"
          - "Path structure changes suggesting different backends (e.g., /app1/* vs /app2/*)"
          - "File extensions suggesting technology stack: .aspx, .jsp, .php, .cgi"
          - "Parameter patterns suggesting injection points: id=, file=, path=, url=, redirect="
          - "Historical URLs (waymore) revealing deprecated endpoints still accessible"
          - "Archived versions of pages with credentials or secrets removed from current version"
        priorities:
          - "Source control exposure (.git/HEAD, .svn/entries) — CRITICAL: enables source code dump"
          - "Environment files (.env, .env.bak, web.config) — CRITICAL: may contain secrets"
          - "Admin panels with weak access control (200/302 on /admin) — HIGH"
          - "GraphQL/Swagger endpoints — HIGH: full API documentation exposure"
          - "Deprecated API versions still responding — HIGH: may lack current security controls"

      http_response:
        # Tools: httpx, curl, wget, headless chrome, browser MCP
        guidance: |
          Analyze HTTP response data for intelligence signals.
          Pay attention to headers, status codes, response body patterns, and
          rendered content. This covers lightweight HTTP clients (curl, wget, httpx),
          headless browsers (chrome, browser MCP) that execute JavaScript and
          capture dynamic content, and HTTP probing tools.
        examples:
          - "Server header changes between requests indicating reverse proxy or multiple backends"
          - "Technology fingerprints in headers: X-Powered-By, X-AspNet-Version, X-Generator"
          - "Security header gaps: missing CSP, HSTS, X-Frame-Options"
          - "Cookie patterns: session tokens, CSRF tokens, debug cookies"
          - "Error messages revealing framework/version (stack traces, debug pages)"
          - "Redirect chains suggesting SSO or authentication middleware"
          - "Cache headers revealing CDN or proxy infrastructure"
          - "JavaScript-rendered content only visible to headless browsers (SPAs, dynamic forms)"
          - "Client-side authentication logic or hardcoded tokens in rendered DOM"
          - "WebSocket connections initiated by JavaScript (visible in browser but not curl)"
          - "Differences between curl/wget response and browser-rendered response indicating JS-dependent content"
        priorities:
          - "Debug/verbose error modes enabled — HIGH: information disclosure"
          - "Default credentials or auth bypass indicators — CRITICAL"
          - "CORS misconfiguration (Access-Control-Allow-Origin: *) — HIGH"
          - "Client-side secrets visible in rendered DOM — CRITICAL"

      web_screenshot:
        # Tools: web screenshot MCP
        guidance: |
          Analyze web page screenshot data for visual intelligence signals.
          Screenshots capture what the user sees — login pages, admin panels,
          error screens, and visual indicators that text-based tools miss.
        examples:
          - "Login or authentication pages indicating protected areas"
          - "Admin/dashboard interfaces with visible data or controls"
          - "Default installation pages (IIS welcome, Apache test, Tomcat manager)"
          - "Error pages revealing stack traces, framework versions, or file paths"
          - "Directory listing pages indicating misconfigured web servers"
          - "CMS admin panels (WordPress, Joomla, Drupal) with version indicators"
          - "Captcha or WAF challenge pages indicating protection mechanisms"
          - "Certificate warnings or SSL/TLS error indicators"
          - "Maintenance or 'coming soon' pages with leaked infrastructure details"
        priorities:
          - "Exposed admin panel with no authentication gate — CRITICAL"
          - "Default installation / setup wizard still accessible — HIGH"
          - "Error page with stack trace or file paths — HIGH"
          - "Directory listing enabled — HIGH"

      port_scan:
        # Tools: nmap, naabu, masscan
        guidance: |
          Analyze port scan results for security-relevant signals.
          Consider the combination of open ports and services, not just individual entries.
        examples:
          - "Database ports exposed externally: 3306 (MySQL), 5432 (PostgreSQL), 27017 (MongoDB), 6379 (Redis)"
          - "Management interfaces: 8080 (admin), 9090 (monitoring), 8443 (management HTTPS)"
          - "Legacy/insecure protocols: FTP (21), Telnet (23), SNMP (161), SMB (445)"
          - "Service version strings revealing known vulnerable versions"
          - "Unusual high ports suggesting custom applications or backdoors"
          - "Multiple web servers on different ports suggesting microservices or containers"
          - "Filtered ports indicating firewall presence — compare with open ports for ACL mapping"
        priorities:
          - "Database with no authentication (MongoDB, Redis, Elasticsearch) — CRITICAL"
          - "Known vulnerable service version — HIGH"
          - "Management interface exposed (Jenkins, Grafana, phpMyAdmin) — HIGH"

      dns_resolve:
        # Tools: dnsx, subfinder, subscope, amass
        guidance: |
          Analyze DNS resolution data for infrastructure intelligence.
          Look for patterns in naming, IP allocation, and record types.
        examples:
          - "CNAME chains revealing cloud provider (*.cloudfront.net, *.azurewebsites.net)"
          - "Subdomain naming patterns suggesting environments: dev, staging, qa, internal, vpn"
          - "IP clustering suggesting shared hosting or CDN"
          - "Wildcard DNS records (all subdomains resolve)"
          - "Dangling CNAME records (subdomain takeover candidates)"
          - "Mail records revealing email provider and potential for phishing"
          - "TXT records with SPF/DMARC misconfigurations"
        priorities:
          - "Dangling CNAME / potential subdomain takeover — CRITICAL"
          - "Internal/dev/staging environments exposed — HIGH"
          - "Zone transfer possible — HIGH"

      vuln_scan:
        # Tools: nuclei, nikto
        guidance: |
          Analyze vulnerability scan results for accuracy and exploitability.
          Distinguish between confirmed vulnerabilities and false positives.
        examples:
          - "Multiple vulnerabilities on the same service suggesting unpatched system"
          - "Authentication bypass vulnerabilities"
          - "Remote code execution (RCE) findings"
          - "Information disclosure vulnerabilities that chain with other findings"
          - "Default credential findings"
          - "Missing security patches indicated by version detection"
        priorities:
          - "Confirmed RCE — CRITICAL"
          - "Authentication bypass — CRITICAL"
          - "Default credentials confirmed — CRITICAL"
          - "SQL injection confirmed — HIGH"

      source_analysis:
        # Tools: trufflehog, semgrep, pip-audit, git-dumper
        guidance: |
          Analyze source code analysis output for security findings.
          Consider the context and severity of each finding.
        examples:
          - "Hardcoded secrets: API keys, database passwords, JWT secrets"
          - "Vulnerable dependencies with known CVEs"
          - "Injection vulnerabilities in source (SQL, command, LDAP)"
          - "Insecure cryptographic usage (weak algorithms, hardcoded IVs)"
          - "Debug/test code left in production"
          - "Insecure deserialization patterns"
        priorities:
          - "Hardcoded production secrets — CRITICAL"
          - "Known CVE in dependency with public exploit — HIGH"
          - "RCE-class source vulnerability — HIGH"

      fuzz:
        # Tools: ffuf, gobuster, feroxbuster, wfuzz
        guidance: |
          Analyze fuzzing results for significant discoveries.
          Focus on response code patterns and content length anomalies.
        examples:
          - "Status code 200 on sensitive paths (admin, config, backup)"
          - "Content length anomalies suggesting different responses (hidden content)"
          - "302 redirects to login pages (authenticated content exists)"
          - "500 errors suggesting server-side processing (potential injection points)"
          - "Response time anomalies suggesting backend processing differences"
        priorities:
          - "Admin/config paths returning 200 — HIGH"
          - "Backup files found (.sql, .tar.gz, .zip) — CRITICAL"
          - "Source code files accessible (.php.bak, .java, .py) — CRITICAL"

    # LLM prompts — all tunable, no prompt text hardcoded in Go
    prompts:
      # Layer 1: Signal analysis
      signal_analysis_system: |
        You are a security signal analyst. Identify significant findings in tool
        output that automated parsers missed. Be precise and avoid false positives.
        Return only a JSON array of signals.

      signal_analysis: |
        Output type: %s (tool: %s)

        GUIDANCE:
        %s

        EXAMPLES OF SIGNALS TO LOOK FOR:
        %s

        PRIORITY INDICATORS (trigger immediate follow-up):
        %s

        ALREADY EXTRACTED BY PARSERS (do not duplicate):
        %s

        RAW OUTPUT SAMPLE:
        %s

        Return a JSON array of signals. Each signal:
        {"signal_type": "...", "value": "...", "confidence": "high|medium|low",
         "priority": 1-4, "context": "why this matters"}
        Only report genuinely novel signals not already captured by parsers.

      # Layer 2: Discovery engine
      discovery_engine_system: |
        You are a security operations expert. Given detected signals from
        reconnaissance, recommend specific follow-up objectives. Be precise
        about what needs to happen next. Describe objectives, not specific
        tools — the agent will select the best available tool for each
        objective. Only recommend objectives achievable with the available tools.

      discovery_engine: |
        HIGH-PRIORITY SIGNALS DETECTED:
        %s

        CURRENT STATE:
        %s

        AVAILABLE TOOLS (grouped by capability):
        %s

        Based on these signals, what specific follow-up objectives should the agent pursue?
        For each objective, describe the goal and any required parameters.
        Return a JSON array of actions:
        {"objective": "...", "args": {...}, "reason": "...", "priority": 1-3,
         "signal_source": "..."}
        Focus on objectives, not tool names. The agent will select the best tool.

  # Sub-agent configuration
  subagent:
    enabled: false                      # false = sequential with intelligence layers only
    max_concurrent_agents: 3            # max sub-agents running simultaneously
    per_agent_max_iterations: 10        # max tool runs per sub-agent
    tool_select_strategy: "llm"         # "llm" or "heuristic"
    fallback_to_sequential: true        # if coordinator fails, run legacy loop
    memory_compact_after_turns: 8       # compact agent memory after N turns
```

---

## 12. Migration strategy

### Phase 0: Preparation — COMPLETE

1. **[DONE]** Extract `Agent.Run()` internals into `iteration.go`
2. **[DONE]** Add `PRAGMA busy_timeout=5000` to `store.New()`

### Phase 1: Layer 1 — Output-Type Intelligence Profiles

3. Add `intelligence` config section to `config.go` with profile/prompt structs
4. Implement `getOutputProfile()` — maps tool manifest → output type using manifest tags/produces
5. Implement `analyzeOutputSignals()` — cheap LLM signal detection using config prompts
6. Hook into `executeIteration()` after `parser.Extract()`, before `store.SaveFindings()`
7. Store signals as enriched findings
8. Test: run a session, verify signals are detected and stored

**Immediate value**: Better signal detection on every tool run. No parallelism needed.

### Phase 2: Layer 2 — Discovery Engine

9. Implement `ActionSuggestion` and `ActionQueue`
10. Implement `evaluateDiscovery()` — cheap LLM pivot recommendations using config prompts
11. Integrate action queue into `selectTool()` (check queue before LLM call)
12. Test: verify that a `.git/HEAD` signal triggers a git-dumper suggestion

**Immediate value**: Agent now pivots on discoveries. Still sequential, but intelligent.

### Phase 3: Backbone — Task Registry + Sub-Agent + Coordinator

13. Create `task_registry.go` with full CRUD + unit tests
14. Create `subagent.go` with `SubAgent`, `AgentMemory`, turn loop
15. Create `coordinator.go` with reactive lifecycle
16. Add `subagent` config section to `config.yaml` and `config.go`
17. Add coordinator event types for UI

### Phase 4: Layer 3 — Gap-Reactive Parallelism

18. Implement `IdentifyGapExtended()` with signal-derived gap detection
19. Implement `buildScopedContext()` for per-agent context isolation
20. Wire coordinator to spawn sub-agents on reactive gaps
21. Integration testing — compare parallel vs sequential for same targets
22. Add findings bus + monitor goroutine

### Phase 5: Polish

23. Reflection integration (optional)
24. Write queue if SQLite contention is observed
25. Agent memory persistence for session resume
26. Tune configuration defaults based on real-world testing
27. Update `ARCHITECTURE.md`

---

## 13. Risk assessment

| Risk | Likelihood | Impact | Mitigation |
|------|:----------:|:------:|------------|
| LLM signal analysis produces false positives | Medium | Medium | Cheap tier is conservative; priority threshold filters low-confidence signals |
| Discovery Engine suggests unavailable tools | Low | Low | Validation step filters suggestions against available tool list |
| SQLite write contention with parallel agents | Medium | Medium | busy_timeout (done) + optional write queue (Phase 5) |
| Budget overrun with intelligence + parallelism | Low | Medium | Per-check cost is tiny (~$0.005); budget enforcement on every turn |
| Signal-derived entity types pollute gap system | Low | Low | Reactive gaps are separate from chain gaps; only spawn sub-agents for high-priority signals |
| Layer 1 duplicates findings from structural parser | Medium | Low | Prompt explicitly includes parser summary; deduplication in store |
| Sub-agents overwhelm rate limiter | Low | Medium | `max_concurrent_agents` config; rate limiter already supports concurrency |
| Agent memory grows unbounded | Low | Medium | Compaction after N turns (default 8) |

---

## 14. Estimated effort

| Task | Size | Dependencies | Status |
|------|------|-------------|--------|
| Phase 0: Extract reusable functions | Small | None | **DONE** |
| Phase 0: busy_timeout | Tiny | None | **DONE** |
| Phase 1: Config structs for intelligence | Small (0.5 day) | None | TODO |
| Phase 1: Output type profiles + mapping | Medium (1 day) | Config | TODO |
| Phase 1: Signal analysis + hook | Medium (1 day) | Profiles | TODO |
| Phase 1: Signal storage + testing | Small (0.5 day) | Signal analysis | TODO |
| Phase 2: Action queue + discovery engine | Medium (1.5 days) | Phase 1 | TODO |
| Phase 2: selectTool integration | Small (0.5 day) | Action queue | TODO |
| Phase 2: Testing | Small (0.5 day) | Integration | TODO |
| Phase 3: Task registry + tests | Medium (1 day) | None | TODO |
| Phase 3: SubAgent + AgentMemory | Medium (2 days) | Phase 1-2, Registry | TODO |
| Phase 3: Coordinator | Medium (1.5 days) | SubAgent | TODO |
| Phase 3: Config + events | Small (0.5 day) | Coordinator | TODO |
| Phase 4: Extended gap system | Medium (1 day) | Phase 3 | TODO |
| Phase 4: Scoped context | Small (0.5 day) | SubAgent | TODO |
| Phase 4: Integration testing | Medium (2 days) | Phase 4 | TODO |
| Phase 5: Polish + tuning | Medium (2 days) | Phase 4 | TODO |

**Total estimate: ~14-16 days of focused work.**

---

## 15. Open questions

1. **Should output type profiles be YAML files or config entries?** Current design puts them in `config.yaml`. If the list grows large, consider splitting into `config/profiles/*.yaml` loaded at startup. Start with inline config.

2. **Should Layer 1 run on every tool, or skip tools with very low output?** Configurable via `min_output_bytes` (default 100). If raw output is smaller than this, skip signal analysis.

3. **Should the action queue persist across session resume?** If the agent is paused and resumed, should pending discovery actions be replayed? Recommendation: Yes, serialize as part of session state.

4. **Maximum depth for reactive sub-agents.** Should a sub-agent's signals trigger further sub-agents? Recommendation: Not in Phase 4. Limit to one level of sub-agent spawning. Revisit if needed.
