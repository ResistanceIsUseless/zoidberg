# Agentic Design Patterns Guidance for Zoidberg

This document provides guidance on how Zoidberg can adopt patterns from the [Agentic Design Patterns](https://github.com/Mathews-Tom/Agentic-Design-Patterns) repository to improve its agent architecture.

---

## Current State Assessment

Zoidberg is a well-architected autonomous security reconnaissance agent with several agentic patterns already implemented:

| Pattern | Current Implementation |
|---------|----------------------|
| **Prompt Chaining** | Context builder assembles prompts from SQLite data (context.go) |
| **Routing** | Gap heuristic determines next tool selection (decider.go:73-149) |
| **Parallelization** | Concurrent execution of independent tools in early iterations (agent.go:271-361) |
| **Tool Use** | Tool execution via subprocess, structured output |
| **Memory Management** | SQLite-based session and findings storage (store/) |

---

## Recommended Enhancements

### 1. Reflection Pattern (High Priority)

**What it is:** An agent evaluates its own work and uses that evaluation to improve performance. Often implemented as a Producer-Critic model.

**Current state:** Zoidberg has done evaluation but lacks self-reflection on tool execution quality.

**Suggested changes:**

```go
// Add to agent/agent.go or create new file agent/reflection.go

type ReflectionResult struct {
    QualityScore  float64 `json:"quality_score"`
    Issues        []string `json:"issues"`
    Suggestions   []string `json:"suggestions"`
    ShouldRetry   bool     `json:"should_retry"`
}

// After tool execution, add reflection step
func (a *Agent) reflectOnResult(ctx context.Context, result *tools.RunResult, parsed []tools.ParsedFinding) (*ReflectionResult, error) {
    prompt := fmt.Sprintf(`
Analyze this tool execution result:
- Tool: %s
- Exit code: %d
- Duration: %dms
- Findings count: %d
- Parsed entities: %v

Evaluate quality and suggest improvements. Return JSON with quality_score (0-1), issues, suggestions, and should_retry.`,
        result.Tool, result.ExitCode, result.Duration.Milliseconds(), len(parsed), countByType(parsed))

    // Use smart LLM for reflection
    // ...
}
```

**Benefits:** Improved tool selection, better failure recovery, quality assessment of outputs.

---

### 2. Planning Pattern Enhancement (Medium Priority)

**What it is:** Before executing, the agent creates a plan and can revise it based on feedback.

**Current state:** Zoidberg uses gap-based selection but doesn't explicitly plan.

**Suggested changes:**

```go
// Add planning phase before tool selection in agent.go

type Plan struct {
    Steps      []PlanStep    `json:"steps"`
    Reasoning  string        `json:"reasoning"`
    Confidence float64      `json:"confidence"`
}

type PlanStep struct {
    Tool      string `json:"tool"`
    Args      map[string]string `json:"args"`
    Expected  string `json:"expected_outcome"`
}

// Before tool selection loop, generate a plan
func (a *Agent) generatePlan(ctx context.Context, agentCtx *AgentContext) (*Plan, error) {
    prompt := `Given the target, objective, and current findings, create a plan with 3-5 steps. 
For each step specify: tool name, arguments, and expected outcome.
Respond as JSON.`

    // Generate plan using smart LLM
    // ...
}

// After each iteration, evaluate and revise plan
func (a *Agent) revisePlan(ctx context.Context, currentPlan *Plan, result *tools.RunResult) (*Plan, error) {
    // Analyze if current plan is still valid
    // Revise if needed
    // ...
}
```

**Benefits:** More intentional execution, better goal alignment, ability to recover from off-track sessions.

---

### 3. Multi-Agent Collaboration (Medium Priority)

**What it is:** Multiple specialized agents work together, potentially with different roles.

**Current state:** Single monolithic agent handles everything.

**Suggested changes:**

Split into specialized agents:

```
┌─────────────────────────────────────────────────────┐
│                 Coordinator Agent                    │
│  (decides when to delegate, synthesizes results)   │
├──────────────────┬──────────────────┬───────────────┤
│  Recon Agent     │  Analysis Agent  │  Enum Agent   │
│  (subdomain,    │  (nuclei,        │  (endpoints,  │
│   DNS, ports)    │   vulnerability) │   forms, JS)  │
└──────────────────┴──────────────────┴───────────────┘
```

**Implementation approach:**

```go
// internal/agent/coordinator.go

type CoordinatorAgent struct {
    subAgents map[string]*SubAgent
    router    *llm.Router
}

type SubAgent struct {
    Name        string
    Specialty   string   // domain, vulnerability, enum
    Tools       []string
    ExecutionContext context.Context
}

// Coordinator decides which sub-agent to invoke
func (c *CoordinatorAgent) Delegate(ctx context.Context, gap *GapAnalysis) (*SubAgent, error) {
    // Route to appropriate agent based on gap type
    // ...
}
```

**Benefits:** Better specialization, easier debugging, parallel sub-agent execution.

---

### 4. Human-in-the-Loop (Low Priority - Optional)

**What it is:** Human approval or input at critical decision points.

**Current state:** Fully autonomous execution.

**Suggested changes:**

```go
// Add to config
type Config struct {
    // ...
    HumanInLoop struct {
        Enabled        bool     `yaml:"enabled"`
        ApprovalTypes  []string `yaml:"approval_types"` // "high_risk", "pivot", "done"
        PauseOnTypes  []string `yaml:"pause_on_types"` // tool types requiring review
    } `yaml:"human_in_loop"`
}

// Add approval check in agent loop
func (a *Agent) maybeRequireApproval(ctx context.Context, decision *ToolDecision) (bool, error) {
    if !a.config.HumanInLoop.Enabled {
        return false, nil
    }

    highRiskTools := []string{"nmap", "ffuf", "nuclei"}
    for _, t := range highRiskTools {
        if strings.EqualFold(decision.Tool, t) && a.config.HumanInLoop.ApprovalTypes {
            // Signal UI to request approval via WebSocket
            a.Events <- Event{
                Type: "approval_required",
                Data: ApprovalRequest{
                    Tool: decision.Tool,
                    Args: decision.Args,
                    Reason: decision.Reason,
                },
            }
            // Wait for approval or timeout
            // ...
        }
    }
    return false, nil
}
```

**Benefits:** Safety guardrails, ability to steer agent mid-execution.

---

### 5. Memory Management Enhancement (High Priority)

**What it is:** Better short-term and long-term memory organization.

**Current state:** SQLite-based storage but limited semantic retrieval.

**Suggested changes:**

```go
// Add semantic memory layer

type SemanticMemory struct {
    store  *store.Store
    // Embeddings for semantic search (optional, can use LLM-based retrieval)
}

func (sm *SemanticMemory) RememberFinding(sessionID, entityType, value string, metadata map[string]interface{}) error {
    // Store with semantic tags
    // ...
}

func (sm *SemanticMemory) RecallSimilar(sessionID, query string, limit int) ([]store.Finding, error) {
    // Retrieve similar findings based on entity type patterns
    // Could use LLM to classify query and retrieve relevant context
    // ...
}

// Add to context builder to include relevant prior context
func (a *AgentContext) BuildWithMemory(memory *SemanticMemory) *AgentContext {
    // Query memory for relevant prior findings
    // Include in prompt for better context
}
```

**Benefits:** Better context retention, ability to recall similar targets, cross-session learning.

---

### 6. Exception Handling and Recovery Enhancement (Medium Priority)

**What it is:** Robust error handling with specific recovery strategies.

**Current state:** Basic failure tracking and retry (recovery.go).

**Suggested changes:**

```go
// Add more granular error handling

type ErrorCategory string

const (
    ErrorTimeout     ErrorCategory = "timeout"
    ErrorAuth        ErrorCategory = "auth"         // API key missing, rate limited
    ErrorNetwork     ErrorCategory = "network"     // connection failed
    ErrorOutput      ErrorCategory = "output"      // parse failed
    ErrorResource    ErrorCategory = "resource"    // OOM, disk full
    ErrorUnknown     ErrorCategory = "unknown"
)

func ClassifyError(err error) ErrorCategory {
    // Classify error and determine recovery strategy
    // ...
}

func (a *Agent) handleError(ctx context.Context, err error, decision *ToolDecision) error {
    category := ClassifyError(err)

    switch category {
    case ErrorTimeout:
        // Retry with exponential backoff
        // Consider alternative tool
    case ErrorAuth:
        // Alert user, pause session
    case ErrorNetwork:
        // Retry, then fallback
    case ErrorOutput:
        // Log for debugging, continue
    case ErrorResource:
        // Reduce scope, pause
    }
    // ...
}
```

**Benefits:** More intelligent recovery, better error visibility.

---

### 7. Guardrails and Safety (Medium Priority)

**What it is:** Safety patterns to prevent harmful actions.

**Current state:** None explicit.

**Suggested changes:**

```go
// Add guardrails

type Guardrail struct {
    Name       string
    Check      func(*ToolDecision) (bool, string) // passes, failure_reason
    Action     string // "block", "warn", "log"
}

var guardrails = []Guardrail{
    {
        Name: "no_destructive",
        Check: func(d *ToolDecision) (bool, string) {
            destructive := []string{"rm", "dd", "mkfs"}
            for _, cmd := range d.Args {
                for _, v := range destructive {
                    if strings.Contains(cmd, v) {
                        return false, "destructive command detected"
                    }
                }
            }
            return true, ""
        },
        Action: "block",
    },
    {
        Name: "scope_check",
        Check: func(d *ToolDecision) (bool, string) {
            // Verify target is within allowed scope
            return true, ""
        },
        Action: "warn",
    },
}

func (a *Agent) applyGuardrails(decision *ToolDecision) error {
    for _, g := range guardrails {
        passed, reason := g.Check(decision)
        if !passed {
            if g.Action == "block" {
                return fmt.Errorf("guardrail %s blocked: %s", g.Name, reason)
            }
            // Log warning
        }
    }
    return nil
}
```

**Benefits:** Safety, auditability, scope enforcement.

---

## Summary Recommendations

| Priority | Pattern | Effort | Impact |
|----------|---------|--------|--------|
| 1 | Reflection | Medium | High |
| 2 | Memory Enhancement | Medium | High |
| 3 | Planning | Medium | Medium |
| 4 | Exception Handling | Low | Medium |
| 5 | Multi-Agent | High | High |
| 6 | Human-in-the-Loop | Medium | Low |
| 7 | Guardrails | Low | Medium |

### Quick Wins (Low Effort)

1. **Enhance error classification** in recovery.go - Add ErrorCategory classification
2. **Add guardrails** for destructive commands - Simple string matching
3. **Improve yield tracking** - Add reflection on why tools produce low yield

### Medium Effort

1. **Add planning phase** - Generate plan before tool selection loop
2. **Semantic memory layer** - Better context retrieval from SQLite

### Long-term

1. **Multi-agent architecture** - Split into coordinator + specialized agents
2. **Full reflection implementation** - Producer-Critic model for tool execution

---

## References

- [Agentic Design Patterns Repository](https://github.com/Mathews-Tom/Agentic-Design-Patterns)
- Chapter 1: Prompt Chaining
- Chapter 2: Routing
- Chapter 3: Parallelization
- Chapter 4: Reflection
- Chapter 5: Tool Use (Function Calling)
- Chapter 6: Planning
- Chapter 7: Multi-Agent Collaboration
- Chapter 8: Memory Management
- Chapter 12: Exception Handling and Recovery
- Chapter 13: Human in the Loop
- Chapter 18: Guardrails and Safety Patterns
