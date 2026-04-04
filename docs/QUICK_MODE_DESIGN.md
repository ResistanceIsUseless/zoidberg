# Quick Mode — Signal-Driven Triage Design

**Philosophy:** An elite pentester doesn't treat every finding equally. They do a quick surface scan, notice something interesting — a staging subdomain, an exposed admin panel, a service version with known CVEs — and immediately drill into it. Quick mode replicates this instinct: fast initial coverage, aggressive signal-driven pivots, early termination once the high-value paths are explored.

Quick mode is not "fast mode" (shorter timeouts, fewer iterations). It's **triage mode** — the same intelligence pipeline, but with different priorities that cause the agent to zero in on likely issues instead of methodically walking the full priority chain.

---

## How It Differs From Normal Mode

| Aspect | Normal Mode | Quick Mode |
|--------|-------------|------------|
| Priority chain | Full: domain→ip→port→service→endpoint→technology→vulnerability | Truncated: skip middle layers, jump from discovery to exploitation |
| Chain behavior | Walk sequentially, fill every gap | Skip gaps to reach high-impact types faster |
| Sub-agents | React to reactive gaps | React to **any** signal — lower threshold to spawn investigation |
| Layer 2 discovery | Fires on priority ≤ 2 signals | Fires on priority ≤ 3 signals (more aggressive) |
| Done evaluation | Every 5 iterations, high bar | Every 3 iterations, lower bar — stop when high-value paths explored |
| Tool presets | Mode-dependent (pentest → full presets) | Always favor fast presets for initial sweep, full presets only for investigation |
| Max iterations | 40 | 15 |
| Budget | $5.00 | $2.00 |
| Stagnation threshold | 3 zero-yield runs | 2 zero-yield runs |
| Planning | GeneratePlan (smart-tier) on first iteration | Skip plan generation — let signal-driven pivots guide |

### What Stays The Same

- **Layer 1 signal analysis** — keeps running on every tool output. This is the core of quick mode; the agent needs to notice things.
- **Layer 2 discovery engine** — keeps running, with a wider trigger threshold so more signals generate investigation actions.
- **Action queue** — same mechanism, same direct-pivot / objective-pivot paths.
- **Parser/extractors** — identical.
- **Store, reporting, resume** — identical.

---

## Design: Priority Chains

The key behavioral change. Normal chains are exhaustive:

```
domain → ip → port → service → endpoint → technology → vulnerability
```

Quick chains are **sparse** — they hit the minimum discovery needed to reach exploitation-relevant entity types:

```go
var quickChains = map[TargetType][]string{
    TargetDomain: {"domain", "port", "vulnerability"},
    TargetIP:     {"port", "vulnerability"},
    TargetURL:    {"endpoint", "vulnerability"},
    TargetRepo:   {"secret", "vulnerability"},
}
```

**Why this works:** The gap heuristic walks the chain and fills the first zero-count type. With a shorter chain, the agent reaches "vulnerability" after 2-3 iterations instead of 6-7. The missing middle types (service, technology, endpoint for domain targets) are still discovered as side-effects of tools that produce multiple entity types — nmap produces both ports and services, httpx produces endpoints and technologies. They just aren't the *priority*.

**Signal-driven depth:** When Layer 1 spots something interesting during that fast sweep (exposed .git, default credentials, outdated Apache), Layer 2 fires immediately and queues investigation actions. The agent drops the chain walk and pivots to the signal. This is the "elite pentester noticing something" behavior.

### Chain selection logic

```go
func chainsForMode(mode string) map[TargetType][]string {
    // Quick overrides mode — quick pentester and quick recon use the same
    // sparse chains. The difference is in the done_eval prompt and
    // what counts as "objective met."
    if quick {
        return quickChains
    }
    switch mode {
    case "pentest":
        return pentestChains
    // ...
    }
}
```

Quick mode is orthogonal to mode. `--quick --mode pentest` uses quick chains but the pentest done_eval criteria. `--quick --mode recon` uses quick chains but the recon done_eval criteria.

---

## Design: Signal Threshold Widening

Normal mode runs Layer 2 only on priority ≤ 2 signals (critical + high). Quick mode widens this to priority ≤ 3 (critical + high + medium).

**Rationale:** Medium-priority signals like "interesting header pattern" or "unusual port combination" might not warrant a full investigation in a thorough scan, but in triage mode they're exactly the kind of thing an experienced tester would poke at. The cost is 1-2 extra smart-tier LLM calls; the value is catching things that would otherwise be deferred.

Config override:

```go
func applyQuickOverrides(cfg *config.Config) {
    cfg.Intelligence.SignalPriorityThreshold = 3  // was 2
}
```

---

## Design: Tool Selection Prompt Injection

The tool-select prompt gets a "QUICK MODE" directive when quick is active. This changes the LLM's behavior without requiring a separate prompt file:

```
QUICK MODE — TRIAGE APPROACH:
You are performing rapid triage, not exhaustive enumeration.
- Use "quick" presets for initial sweeps — speed over thoroughness
- If you spot something interesting in findings (unusual service, exposed panel,
  outdated software, auth surface), INVESTIGATE IT IMMEDIATELY instead of
  continuing broad coverage
- Don't enumerate all subdomains before scanning ports. Do a fast sweep,
  then drill into the most interesting hosts.
- Prefer compound tools (subscope quick, webscope quick) for fast initial coverage
- After 2-3 broad tools, shift entirely to investigating specific findings
- Depth on one promising target > breadth across many boring targets
```

This is injected in `FormatToolSelect()` when `AgentContext.Quick` is true, between the mode strategy and findings sections.

---

## Design: Done Evaluation

Quick mode doesn't need a separate prompt file. The existing `done_eval.md` prompt asks the smart LLM to evaluate based on mode criteria. Quick mode adjusts two things:

1. **Frequency:** `smart_eval_interval: 3` (every 3 iterations instead of 5)
2. **Context injection:** Add a quick-mode note to the analysis/done_eval prompt:

```
QUICK MODE: This is a rapid triage scan. The objective is to identify and
investigate the most promising attack vectors, not to achieve complete coverage.
Stop when: high-value paths have been explored and either yielded findings or
been ruled out. Do NOT continue for completeness — that's what normal mode is for.
```

This is added to `FormatAnalysis()` and `FormatDoneEval()` when `AgentContext.Quick` is true.

---

## Design: Sub-Agent Spawning in Quick Mode

Sub-agents are **more useful** in quick mode, not less. The triage philosophy is: main agent does a fast sweep, notices things, and immediately dispatches sub-agents to investigate them while the main agent continues its sweep.

Changes for quick mode:
- Sub-agents stay **enabled** (unlike the initial evaluation which suggested disabling them)
- Per-host sub-agents are **disabled** — quick mode doesn't do per-host deep dives on every discovered IP
- Signal-reactive sub-agents keep working — when Layer 1 detects exposed .git on staging.example.com, a sub-agent is spawned to dump and analyze it while the main agent continues scanning

Config overrides:

```go
cfg.SubAgent.Enabled = true          // keep signal-reactive sub-agents
cfg.SubAgent.PerHostEnabled = false   // no per-host deep dives
cfg.SubAgent.PerAgentMaxIterations = 5 // shorter investigation budget
```

---

## Implementation Plan

### Phase 1: Config + Flag Plumbing

**Files:** `config.go`, `main.go`

1. Add `Quick bool` field to `AgentConfig`
2. Add `--quick` CLI flag in `main.go`, sets `cfg.Agent.Quick = true`
3. Create `applyQuickOverrides(cfg *config.Config)` function that adjusts:
   - `cfg.Agent.MaxIterations = 15`
   - `cfg.Agent.StagnationThreshold = 2`
   - `cfg.Agent.SmartEvalInterval = 3`
   - `cfg.Budget.MaxCostPerSession = 2.0`
   - `cfg.Intelligence.SignalPriorityThreshold = 3`
   - `cfg.SubAgent.PerHostEnabled = false`
   - `cfg.SubAgent.PerAgentMaxIterations = 5`
4. Call `applyQuickOverrides()` in `main.go` after config load when `--quick` is set

### Phase 2: Quick Priority Chains

**Files:** `decider.go`

1. Add `quickChains` variable with sparse chains
2. Modify `chainsForMode()` to accept a `quick bool` parameter (or check via `AgentContext`)
3. `IdentifyGap()` and `IdentifyGapSkipping()` need to receive the quick flag — either via `AgentContext.Quick` or a function parameter

The cleanest approach: add `Quick bool` to `AgentContext` (set by `ContextBuilder.Build()` from `session` or config), then `chainsForMode` checks it:

```go
func chainsForContext(ctx *AgentContext) []string {
    if ctx.Quick {
        chain := quickChains[DetectTargetType(ctx.Target)]
        if chain != nil {
            return chain
        }
    }
    chains := chainsForMode(ctx.Mode)
    return chains[DetectTargetType(ctx.Target)]
}
```

### Phase 3: Context + Prompt Injection

**Files:** `context.go`

1. Add `Quick bool` field to `AgentContext`
2. Populate from config in `ContextBuilder.Build()`
3. Add `quickModeDirective()` function returning the triage prompt text
4. Inject into `FormatToolSelect()` when `Quick` is true
5. Add quick-mode note to `FormatAnalysis()` / done_eval context
6. Skip `GeneratePlan()` call in `agent.go` when Quick is true (if planning is currently called)

### Phase 4: Agent Loop Adjustments

**Files:** `agent.go`

1. Pass `Quick` through to context builder
2. Skip plan generation when Quick is true
3. Verify `ShouldEvaluateDone()` uses the config-adjusted `SmartEvalInterval` (it already does — no change needed)

### Phase 5: UI + Natural Language

**Files:** `main.go`, `ui.go`

1. Display "QUICK MODE" in startup banner when active
2. Natural language prompt extraction: if the user says "quick scan", "quick check", "fast recon", or "triage" — auto-set Quick mode
3. Help text update for `--quick` flag

---

## Touchpoint Summary

| File | Changes | Effort |
|------|---------|--------|
| `internal/config/config.go` | `Quick` field on `AgentConfig`, `applyQuickOverrides()` | S |
| `cmd/zoidberg/main.go` | `--quick` flag, call override, banner, NL extraction | S |
| `internal/agent/decider.go` | `quickChains`, update `chainsForMode()` or add `chainsForContext()` | S |
| `internal/agent/context.go` | `Quick` on `AgentContext`, `quickModeDirective()`, inject in `FormatToolSelect` + `FormatAnalysis` | M |
| `internal/agent/agent.go` | Pass Quick to context, skip planning | S |
| `internal/ui/ui.go` | "QUICK MODE" banner variant | S |

**Total: ~150-200 lines of Go. No new files. No new dependencies.**

---

## Usage Examples

```bash
# Quick triage of a domain
zoidberg --quick --target example.com

# Quick triage with pentest criteria (stops when access demonstrated or paths exhausted)
zoidberg --quick --target 192.168.0.1 --mode pentest

# Natural language (auto-detects quick intent)
zoidberg "quick scan of example.com for obvious vulnerabilities"
zoidberg "triage staging.example.com"

# Quick + explicit objective
zoidberg --quick --target api.example.com --objective "check for auth bypass and exposed endpoints"
```

---

## Why Not a Separate Mode?

Quick is orthogonal to mode. A "quick recon" and a "quick pentest" share the same triage behavior (short chains, aggressive signals, early termination) but differ in what counts as "done" and what the LLM prioritizes in exploitation depth. Making quick a mode would force users to choose between quick and pentest, which is the wrong abstraction. `--quick` is a modifier, like `--dry-run`.
