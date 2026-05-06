# Investigation Mode — Design (May 2026)

## Why this exists

Today, a chat-mode `scan example.com for vulnerabilities` lands in the agent loop at `internal/agent/agent.go`. The loop is a state machine: pick a tool from the registry, run it, parse the structured output, ask the gap detector "what entity type are we missing," pick the next tool. The LLM is wired into this loop as a router that selects from a fixed menu. It never sees raw HTTP bodies, never decides to `curl -I`, never reasons "that `X-Powered-By: PHP/5.4` header is interesting, let me check for known CVEs at this version."

The solver path at `internal/solver/solver.go` is the opposite. It launches Claude Code with bash, fieldkit-mcp, your scope file, and your skills attached. Claude has standing permission to run arbitrary commands and the model decides what's worth investigating. This is the pattern goose, Aider, and Claude Code itself all use, and it's the reason those tools feel substantively smarter than tool chains.

This design switches every chat-mode scan to solver mode. The agent loop stays in the codebase as the implementation behind `zoidberg run` (its natural CLI home) but is no longer reachable from chat. Skills get restructured into a chained playbook so the LLM follows pentester-style phases instead of dumping unprioritized findings.

## What changes

Four substantive changes, in dependency order.

**Solver gains streaming callbacks.** Today `solver.Config` has no field for stream events. The launcher already parses Claude Code's `--output-format stream-json` and fires callbacks on `OnTurn`, `OnCost`, `OnToolCall`, `OnResult` — but the solver never exposes that to its caller. Adding a `StreamCallbacks *launcher.StreamParser` field on `solver.Config` (passed straight through to the launcher) is the only Go change needed in the solver package itself.

**Gateway switches from agent loop to solver.** `internal/channel/gateway.go startScan` currently constructs `agent.NewRunner(...)` and reads from `ag.EventsChan()` to relay events. This becomes a `solver.Run(...)` call with stream callbacks that translate Claude Code events into the existing `agent.Event` shape. The translator is a small adapter — `OnToolCall` becomes a `tool_started` event, `OnCost` updates the cost field, the final `OnResult` becomes the done summary. The WebUI sink and the per-Discord live updates both keep working because they're consuming the translated events, not the underlying mechanism.

**Skills get a playbook spine plus three phase skills.** One new `pentest-investigation-playbook` triggers at session start and describes the six-phase lifecycle (fingerprint → enumerate → verify → dedup → triage → report). Three new phase skills (`http-fingerprint-and-pivot`, `tech-stack-cve-lookup`, `common-paths-probing`) carry the depth for the early phases. The existing `report-draft-from-log` description gets a phase gate so it doesn't fire prematurely.

**Skill chaining via gates, not first-class fields.** The Anthropic Skills spec has no `next_skill:` frontmatter field. Chaining is implemented by combining three patterns the spec already supports: phase markers in descriptions ("Phase 2 of 6: enumerate"), negative bounds ("Do NOT use until phase 4 dedupe is complete"), and self-referencing tails in skill bodies ("When this phase finishes, the next phase is X"). Combined, these give deterministic ordering without inventing a custom spec.

## Skill catalog after this change

| Skill | Phase | Triggers when | Hard-gated against |
|---|---|---|---|
| `pentest-investigation-playbook` | session start | new scan target appears (any of: domain, IP, CIDR, URL, repo) | nothing — this is the spine |
| `scope-validate-before-action` | every external call | any new target value | nothing |
| `scope-expand-on-discovery` | mid-session | newly-discovered asset not in original scope | already-validated assets |
| `recon-basic` | phase 1-2 | passive enumeration of a domain | active scanning, single-tool requests |
| `http-fingerprint-and-pivot` | phase 1-2 | a live HTTP endpoint exists | non-HTTP services, already-fingerprinted hosts |
| `common-paths-probing` | phase 2 | a fingerprinted web stack exists | scope-only checks, non-web targets |
| `tech-stack-cve-lookup` | phase 3 | a stack version is known | unknown-version stacks (fingerprint first) |
| `nuclei-template-generate` | phase 3 | a vuln pattern needs custom detection | generic YAML editing |
| `recon-summarize` | phase 4 | raw output needs structuring | drafting client deliverables |
| `dedup-findings` | phase 4 | findings list exceeds ~20 items | asset deduplication |
| `finding-triage-by-impact` | phase 5 | findings list is deduplicated | severity invention, remediation calls |
| `report-draft-from-log` | phase 6 | findings exist, fingerprinted, verified, deduped, triaged | early invocation (gated) |
| `handoff-technique-to-autotron` | any phase | a 3+ step technique with branching emerges | single tool calls, exploratory probing |
| `session-bootstrap-from-memory` | session start | PreviousSessions is non-empty | empty memory |

## Wiring details

### Stream event translation

Claude Code emits `tool_use` blocks for every fieldkit-mcp call and every bash invocation. The translator maps these to the existing `agent.Event` types so downstream consumers (Discord relay, WebUI sink) don't change:

- `StreamParser.OnToolCall(tc)` → `agent.Event{Type: "tool_started", Data: agent.EventToolStarted{Tool: tc.Name, ...}}`
- `StreamParser.OnTurn(turn)` for assistant turns containing `tool_result` blocks → `agent.Event{Type: "tool_completed", ...}`
- `StreamParser.OnCost(c)` → updates session cost in the store; emits `agent.Event{Type: "cost_update", ...}`
- `StreamParser.OnResult(r)` → `agent.Event{Type: "session_done", ...}` triggers the done-summary message

Findings discovery is harder. The agent loop's `findings_new` event fires when the parser extracts entities from structured tool output. In solver mode, Claude Code might run `curl` or `nuclei` or anything else; findings need to be extracted from the stream itself. Two options:

1. **Have the playbook skill instruct Claude to write findings to a known JSONL file** (`$AUDIT_DIR/findings.jsonl`) and tail that file from the gateway. Pro: simple, no stream parsing complexity. Con: relies on the LLM behaving.
2. **Extract findings from `tool_result` blocks in the stream** when the tool was a known fieldkit-mcp tool. Pro: works for the structured tools we already understand. Con: misses anything Claude finds via bash.

Recommendation: do both. Option 1 catches LLM-discovered findings (the whole point of investigation mode). Option 2 catches structured-tool findings as a backstop. The playbook skill must explicitly tell Claude to append to the findings file.

### Gateway changes

`startScan` becomes (sketch):

```go
// internal/channel/gateway.go
func (sr *SessionRouter) startScan(...) error {
    // ... validation, session creation, key check unchanged ...

    // Build solver config from session.
    solverCfg := solver.Config{
        Goal:        objective,
        Target:      sanitized,
        ScopePath:   sr.cfg.Scope.DefaultPath,
        BudgetLimit: budget.Limit{MaxUSD: sr.cfg.Budget.PerSessionUSD, ...},
        Skills:      sr.skills, // already loaded via SetSkills
        AuditDir:    sr.cfg.Audit.Dir,
        ChainsDir:   sr.cfg.Autotron.ChainsDir,
        StreamCallbacks: &launcher.StreamParser{
            OnToolCall: func(tc launcher.ToolCall) {
                relay <- translateToolCall(tc, sessionID)
            },
            OnCost: func(c launcher.CostUpdate) {
                sr.db.UpdateSessionCost(sessionID, c.CostUSD, c.InputTokens+c.OutputTokens)
                relay <- translateCost(c, sessionID)
            },
            OnResult: func(r launcher.StreamResult) {
                relay <- translateResult(r, sessionID)
            },
        },
    }

    // Spawn the solver run.
    go func() {
        defer ...cleanup unchanged...
        result, err := solver.Run(runCtx, solverCfg)
        // ... done summary, validator hook, lifecycle sink ...
    }()

    // Spawn the relay (translates events from `relay` channel to Discord + WebUI).
    go sr.relayEventsFromChannel(runCtx, managed, relay)
}
```

The `relayEvents` helper at line 372 changes minimally — its loop already filters by event type and batches `findings_new`. The new translator just feeds events into the same channel.

### What stays unchanged

The CLI surface (`zoidberg run <skill>`, `zoidberg solve <goal>`, `zoidberg scan <target>`) keeps the same flags and behavior. The agent loop in `internal/agent/` is unchanged. The store schema is unchanged. The skill loader is unchanged. The scope DSL, audit logger, and budget tracker are unchanged.

## Risks and mitigations

**Cost.** Solver mode is more expensive per session than the agent loop because Claude is doing real reasoning over real output, not picking from a menu. The existing `BudgetLimit` already caps this — chat scans use `cfg.Budget.PerSessionUSD`, and budget exceeded is handled gracefully. No new mitigation needed; just be aware that chat-mode scan costs go up.

**Determinism.** Two runs of the agent loop on the same target produce nearly identical sequences. Two runs of solver mode produce different sequences because the LLM may probe differently each time. This is the price of intelligence and is the whole point of the change. The audit log captures every action so reviews are still possible.

**Findings extraction reliability.** As noted above, solver mode means findings can come from anywhere Claude looks. The dual-path approach (LLM-written JSONL + structured-tool extraction) is the mitigation. If a finding slips through both paths, the audit log still has the raw evidence — it just won't show in Discord live updates or the WebUI count.

**Premature report-skill triggering.** Adding the phase gate to `report-draft-from-log`'s description prevents this. If it still triggers early in practice, the fix is to strengthen the negative bound (e.g., add "Do NOT use unless the audit log contains at least one entry tagged `phase:verify`").

**WebUI event source coupling.** The WebUI consumes `agent.Event` types. The translator preserves these; the WebUI doesn't know it's now consuming solver events. If the translator misses a type the WebUI expected, the dashboard goes blank. Mitigation: snapshot the existing event types the WebUI consumes (grep `internal/webui/`) and ensure the translator emits all of them.

## Acceptance criteria

The change is done when all of these are true:

1. Typing `scan example.com for vulnerabilities` in Discord launches Claude Code through the solver, not the agent loop. Verifiable by checking the audit log for `cmd: claude` instead of `tool: subscope` etc.
2. The Discord channel receives live updates as Claude works (tool calls, cost updates, batched findings).
3. The WebUI dashboard still shows the active scan and its progress.
4. Asking Claude in chat "what skills do you have" still works (capabilities handler unchanged).
5. The `pentest-investigation-playbook` fires on session start. Verifiable by inspecting Claude's first response for the six-phase outline.
6. `report-draft-from-log` does NOT fire until at least one finding is verified. Verifiable by manual scan of a target with no findings — report should not be drafted.
7. `zoidberg run <skill>` and `zoidberg solve <goal>` from CLI still work as before. Agent-loop tests in `internal/agent/*_test.go` still pass.
8. `go build ./... && go vet ./... && go test ./...` exits 0.

## Out of scope (deferred)

- Removing the agent loop entirely. Stays as the engine behind `zoidberg run` until usage data shows nobody calls it.
- Reimplementing pause/resume on top of solver mode. Solver inherits Claude Code's session model, which has its own resumability story; defer integration.
- Adding `--structured` opt-in flag for chat to force the agent loop. Not requested.
- Per-conversation session history filtering (item #5 from the chat-agent punch list). Independent change.
- Markdown-aware Discord chunker (item #4 from the chat-agent punch list). Independent change.
