# Zoidberg — Fix Plan & Roadmap (Dec 2026)

**Scope of this document:** why the agent loops and ignores common sense, and what to
change to fix it. Written to sit alongside `docs/CHAT_AGENT_PUNCH_LIST_2026-05.md` and
`docs/SKILLS_AND_MEMORY_REVIEW_2026-05.md`. Companion doc: `autotron/AUTOTRON_FIX_PLAN.md`.

---

## 0. Executive summary

The code is **more mature than the symptoms suggest.** The deterministic Go agent
(`internal/agent`) has real loop protection — failure blacklisting, yield exhaustion,
stagnation detection, budget ceilings, an LLM circuit breaker. The problems the operator
actually experiences come from **two unresolved issues**, neither of which is a model-quality
problem in the way it feels:

1. **Two brains, divergent guards.** There are two execution engines:
   - **Brain A** — the deterministic Go agent (`internal/agent/agent.go`). Loop-proof,
     but cannot run ad-hoc probes (no `curl`); only picks manifest tools.
   - **Brain B** — the Claude Code solver (`internal/solver` + `internal/channel/solverrunner.go`).
     Can run ad-hoc probes and see raw output, but has **almost no loop protection** —
     only a budget cap.

   Chat mode and `solve` route to Brain B. The default `--target` scan routes to Brain A.
   Guards, prompts, and stop-logic are **not shared** between them, so a fix to one silently
   does not apply to the other. This is the root structural problem.

2. **A deterministic target-rewrite bug.** `resolveTargetForTool` (`agent.go:1347`) rewrites
   the target after tool selection in ways that directly contradict `prompts/tool_select.md`.
   This produces the "ran subdomain enum at the apex" and "hit the IP instead of the hostname"
   symptoms **even when the model picks correctly** — it is not stochastic.

**Priority order:** fix the target-rewrite bug (P0, deterministic, cheap) → add loop
protection to the solver path (P0) → converge the two brains (P1, strategic) → housekeeping
from the existing punch-list (P1/P2).

---

## P0 — Deterministic bugs biting the operator daily

### P0-1: `resolveTargetForTool` rewrites targets against the rules the prompt states

- **Problem.** `agent.go:1347` runs on every iteration right after tool selection and silently
  mutates `args["target"]`. Two cases violate `prompts/tool_select.md`:
  - **Case 4 (`agent.go:~1439`)** — for a subdomain-enum tool against a 3+-label host
    (`app.example.com`), it strips the leftmost label and runs against the **parent**
    (`example.com`). `tool_select.md` explicitly calls parent substitution a
    "SCOPE-EXPANSION VIOLATION." This is the "domain-level gather for subdomains" symptom.
  - **Case 3 (`agent.go:~1427`)** — for any tool whose manifest declares `requires: [ip]`,
    it swaps a hostname for a resolved bare IP, despite the prompt's "ALL web tools MUST
    target DNS hostnames, NEVER bare IPs." A single mis-tagged manifest produces the
    "hit the IP instead of the subdomain" symptom.
- **Interaction bug.** `selectTool` (`agent.go:~630`) calls `filterSubdomainEnumerators` to
  drop subdomain enumerators for subdomain targets — but the plan, enrichment, and pipeline
  paths funnel through `executeWithDecision` → `resolveTargetForTool` **without** that filter,
  so Case 4 fires anyway. The two mechanisms fight each other.
- **Files:** `internal/agent/agent.go` (`resolveTargetForTool`, `selectTool`),
  `internal/tools/validator.go` (`ValidateToolInput`), `tools/*.yaml` (manifest `requires`).
- **Fix.**
  1. Case 4: never rewrite a user-supplied target to its parent. If a subdomain enumerator
     is selected against a leaf host, **skip the tool**, don't retarget. (The selection-time
     filter should already prevent selection; make retarget-time a hard no-op for
     user-supplied subdomains.)
  2. Case 3: never downgrade a web/HTTP target to a bare IP. Restrict IP substitution to
     genuinely IP-only services (SSH/FTP/SNMP/SMB), keyed off tool tags, not just
     `requires: [ip]`.
  3. Audit every `tools/*.yaml` for `requires: [ip]` that is actually a web tool and retag.
  4. Centralize the "is this target rewrite legal" decision in one function shared by all
     four execution paths, so plan/enrichment/pipeline cannot bypass the subdomain guard.
- **Acceptance criteria.**
  - Unit test: a subdomain target (`app.example.com`) is **never** mutated to `example.com`
    by any path (gap, plan, enrichment, pipeline).
  - Unit test: a hostname target for a web tool is never replaced by a bare IP.
  - `go test ./internal/agent/...` covers all four paths, not just the gap path.

### P0-2: Solver path (Brain B) has no loop protection — `RunWithRestart` is dead code

- **Problem.** `internal/solver/restart.go` implements `RunWithRestart` / `RestartConfig`
  (turn- and token-based context compression + restart) — the exact anti-loop mechanism
  needed. **It is never called.** Both `solver.Run` and `solverBackedRunner.Run` invoke
  `launcher.Run(ctx, prompt)` exactly once. The only guard on this path is the budget tracker,
  so a loop simply burns budget until the cap trips — which looks like "it got stuck."
- **Files:** `internal/solver/solver.go`, `internal/solver/restart.go`,
  `internal/channel/solverrunner.go`.
- **Fix.** Route `solver.Run` through `RunWithRestart` with sane defaults
  (e.g. `MaxTurnsPerSession: 15`, `MaxTokensBeforeRestart` ≈ half the model's context window).
- **Acceptance criteria.** A solver session that reaches the turn/token threshold compresses
  context and restarts rather than running a single unbounded Claude Code session; verified by
  a test that drives the turn counter past the threshold.

### P0-3: Solver goal prompt has no stop discipline

- **Problem.** `buildGoalPrompt` (`solver.go`) is five generic sentences. No "don't re-run a
  tool/arg combo that yielded nothing," no definition of done beyond "when you believe the
  goal is achieved," no repeated-action detection. An LLM handed that will loop.
- **Files:** `internal/solver/solver.go`.
- **Fix.** Replace with explicit loop discipline, most of which can be lifted verbatim from
  `prompts/done_eval.md` and `prompts/tool_select.md`:
  - Do not repeat a tool+target combination that returned nothing new.
  - After N turns with no new finding appended to `findings.jsonl`, stop and summarize.
  - The mode's success criteria as the done condition.
  - The DNS-before-anything / never-rewrite-target / never-curl-a-bare-IP rules.
- **Acceptance criteria.** Goal prompt contains explicit stop conditions and the target-type
  rules; a smoke run against a dead host terminates by stop-condition, not by budget cap.

### P0-4: Solver stagnation guard (cheap, uses existing plumbing)

- **Problem.** Brain A has stagnation detection (`context.go:262`); Brain B does not.
- **Files:** `internal/channel/solverrunner.go` (already tails `findings.jsonl`).
- **Fix.** In the findings tailer, count consecutive turns with zero new findings. After K
  (e.g. 4), cancel the solver context the same way budget-exceeded does. ~20 lines.
- **Acceptance criteria.** A solver session producing no new findings for K turns is cancelled
  with a "stagnation" reason surfaced to the operator.

---

## P1 — Structural convergence & model routing

### P1-1: Converge the two brains (the strategic decision)

- **Problem.** Brain A can't curl (only manifest tools), so when a one-line `curl -I` would
  validate a finding, it reaches for a heavier chain — the "whole pipeline instead of a simple
  curl" symptom. Brain B can curl but lacks Brain A's guards. Maintaining both in parallel is
  the real cost.
- **Decision to make.** Pick one brain as primary. The Claude Code solver (Brain B) matches
  where the ecosystem has landed and where the operator's expectations are ("just curl it").
  If Brain B wins, demote Brain A's plan/enrichment/pipeline machinery to a **library Brain B
  calls** (for deterministic enumeration and target-type guards), rather than a competing
  execution path. Note this also realizes the `docs/ZOIDBERG_AGENT_MODE.md` principle ("wrap,
  don't replace") that the current four-path dispatcher drifted away from.
- **Acceptance criteria.** A documented decision in `docs/`, and one execution path that an
  operator request flows through, with the other reduced to a library.

### P1-2: Promote `tool_select` to the smart tier (addresses the "model problem")

- **Problem.** `toolSelectTier()` (`agent.go`) returns `"cheap"` unless quick mode. Target-type
  reasoning ("is this an apex or a subdomain; does this tool fit this input?") on a cheap-tier
  open model (Groq Llama-3.3-70B / Gemini Flash per the README) makes exactly the P0-1 class of
  mistakes. Quick mode already upgrades cheap→smart for this reason.
- **Fix.** Default `tool_select` to the smart tier, or gate the target-rewrite cases behind a
  smart-tier check. Measure cost delta — tool selection is a small fraction of total tokens.
- **Note on "BurpAI".** Burp's agent is **not** a withheld proprietary model; it runs on
  frontier models over an API. Its edge is scaffolding: ground-truth request/response from its
  own proxy, a small constrained action space, and built-in verification. Zoidberg already
  routes to the same class of model — the gap is scaffolding (Brain B's bash + raw output)
  **plus** guards (Brain A's target-type rules), unified. This is achievable with the models
  already configured; it does not require special access.
- **Acceptance criteria.** Tool-selection decisions run on the smart tier by default;
  before/after eval on a target-type test set shows fewer input-type-mismatch skips.

### P1-3: Wire the validator hook so findings are actually confirmed

- **Problem.** `solver.ValidatorHook` runs autotron `validate-*` chains to confirm findings —
  but only when `cfg.ChainsDir != "" && len(cfg.Findings) > 0`. In `solverrunner.go`,
  `Findings` is never populated, so the verification step never runs. Verification-before-report
  is exactly what makes Burp-style agents trustworthy.
- **Files:** `internal/channel/solverrunner.go`, `internal/solver/solver.go`,
  `internal/solver/validator.go`.
- **Fix.** Populate `cfg.Findings` from the tailed `findings.jsonl` (parse class/URL/param into
  `solver.Finding`) before `solver.Run` returns, so the validator hook fires against the
  matching `autotron/chains/validate-*.yaml`.
- **Acceptance criteria.** A solver session that records an SSRF/XSS/SQLi-class finding runs the
  matching validate chain and reports a confirmed/unconfirmed verdict.

---

## P2 — Housekeeping (from the existing punch-list, still open)

- **P2-1: Build + vet in CI.** `CHAT_AGENT_PUNCH_LIST` item #1 notes build+vet hadn't been run.
  Get `go build ./... && go vet ./...` green and into `.github/workflows/ci.yml` before the next
  feature.
- **P2-2: Zero tests in `internal/channel`.** The solver adapter, event relay, and formatters
  have no coverage. Add table tests for `solverrunner` event translation and the findings tailer.
- **P2-3: Pause/resume is non-functional.** Both `stop` and `pause` call `managed.Cancel()`,
  which kills the context permanently (punch-list item #2). Either implement real resume or
  relabel `pause` as `stop` in the UI so it stops lying.
- **P2-4: Skill bodies on the solver path.** The solver injects skills via `SkillsIndex()`
  (names + one-line descriptions only). The `pentest-investigation-playbook` body — the actual
  common-sense workflow — never reaches the model. Inline the full text of
  `pentest-investigation-playbook` and `scope-validate-before-action` into the solver system
  prompt (progressive disclosure is right in principle, but a model with no "load skill" tool
  needs the standing workflow in-context).

---

## Suggested execution order

1. **P0-1** (target-rewrite bug) — deterministic, half a day, biggest daily annoyance.
2. **P0-2 + P0-3 + P0-4** (solver loop protection) — one to two days, stops the looping.
3. **P2-1** (build/vet/CI) — unblocks confident refactoring.
4. **P1-2** (smart-tier tool select) + **P2-4** (skill bodies) — reduces residual mistakes.
5. **P1-3** (wire validator) — turns findings into confirmed findings.
6. **P1-1** (converge brains) — the strategic cleanup, once the above are stable.
