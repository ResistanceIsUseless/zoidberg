# Zoidberg — Skills & Memory Review (May 2026)

## TL;DR

Zoidberg's agent loop, MemoryStore, and three-repo split are already aligned with where the 2026 agent ecosystem has landed. The skill *layer*, however, is the weakest part of the design relative to what's now standard, and that's where the highest-leverage, lowest-cost wins are.

Three concrete moves are recommended, in priority order:

1. **Rewrite the description frontmatter** of all six existing skills to match the now-standard SKILL.md triggering conventions (third person, trigger words, negative bounds, "pushy" tone). Zero new files. This unlocks reliable auto-triggering when zoidberg ever moves beyond explicit `zoidberg run <name>` invocation.
2. **Add four new skills** that fill genuine gaps in the Claude Code solver path — not the agent loop. Each one is justified below; anything that didn't earn its place was rejected.
3. **Flagged for later (out of scope per your constraint, but worth knowing):** the skill loader concatenates every SKILL body into the system prompt on every run. This is the opposite of the now-standard "progressive disclosure" pattern. With six skills it's harmless. By the time you have fifteen it will be the dominant cost in your prompt budget.

Everything else surveyed — Letta-style core/archival/recall, MemGPT paging, ERL heuristic pools, Mythos-style exploit chaining, the 754-skill MITRE ATT&CK pack — is either already implemented in zoidberg under a different name, doesn't fit the autotron+fieldkit split, or doesn't earn its place yet.

---

## What changed in the ecosystem (Dec 2025 → May 2026)

The pieces that matter for zoidberg specifically:

The Agent Skills spec ([Anthropic, Dec 18 2025](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/overview)) became an open standard in under 90 days. Thirty-two tools — including Microsoft's VS Code, OpenAI's Codex CLI, Google's Gemini CLI, JetBrains Junie, AWS Kiro, and Block's Goose — now read the same `SKILL.md` files from the same directory layout. This matters for zoidberg because it means a SKILL written today will continue working if you swap the underlying LLM provider. That aligns directly with your vendor-neutrality constraint. Source: [Paperclipped: Agent Skills Open Standard](https://www.paperclipped.de/en/blog/agent-skills-open-standard-interoperability/).

**Progressive disclosure** is the single most-cited pattern. Skill name + description load at startup; full body loads only when the description matches a relevant request. Zoidberg currently bypasses this by concatenating every skill body into the prompt in `internal/solver/solver.go:107`. Source: [SwirlAI: Agent Skills as System Design](https://www.newsletter.swirlai.com/p/agent-skills-progressive-disclosure), [Anthropic: Equipping agents for the real world](https://www.anthropic.com/engineering/equipping-agents-for-the-real-world-with-agent-skills).

**MCP 2025-11-25 spec** added elicitation, sampling, async tasks, and server-side agent loops. Elicitation is the relevant one for zoidberg: it lets fieldkit-mcp pause and ask the operator for confirmation mid-execution (e.g., "this scan will hit a host outside the wildcard — proceed?"). This is a fieldkit-mcp change, not a zoidberg change, but worth flagging because it could replace some of the safety logic that currently lives in `pkg/scope`. Source: [MCP spec 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25).

**Context engineering** has converged on: compaction (reversible) > summarization (lossy), trigger at ~70% of context, structured summaries beat freeform, iterative merge beats regenerate-from-scratch. Zoidberg's `MemoryStore.Recall` and `context.go` assembly already implement most of this; the gap is the Claude Code solver path, which doesn't benefit from any of it. Source: [Anthropic: Effective context engineering](https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents), [Justin3go: Context compaction in Codex/Claude Code/OpenCode](https://justin3go.com/en/posts/2026/04/09-context-compaction-in-codex-claude-code-and-opencode).

**Letta (formerly MemGPT)** is now the de facto reference for stateful agent memory, with its core/archival/recall hierarchy and OS-style paging. Worth examining. Worth not adopting: zoidberg's MemoryStore is functionally equivalent (sessions = recall, entity graph = archival, AgentContext = core), and bringing in Letta would mean a Python service in a Go-only stack. Verdict: skip. Source: [Letta GitHub](https://github.com/letta-ai/letta), [MemGPT/Letta concepts](https://docs.letta.com/concepts/memgpt/).

**ERL (Experiential Reflective Learning)** — agents that distill each session into structured heuristics ("if X then Y") and persist them across runs. Interesting and zoidberg-shaped, but you already have `bad_decisions` and `reflections` tables doing 80% of this. Verdict: revisit in 6 months when the pattern matures. Source: [ICLR 2026 MemAgents Workshop paper](https://arxiv.org/pdf/2603.24639).

**Cybersecurity skill packs** — the `mukul975/Anthropic-Cybersecurity-Skills` repo ships 754 skills mapped to MITRE ATT&CK, NIST CSF 2.0, MITRE ATLAS, D3FEND, and NIST AI RMF. Compelling on paper. Rejected for zoidberg: most are generic offensive techniques that belong in autotron chains, not in the LLM operator's prompt. Importing them wholesale would balloon the prompt without earning the tokens. Source: [GitHub: Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills).

---

## Audit of zoidberg's current skills

The six existing skills break down by purpose:

| Skill | Purpose | Triggering quality |
|---|---|---|
| `recon-basic` | Run passive recon chain | Weak — second person, no negative bounds |
| `recon-summarize` | Structure raw recon output | Weak — would also match general "summarize" requests |
| `dedup-findings` | Merge duplicate findings | Acceptable — verb is specific |
| `nuclei-template-generate` | Author nuclei YAML | Strong — specific noun, specific verb |
| `report-draft-from-log` | Draft H1-style report | Weak — "report" is overloaded |
| `scope-validate-before-action` | Pre-flight scope check | Strong — operative phrase is unambiguous |

Three issues are common to most descriptions:

**Second-person voice.** Per [Anthropic skill best practices](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/best-practices), descriptions are injected into the system prompt and POV inconsistency causes discovery failures. Every existing description should be rewritten in third person.

**No negative bounds.** None of the six descriptions tell Claude when *not* to use them. Without this, `recon-summarize` will try to fire any time the word "summarize" appears.

**Not "pushy" enough.** Per the same source and [SKILL.md pattern guide](https://bibek-poudel.medium.com/the-skill-md-pattern-how-to-write-ai-agent-skills-that-actually-work-72a3169dd7ee), descriptions need explicit trigger phrases ("Use whenever the user mentions X, Y, or Z"). Today's descriptions are minimal, which is fine for explicit `zoidberg run` invocation but breaks if/when you want skills to auto-trigger inside the Claude Code solver.

### Proposed description rewrites (no other changes)

Each is one frontmatter swap, no body changes. Drop these in over the existing `description:` lines:

```yaml
# recon-basic
description: Run passive reconnaissance against a target domain whenever
  the user asks to "do recon on", "enumerate", "map the attack surface",
  or "scan" a domain. Triggers fieldkit-mcp passive sources only —
  subdomain discovery, DNS resolution, HTTP probing. Do NOT use for
  active scanning, exploitation, or single-tool invocations; use the
  specific tool directly for those.
```

```yaml
# recon-summarize
description: Summarize raw reconnaissance output (JSONL, tool stdout, or
  audit log entries) into a structured asset inventory with attack
  surface highlights and prioritized next steps. Triggers on "summarize
  the recon", "what did we find", or "give me an inventory". Do NOT use
  for general text summarization or for drafting client-facing reports
  (use report-draft-from-log for that).
```

```yaml
# dedup-findings
description: Deduplicate a findings list using exact-match, root-cause,
  subdomain-variant, port-variant, and tool-overlap heuristics. Triggers
  on "dedupe findings", "merge duplicates", "consolidate vulns", or
  whenever a findings list exceeds 20 items before reporting. Do NOT use
  for asset deduplication (the entity graph handles that automatically).
```

```yaml
# nuclei-template-generate
description: Generate a valid nuclei YAML template from a vulnerability
  description, CVE, or finding. Triggers on "write a nuclei template",
  "make a detection rule for", or "convert this CVE to nuclei". Always
  use this skill when authoring detection logic — never hand-write nuclei
  YAML. Do NOT use for general YAML editing or for chain definitions
  (those live in autotron).
```

```yaml
# report-draft-from-log
description: Draft a HackerOne-style vulnerability report from an audit
  log and findings data. Triggers on "draft the report", "write up the
  findings", "prepare the deliverable", or at the end of any engagement
  before handoff. Do NOT use for executive summaries (those have a
  separate prompt) or for internal status notes.
```

```yaml
# scope-validate-before-action
description: Validate a target against the engagement scope BEFORE every
  external tool call, API request, or network interaction. Triggers
  automatically before any active scanning, fuzzing, exploitation, or
  any tool that sends bytes to a non-local host. This is a safety-
  critical skill — invoke it whenever any new target value appears in
  the conversation, even if the user hasn't asked. Do NOT skip for
  "obviously in-scope" hosts; rule applies universally.
```

These changes alone make the existing skills usable in any auto-triggering context (Claude Code, Codex CLI, Cursor, Gemini CLI — all 32 spec adopters) without changing any orchestration code.

---

## Recommended new skills (4)

Each one is justified by a specific gap in the Claude Code solver path. None duplicate existing prompt templates in `prompts/` (those serve the deterministic agent loop, not the LLM operator path).

### 1. `scope-expand-on-discovery`

**Why this earns its place.** `scope-validate-before-action` only checks *planned* targets. When the LLM operator discovers a new asset mid-session — `internal-api.subsidiary-corp.com` resolved from a CNAME, an IP that wasn't in the original CIDR, a domain harvested from a JS file — there is no current guidance for the in/out decision. Today the LLM either over-restricts (bails on legitimate in-scope assets that resolve oddly) or under-restricts (proceeds on a parent-org asset that wasn't in the contract). Both are real failure modes documented in `docs/safety.md`.

**SKILL.md draft:**

```markdown
---
name: scope-expand-on-discovery
description: Decide whether a newly-discovered asset (subdomain, IP,
  URL, or hostname found mid-session via DNS, JS, certificate, or
  passive enumeration) is in-scope for the engagement. Triggers
  automatically whenever a new target value appears in tool output that
  was not present in the original scope file. Do NOT use for assets
  explicitly listed in the scope file (use scope-validate-before-action)
  or for assets the user manually adds (those are user-authorized).
tools_required: [fieldkit-mcp]
---

# Scope Expansion on Discovery

When a new asset surfaces mid-session that is not in the original scope
file, evaluate it through the following decision tree before any further
interaction. Do not proceed on the asset if any check fails.

## Decision tree

1. **Domain ancestry.** Does the new hostname share a registrable parent
   with an in-scope domain? (`api.example.com` is in-scope if
   `*.example.com` or `example.com` is in scope. `api.example.io` is
   not, even if the org owns both.)

2. **CIDR membership.** Does the new IP fall inside an in-scope CIDR
   block from the scope file?

3. **CNAME chain.** If the new asset is reachable only via CNAME, does
   the CNAME terminate at an in-scope hostname or an in-scope IP? If it
   terminates at a third-party CDN/SaaS, the asset is in-scope only if
   the third-party domain itself is explicitly listed.

4. **Active gating.** Even if the asset passes 1-3, do not run any
   active scanning tool against it unless `active_enabled: true` in the
   scope file.

## Output format

For every newly-discovered asset, emit one line of JSON to the audit
log before any further action:

    {"asset":"<value>","decision":"in_scope|out_of_scope|needs_human",
     "reason":"<which rule applied>","source_finding":"<finding_id>"}

If `decision == "needs_human"`, stop and surface the asset to the
operator with the reason. Do not silently expand scope.

## Hard rules

- Never expand scope based on technology fingerprint alone (e.g., "this
  WordPress install belongs to the same org" is not sufficient).
- Never treat a vhost discovered via Host-header brute force as
  in-scope unless its hostname independently passes rules 1-3.
- When in doubt, choose `needs_human`. Scope errors have legal
  consequences; missed assets do not.
```

### 2. `finding-triage-by-impact`

**Why this earns its place.** The pipeline goes `dedup-findings` → `report-draft-from-log` with no prioritization step in between. The LLM operator currently dumps findings in discovery order, which means a CSP weakness ends up next to a pre-auth RCE in the report draft. There's no skill that maps findings to exploitation likelihood × business impact before report drafting. This is a real, observable gap — every reviewer of the existing zoidberg reports has to re-rank findings manually.

**SKILL.md draft:**

```markdown
---
name: finding-triage-by-impact
description: Triage a deduplicated findings list by exploitation
  likelihood and business impact, producing a prioritized order suitable
  for report drafting. Triggers automatically after dedup-findings
  completes and before report-draft-from-log runs. Also triggers on
  "rank these findings", "what should we fix first", or "which of these
  matters". Do NOT use to assign CVSS scores (those should be calculated
  from the vector, not estimated) or to make remediation decisions
  (that's the client's call).
tools_required: []
---

# Finding Triage by Impact

Given a deduplicated findings list, produce a priority-ordered list
using the following two-axis scoring. Do not invent severity ratings;
work from what is observable in the audit log and finding metadata.

## Scoring axes

**Exploitation likelihood (1-5)** — answer from observable evidence:

- 5: working PoC in audit log, no auth required
- 4: working PoC, auth required but credentials discovered in-scope
- 3: known-exploitable pattern (CVE with public exploit, OWASP top 10),
  no PoC attempted
- 2: theoretical vulnerability, would require chaining to be useful
- 1: information disclosure or hardening gap with no direct exploit path

**Business impact (1-5)** — answer from asset metadata in the entity
graph:

- 5: asset is annotated as `high_value_target`, `payment`, `auth`, or
  `customer_data`
- 4: asset is annotated as `api_backend`, `admin`, or `internal`
- 3: production asset, no specific high-value annotation
- 2: staging or development asset
- 1: static content, marketing site, or asset annotated as `low_value`

## Priority bands

- P0 (likelihood × impact ≥ 20): immediate, fix in days
- P1 (≥ 12): high, fix in current sprint
- P2 (≥ 6): medium, scheduled remediation
- P3 (< 6): low, informational

## Output

Produce a markdown table sorted by priority band then by score:

    | Priority | Score | Title | Asset | Likelihood reason | Impact reason |

For each P0 and P1 finding, also note any chaining opportunity to other
findings on the same asset — these often elevate impact when combined.

## Hard rules

- Never elevate priority based on the *type* of vulnerability alone
  (an XSS on a static page is still low-impact).
- Never demote a P0 because remediation looks expensive — that's not
  your call.
- If the audit log lacks evidence for a likelihood score, default to 2
  and note the evidence gap.
```

### 3. `handoff-technique-to-autotron`

**Why this earns its place.** Per `README.md`, the architectural contract is "zoidberg decides; autotron and fieldkit-mcp execute." But the LLM operator inside the Claude Code solver doesn't *know* this contract. When it identifies a multi-step technique — say, "discover JS files → grep for API endpoints → fuzz those endpoints with auth tokens harvested from cookies" — it currently tries to chain those steps in-prompt, burning tokens and producing fragile linear sequences. The right move is to hand the whole technique off to an autotron chain definition. There is no skill telling the LLM when and how to do this.

**SKILL.md draft:**

```markdown
---
name: handoff-technique-to-autotron
description: Recognize when a planned action is a multi-step technique
  with branching logic and hand it off as an autotron chain definition
  rather than attempting to execute it step-by-step in the Claude Code
  session. Triggers whenever the operator's next action involves three
  or more sequential tool calls with conditional logic between them, or
  any pattern that will be reused across targets. Do NOT use for single
  tool invocations (call the tool directly via fieldkit-mcp) or for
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

    name: <kebab-case-name>
    description: <one-line purpose>
    triggers:
      - <plain English condition that should fire this chain>
    steps:
      - id: <short-id>
        tool: <fieldkit-mcp tool name>
        args:
          <yaml args>
        on_success: <next step id or `done`>
        on_zero_findings: <next step id or `done`>
        on_error: <next step id or `abort`>

## Hard rules

- Never invent a fieldkit-mcp tool name — only reference tools that
  actually exist (check the tool list at session start).
- Never embed credentials or secrets in the chain definition.
- Always include `on_zero_findings` and `on_error` for every step;
  silent fallthrough is a bug.
- If a step requires active scanning, mark the chain
  `requires_active: true` so the operator knows to verify scope.
```

### 4. `session-bootstrap-from-memory`

**Why this earns its place.** `internal/agent/context.go` already injects `PreviousSessions`, `HistoricalCounts`, `ToolMetrics`, and `RecentReflections` into the context object. But there is no skill telling the LLM operator how to *use* that data at session start. Today the data is in the prompt and the LLM may or may not act on it. A skill makes the use explicit: "before deciding the next action, check what worked and didn't work last time on this target." This is the cheapest possible win — the data is already being assembled; we're just teaching the LLM to read it.

**SKILL.md draft:**

```markdown
---
name: session-bootstrap-from-memory
description: At the start of any session against a previously-scanned
  target, query cross-session memory and use it to inform initial tool
  selection. Triggers automatically when the AgentContext shows
  PreviousSessions is non-empty, or whenever the operator says "we've
  scanned this before", "what did we find last time", or "resume from
  prior session". Do NOT use as a substitute for fresh recon on assets
  that may have changed (CDN flips, redeploys, new subdomains) — memory
  is a starting point, not a substitute for current ground truth.
tools_required: []
---

# Session Bootstrap from Memory

When the AgentContext for this session contains PreviousSessions,
HistoricalCounts, ToolMetrics, or RecentReflections, work through this
checklist before selecting the first action.

## Before the first tool call

1. **Read PreviousSessions.** If a session in the last 30 days reached
   the same objective with a similar mode, surface its findings count
   and ask: is this a re-run for verification, or a follow-up? Adjust
   plan depth accordingly.

2. **Read HistoricalCounts.** If the prior aggregate shows N
   subdomains, M live hosts, and P findings — use those as a sanity
   check. If your first passive sweep returns dramatically less, the
   target may have changed (CDN swap, scope reduction, takedown).

3. **Read ToolMetrics.** Tools with low historical yield on this target
   should be deprioritized. Tools with high yield should run early.
   Specifically:
   - Yield ratio < 0.1 over 3+ runs → skip unless the objective requires it
   - Yield ratio > 0.5 over 3+ runs → run in the first wave

4. **Read RecentReflections.** Prior reflections often note
   target-specific quirks ("WAF blocks aggressive nuclei templates",
   "subdomain wildcard returns 200 for everything"). Factor these in
   before repeating the same mistake.

## When memory and reality disagree

- If current passive sweep finds assets not in HistoricalCounts: new
  attack surface, prioritize for deeper enumeration.
- If HistoricalCounts shows assets not in current sweep: assets may
  have been retired, or your enumeration is failing. Verify with at
  least one alternative source before assuming retirement.
- If a tool that previously had high yield now returns nothing: tool
  configuration drift, target hardening, or scope boundary moved.
  Surface for operator review.

## Output

At the end of the bootstrap, emit a one-paragraph "memory-informed
plan delta" noting what you're doing differently because of prior
sessions. This goes in the audit log so the operator can see the
reasoning.

## Hard rules

- Never skip a planned step because "we did it last time" — re-run
  cheap passive checks every session.
- Never trust HistoricalCounts as authoritative for active findings;
  the world changes.
- If PreviousSessions is empty, do not invoke this skill — just plan
  normally.
```

---

## Skills explicitly NOT recommended (with reasoning)

These came up during the research and were considered. Each was rejected for a specific reason; recording them so the same ideas don't get re-litigated later.

**`mitre-attack-mapping`** — Mapping findings to MITRE ATT&CK techniques sounds valuable and the 754-skill cybersecurity pack provides the data. Rejected because the mapping is a reporting concern, not an agent reasoning concern; it belongs in `report-draft-from-log` as a section, not as its own skill that consumes prompt tokens on every session.

**`active-scan-technique-library`** — A skill describing common active scanning techniques (XSS, SQLi, SSRF probing) was tempting. Rejected because these techniques are autotron's job per the architectural split — putting them in the LLM prompt duplicates and risks divergence from the chain definitions that actually execute them.

**`compact-on-stagnation`** — A skill that triggers structured summarization when the agent loop's stagnation detector fires. Rejected because stagnation is detected programmatically in `internal/agent/agent.go` and triggers plan revision through the deterministic loop, not through the Claude Code solver. A skill here would never fire in the right place.

**`heuristic-pool-update`** — An ERL-style skill that distills each session into "if X then Y" heuristics for persistent reuse. Rejected for now because zoidberg's `bad_decisions` and `reflections` tables already capture this in structured form; adding a skill to also produce LLM-generated heuristics would create two sources of truth without clear consolidation. Revisit when the pattern matures and consolidation strategy is clearer.

**`generic-recon-checklist`** — A long skill listing every passive recon source (Censys, Shodan, crt.sh, GitHub dorks, etc.). Rejected because fieldkit-mcp tools self-describe via the MCP `tools/list` call; duplicating that information as a skill burns tokens and risks staleness when fieldkit adds new tools.

---

## Out-of-scope (flagged) — Go integration changes worth knowing

You asked for a memo + skill drafts, not Go changes. These are the implementation changes the recommendations above implicitly want, listed here so they don't get lost. None are needed for the description rewrites or the new skills to work — those work today with the existing loader.

**Progressive disclosure in `internal/skills/loader.go`.** Today every skill body is concatenated into the system prompt in `internal/solver/solver.go:107` (`skillContents = append(skillContents, s.Content)`). Standard practice is to load only frontmatter at startup and inject the body only when the description matches the current request. With 6 skills the cost is small (~3-5K tokens per session). At 15+ skills it dominates the prompt budget. The change is roughly: load skills as `(name, description, lazy-loader-fn)` tuples; expose a tool the LLM can call to fetch a body by name; only inject bodies that have been requested.

**Skill auto-triggering in the launcher.** Today skills are invoked explicitly via `zoidberg run <skill-name>`. The launcher's `buildPrompt()` injects skill bodies but never tells the LLM these are *available* skills it can choose between. With description rewrites, the launcher could instead inject a skills index ("Available skills: name — description ...") and let the LLM trigger them naturally. This is the prerequisite for the skill descriptions to do real work outside explicit-invocation mode.

**MCP elicitation in fieldkit-mcp.** Per the 2025-11-25 spec, fieldkit-mcp could elicit operator confirmation for borderline-scope assets directly through the MCP channel rather than through skill-mediated reasoning. This would replace some of what `scope-expand-on-discovery` does. Not urgent; relevant when fieldkit-mcp is upgraded for the new spec.

---

## Summary table — what to do, in order

| # | Action | Effort | Impact | New files? |
|---|---|---|---|---|
| 1 | Rewrite the 6 existing `description:` lines | 30 min | High — unlocks auto-triggering | None |
| 2 | Add `scope-expand-on-discovery` skill | 15 min | High — fills real safety gap | 1 dir + SKILL.md |
| 3 | Add `finding-triage-by-impact` skill | 15 min | High — fills real reporting gap | 1 dir + SKILL.md |
| 4 | Add `handoff-technique-to-autotron` skill | 15 min | Medium-High — makes architecture LLM-visible | 1 dir + SKILL.md |
| 5 | Add `session-bootstrap-from-memory` skill | 15 min | Medium — activates already-injected memory data | 1 dir + SKILL.md |
| 6 | (Later) Implement progressive disclosure in loader | ~1 day | High once skill count grows | Go changes |
| 7 | (Later) Skills index in launcher prompt | ~half day | High — turns description rewrites into auto-triggers | Go changes |

Items 1-5 are the deliverable for this round. Items 6-7 are the next conversation.

---

## Sources

- [Anthropic — Effective context engineering for AI agents](https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents)
- [Anthropic — Equipping agents for the real world with Agent Skills](https://www.anthropic.com/engineering/equipping-agents-for-the-real-world-with-agent-skills)
- [Anthropic — Agent Skills overview (docs)](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/overview)
- [Anthropic — Skill authoring best practices](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/best-practices)
- [Claude Agent SDK — Subagents](https://platform.claude.com/docs/en/agent-sdk/subagents)
- [Anthropic — Building agents with the Claude Agent SDK](https://www.anthropic.com/engineering/building-agents-with-the-claude-agent-sdk)
- [Model Context Protocol — Specification 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25)
- [SwirlAI — Agent Skills: Progressive Disclosure as a System Design Pattern](https://www.newsletter.swirlai.com/p/agent-skills-progressive-disclosure)
- [Paperclipped — Agent Skills Open Standard Explained](https://www.paperclipped.de/en/blog/agent-skills-open-standard-interoperability/)
- [Bibek Poudel — The SKILL.md Pattern](https://bibek-poudel.medium.com/the-skill-md-pattern-how-to-write-ai-agent-skills-that-actually-work-72a3169dd7ee)
- [Justin3go — Context compaction in Codex, Claude Code, and OpenCode](https://justin3go.com/en/posts/2026/04/09-context-compaction-in-codex-claude-code-and-opencode)
- [Letta — GitHub repository](https://github.com/letta-ai/letta)
- [Letta — MemGPT concepts](https://docs.letta.com/concepts/memgpt/)
- [GitHub — Anthropic-Cybersecurity-Skills (754 skills, MITRE-mapped)](https://github.com/mukul975/Anthropic-Cybersecurity-Skills)
- [ICLR 2026 MemAgents Workshop — Experiential Reflective Learning](https://arxiv.org/pdf/2603.24639)
