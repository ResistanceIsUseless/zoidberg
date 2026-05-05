---
name: session-bootstrap-from-memory
description: >-
  At the start of any session against a previously-scanned target, query
  cross-session memory and use it to inform initial tool selection.
  Triggers automatically when the AgentContext shows PreviousSessions is
  non-empty, or whenever the operator says "we've scanned this before",
  "what did we find last time", or "resume from prior session". Do NOT
  use as a substitute for fresh recon on assets that may have changed
  (CDN flips, redeploys, new subdomains) — memory is a starting point,
  not a substitute for current ground truth.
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
   - Yield ratio < 0.1 over 3+ runs: skip unless the objective requires it
   - Yield ratio > 0.5 over 3+ runs: run in the first wave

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
