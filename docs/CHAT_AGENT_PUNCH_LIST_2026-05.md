# Zoidberg — Next Changes (May 2026 punch list)

Follow-up to `SKILLS_AND_MEMORY_REVIEW_2026-05.md` and the chat-mode capabilities refactor. Captures every known issue surfaced during that work plus pre-existing gaps noticed in passing. Items are ordered by recommended fix order, not by file.

Each item lists: severity, location, root cause, fix sketch, and acceptance criteria. Where a fix is non-trivial, the file path and approximate line range are called out so the work can start without re-auditing.

---

## P0 — Will block production / will definitely bite you

### 1. Build + vet not yet run

**Severity:** P0 (blocks shipping)
**Location:** whole repo
**Why:** the May 2026 chat-mode refactor edited `internal/channel/gateway.go`, `cmd/zoidberg/doctor_cmd.go`, `cmd/zoidberg/main.go`, and added `internal/health/health.go`. None of it has been compiled. The sandbox where the changes were authored has no Go toolchain; the manual review verified types and imports against source but cannot substitute for `go build`.

**Fix:**

```bash
go build ./...
go vet ./...
go test ./...
```

**Acceptance:** all three commands exit 0. The most likely failure points to inspect first if anything trips:

- `internal/health/health.go:139` — `r.Latency.Milliseconds()` uses a method on `time.Duration` without importing `time` (this is legal Go — the method is on the value, not the package — but worth confirming).
- `cmd/zoidberg/main.go:1071-1083` — `runAgentMode` signature gained a trailing `dbPath string` parameter; the single call site at line 664 was updated, but verify no other call site exists.
- `internal/channel/gateway.go` — added `health` and `skills` imports; confirm the module path resolves.

---

### 2. `handleControl` "resume" silently breaks

**Severity:** P0 (user-visible bug, pre-existing but now reachable from the new prompt)
**Location:** `internal/channel/gateway.go:756-775`
**Root cause:** the `classifyIntent` system prompt was rewritten to tell the LLM that "pause/stop/resume" sets `intent.Action`, but the switch statement only handles `"stop"` and `"pause"`. Typing `resume` in chat returns `Unknown action: "resume". Try: stop, pause.`

There's a deeper problem hiding here: `pause` itself is a lie. Both `stop` and `pause` call `managed.Cancel()`, which kills the context permanently. There is no resume mechanism in the agent loop today.

**Fix (two options, pick one):**

Option A — be honest about capabilities. Drop "resume" from the prompt, drop "pause" from the switch, rename the verb to "stop" everywhere:

```go
// internal/channel/gateway.go classifyIntent prompt
3. "control" — they say stop or cancel. Set action to "stop".
   Note: pause/resume are not supported; the agent loop is not resumable.
```

Option B — implement real pause/resume. Requires durable state in `internal/agent/agent.go` and a way to re-attach the agent loop to an existing session. Substantial work; defer unless users actually ask for it.

**Recommendation:** Option A. Pause/resume is appealing but the agent loop's iteration state isn't designed for resumption — implementing it correctly is a multi-day project that touches the recon tree, plan state, and budget tracker.

**Acceptance:** typing `pause`, `resume`, or `stop` in Discord returns a coherent message; the prompt and the switch agree on the supported verbs.

---

### 3. Zero test coverage in `internal/channel/`

**Severity:** P0 (the chat surface is now the primary user interface; it has zero tests)
**Location:** `internal/channel/` — no `*_test.go` files exist
**Root cause:** chat routing has always lacked tests. The recent refactor added a 6-bucket intent switch, four render helpers, a system prompt rewrite, and two new setters. None of that is verified by anything other than manual eyeballing.

**Fix:** add `internal/channel/gateway_test.go` with at minimum:

- `TestRoute_DispatchByIntentType` — table-driven, mocked LLM returning each intent type, asserts the right handler runs.
- `TestRenderSkills_EmptyAndPopulated` — snapshot test for both states.
- `TestRenderModes` — snapshot test (modes list is hardcoded, easy regression target).
- `TestRenderRecentSessions` — uses an in-memory `store.Store` to seed sessions, asserts output formatting.
- `TestHelpText_SkillCount` — asserts the count reflects `SetSkills` input.

The LLM mock is the hardest piece. Look at how `internal/agent/*_test.go` mocks `llm.Router` — copy that pattern.

**Acceptance:** `go test ./internal/channel/...` exits 0 with at least 5 test functions. Coverage report shows >60% line coverage on `gateway.go`.

---

## P1 — Will look broken to users but won't crash

### 4. Discord 2000-char limit splits mid-markdown

**Severity:** P1 (cosmetic but obvious)
**Location:** `internal/channel/discord.go:98-104` (the chunker), called for every long message including the new `renderDoctor()` and `renderSkills()` outputs
**Root cause:** Discord's adapter splits at exactly 2000 characters with no awareness of markdown boundaries. A doctor report or full skills catalog can exceed 2000 chars and get split mid-bullet, mid-bold-marker (`**foo` in chunk 1, `bar**` in chunk 2 renders as literal asterisks), or mid-emoji codepoint.

**Fix sketch:**

```go
// internal/channel/discord.go — replace the naive [:2000] split with:
func splitMarkdown(text string, maxLen int) []string {
    // Prefer splitting at: \n\n (paragraph) > \n (line) > " " (word)
    // Never split inside ** ... ** or ` ... ` or ``` ... ``` blocks.
    // ... implementation ...
}
```

A simpler, sufficient first pass: split at the last `\n` before the 2000-char boundary. Won't handle code blocks but will fix 95% of the visible damage.

**Acceptance:** running `doctor` in Discord with all sections populated produces multiple messages, each rendering as valid markdown. No literal `**` or stray backticks.

---

### 5. `renderRecentSessions` leaks across conversations

**Severity:** P1 (multi-tenant data leak risk)
**Location:** `internal/channel/gateway.go:701-719` (`renderRecentSessions`)
**Root cause:** the handler calls `sr.db.ListSessions("", limit)` which returns all sessions globally. A pentester running zoidberg in `#client-acme` will see session IDs and target hostnames from `#client-bigcorp`. This is a confidentiality issue depending on how the bot is deployed.

**Fix:**

The cleanest fix requires a new column on the `sessions` table: `conversation_key` (`platform + ":" + conversationID`). The store would need a `ListSessionsByConversation(key string, limit int)` method, and `startScan` (gateway.go:295) would need to write the key when creating the session.

If schema migration is too heavy, an interim fix: filter `sr.active` map by current conversation key for active sessions, and accept that completed-session history requires the schema change. The active-only view is at least non-leaky.

**Recommended:** do the schema migration. Add a migration in `internal/store/store.go` (look at the existing `CREATE TABLE` block for `sessions` around line 216). The new column needs a default value for existing rows; `''` is fine since pre-migration sessions can show as "unknown channel".

**Acceptance:** typing "show recent scans" in `#client-acme` returns only sessions started in `#client-acme`. Unit test in `gateway_test.go` confirms.

---

### 6. Skill descriptions still need the third-person rewrites

**Severity:** P1 (skills now auto-trigger but won't trigger reliably)
**Location:** `skills/*/SKILL.md` frontmatter (six existing skills)
**Root cause:** `internal/launcher/claude.go:203` and `internal/solver/solver.go:106` now inject the skills index into every Claude Code session. With auto-triggering active, the description quality matters — and the existing six skills are written in second-person without trigger words or negative bounds. They will under-trigger.

**Fix:** apply the rewrites already drafted in `docs/SKILLS_AND_MEMORY_REVIEW_2026-05.md` (section "Proposed description rewrites"). One frontmatter swap per file, no body changes:

| File | Change |
|---|---|
| `skills/recon-basic/SKILL.md` | Description block from the prior memo |
| `skills/recon-summarize/SKILL.md` | Description block from the prior memo |
| `skills/dedup-findings/SKILL.md` | Description block from the prior memo |
| `skills/nuclei-template-generate/SKILL.md` | Description block from the prior memo |
| `skills/report-draft-from-log/SKILL.md` | Description block from the prior memo |
| `skills/scope-validate-before-action/SKILL.md` | Description block from the prior memo |

**Acceptance:** open each SKILL.md, confirm the new description is in third person, contains explicit trigger phrases, and contains a `Do NOT use for ...` bound. Spot-check by saying a triggering phrase in chat ("dedupe these findings", "draft the report") and confirming the right skill is invoked.

---

## P2 — Pre-existing gaps worth filling

### 7. `explain` intent has no real handler

**Severity:** P2 (feature exists in the schema, doesn't work in practice)
**Location:** `internal/channel/gateway.go:279-290` (the fallthrough), `gateway.go:830` (the prompt that promises explain)
**Root cause:** the `classifyIntent` prompt tells the LLM that `explain` is a real intent type and accepts a `FindingRef`. But the dispatch switch lumps `"explain"` and `"general"` together: both just echo `intent.Response`. The LLM has to write the explanation purely from what's in the prompt — it never gets to look up the actual finding, audit log, or raw output.

**Fix sketch:**

```go
// internal/channel/gateway.go — new handler
func (sr *SessionRouter) handleExplain(ctx context.Context, ch Channel, msg InboundMessage, intent ChatIntent) error {
    if intent.FindingRef == "" {
        return ch.Send(ctx, OutboundMessage{
            ConversationID: msg.ConversationID,
            Text: "Which finding? Paste the finding ID or describe it.",
        })
    }
    // 1. Look up finding by ID via sr.db.GetFinding(intent.FindingRef)
    // 2. Pull related audit log entries via sr.db.GetToolRunsBySession(...)
    // 3. Pull raw_output blob if present
    // 4. Build a focused prompt with all three and call llm.Complete on the chat tier
    // 5. Return the LLM's explanation
}
```

The DB lookup methods already exist: `Store.GetFinding`, `Store.GetToolRun`. No new schema needed.

**Acceptance:** typing "explain finding 1234" returns a real walk-through with the original tool output, not the LLM hallucinating from context.

---

### 8. `intent.EntityType` is dead

**Severity:** P2 (dead code, confusing for future maintainers)
**Location:** `internal/channel/gateway.go:99` (the field), `handleQuery` at line 530-585 (where it should be used)
**Root cause:** the field is in `ChatIntent` and documented in `classifyIntent`'s schema, but `handleQuery` never reads it. Asking "show me only the subdomain findings" routes to `default: // findings`, which calls `GetEntityCounts` and ignores the type filter.

**Fix:** either delete the field (cleanest) or wire it. If wiring: add a `entity_type` filter to `handleQuery`'s default branch and pass it to `sr.db.GetEntitiesBySession(sessionID, intent.EntityType)` (that method already exists at `internal/store/entities.go:328`).

**Recommended:** wire it. The schema field already exists, the store method already exists, the only missing piece is the `if intent.EntityType != ""` branch in `handleQuery`. Maybe 10 lines.

**Acceptance:** "show me the subdomains" returns only subdomain findings, not the full entity-count summary.

---

### 9. `version` string is hardcoded in `renderDoctor`

**Severity:** P2 (will silently drift on next version bump)
**Location:** `internal/channel/gateway.go:692` (marked `STUB:` in comments)
**Root cause:** `renderDoctor` calls `health.Check(cfg, dbPath, "0.4.0", ...)` — the version is hardcoded. The CLI `doctor` reads it from `cmd/zoidberg/main.go`'s `const version`, which is the source of truth. When that constant bumps, the chat-mode doctor will report the old version.

**Fix:** add a `SetVersion(string)` setter on `SessionRouter` in `gateway.go`, store it in a new field, and call `sr.SetVersion(version)` in `runAgentMode` (`cmd/zoidberg/main.go:1086` area). Maybe 8 lines total.

**Acceptance:** bumping the `version` const propagates to the chat-mode doctor automatically.

---

### 10. `s.ID[:8]` panics on short IDs

**Severity:** P3 (theoretical — session IDs are always UUIDs in practice)
**Location:** `internal/channel/gateway.go:716` (`renderRecentSessions`), and many other call sites use the same pattern
**Root cause:** session IDs are generated as UUIDs which are always 36 chars, so `[:8]` is always safe in practice. But it's an unguarded slice operation that would panic if the ID format ever changed.

**Fix:** add a small helper, used everywhere session IDs are truncated for display:

```go
// internal/channel/formatter.go (existing file)
func shortID(id string, n int) string {
    if len(id) < n {
        return id
    }
    return id[:n]
}
```

Replace `session.ID[:8]` with `shortID(session.ID, 8)` everywhere in `internal/channel/`.

**Acceptance:** `grep "ID\[:8\]" internal/channel/` returns no results.

---

## Suggested fix order

1. **Item 1 (build + vet)** — gate everything else behind a clean build.
2. **Item 2 (resume bug)** — five-minute fix; user-visible.
3. **Item 6 (skill descriptions)** — six frontmatter swaps; user-visible improvement to skill triggering quality.
4. **Item 5 (per-conversation history)** — schema migration; visible data leak risk.
5. **Item 4 (markdown chunker)** — visible cosmetic damage; unblocks longer renders.
6. **Item 3 (tests)** — invest after the above changes settle, so the test suite reflects the final shape.
7. **Items 7, 8, 9, 10** — pick up as time permits; none are blocking.

---

## Out of scope for this list (deliberately deferred)

- **Letta-style memory tier integration** — already evaluated and rejected in the May review (Python service in a Go-only stack).
- **MCP elicitation in fieldkit-mcp** — fieldkit-mcp change, not zoidberg.
- **MITRE ATT&CK skill pack import** — already evaluated and rejected.
- **Real pause/resume** — covered as Option B under item 2; defer unless users actually ask.
- **Slack-specific markdown handling** — Discord is the primary surface today; Slack-flavored markdown can wait until a Slack user reports breakage.
