# Zoidberg Intelligence-First Sub-Agent Architecture — Task Tracker

Design doc: `docs/PARALLEL_SUBAGENT_DESIGN.md` (v3 — intelligence-first)

## Completed

- [x] Complete codebase review (agent.go, concurrent.go, planning.go, decider.go, recovery.go, reflection.go, context.go, guardrails.go)
- [x] Review supporting infrastructure (gateway.go, ratelimit, store, llm client)
- [x] Review existing design docs (ARCHITECTURE.md, AGENTIC_PATTERNS_GUIDANCE.md)
- [x] Write parallel sub-agent design document v1 → `docs/PARALLEL_SUBAGENT_DESIGN.md`
- [x] Exhaustive claw-code architecture analysis → `docs/CLAW_CODE_ARCHITECTURE_ANALYSIS.md`
- [x] Revise design doc v2 — incorporate claw-code patterns
- [x] Revise design doc v3 — intelligence-first rewrite, all prompts in config
- [x] Phase 0: Extract reusable functions from Agent.Run() → `internal/agent/iteration.go`
- [x] Phase 0: Add PRAGMA busy_timeout=5000 to store.New() → `internal/store/store.go`
- [x] Phase 1: Add intelligence config structs to `internal/config/config.go`
- [x] Phase 1: Add intelligence config section to `config.yaml` (8 profiles, all prompts)
- [x] Phase 1: Create `internal/agent/intelligence.go` — Signal, getOutputType(), getOutputProfile(), analyzeOutputSignals()
- [x] Phase 1: Hook signal analysis into executeIteration() after parser.Extract()
- [x] Phase 1: Add EventSignalsDetected event type
- [x] Phase 1: Build clean, all non-pre-existing tests pass
- [x] Phase 2: Create `internal/agent/discovery.go` — ActionSuggestion (objective-focused + optional ToolHint), ActionQueue (thread-safe priority queue)
- [x] Phase 2: Implement evaluateDiscovery() with helpers (filterByPriority, formatSignals, formatCurrentState, formatToolDescriptions, validateActions)
- [x] Phase 2: Add actionQueue field to Agent struct + init in NewAgent()
- [x] Phase 2: Hook discovery engine into executeIteration() after Layer 1 signals
- [x] Phase 2: Integrate action queue into selectTool() — two-path approach: direct pivot (valid ToolHint skips LLM) or objective pivot (injects directive into LLM prompt)
- [x] Phase 2: Add FormatToolSelectWithObjective() to context.go
- [x] Phase 2: Add EventDiscoveryActions event type
- [x] Phase 2: Build clean, all non-pre-existing tests pass
- [x] Phase 3: Create `internal/agent/task_registry.go` — TaskState, StopReason, Task, TaskOutput, TaskRegistry with full CRUD
- [x] Phase 3: Create `internal/agent/subagent.go` — SubAgent, AgentMemory, ToolHistoryEntry, turn loop, scoped tool selection, intelligence wrappers
- [x] Phase 3: Create `internal/agent/coordinator.go` — Coordinator, FindingEvent, reactive lifecycle, sub-agent spawning, findings monitor, budget enforcement
- [x] Phase 3: Add coordinator event types (EventSubAgentSpawn, EventSubAgentComplete, EventCoordinatorStatus)
- [x] Phase 3: SubAgent config already in config.yaml and config.go
- [x] Phase 3: Fix compilation errors (Build → session param, TaskRegistrySummary format string)
- [x] Phase 4: Define Runner interface (Run + EventsChan) — both Agent and Coordinator satisfy it
- [x] Phase 4: Add NewRunner() factory — creates Coordinator when subagents enabled, Agent otherwise
- [x] Phase 4: Wire main.go to use NewRunner() instead of NewAgent()
- [x] Phase 4: Wire gateway.go ManagedSession to use Runner interface
- [x] Phase 4: Wire webui to use Runner interface
- [x] Phase 4: Implement findReactiveGaps() — signal-derived entity types with no chain coverage
- [x] Phase 4: Implement allChainTypes() — helper for reactive gap detection
- [x] Phase 4: Implement buildScopedContext() — per-agent context isolation (scoped tools, agent memory)
- [x] Phase 4: Implement checkAndSpawnSubAgents() — reactive gap check + spawn after each main iteration
- [x] Phase 4: Implement spawnSubAgent() — task creation, goroutine launch, panic recovery
- [x] Phase 4: Implement monitorFindings() — findings bus goroutine, budget enforcement
- [x] Phase 4: Implement notifyFindings() — sub-agent to coordinator communication
- [x] Phase 4: Write unit tests — task_registry (20 tests), discovery/ActionQueue (5 tests), intelligence/AgentMemory (13 tests)
- [x] Phase 4: Build clean, all non-pre-existing tests pass (38 new tests)

## Phase 5: Polish

- [x] Update ARCHITECTURE.md — new sections for intelligence layers (3.4) and coordinator/sub-agent (3.5)
- [x] Fix bug: intelligence + subagent defaults were inside the `for providers` loop in `config.go`
- [x] Tune configuration defaults

### Bug Fixes — Live Test Round 1 (campuscloud.io, commit c0db874)

- [x] Bug 1 (orig): Provider config defaults placement
- [x] Bug 2 (orig): Output capture (subscope -o - → output_file)
- [x] Bug 3 (orig): Stdin piping
- [x] Bug 4 (orig): Stagnation detection
- [x] Bug 5 (orig): Cost persistence

### Bug Fixes — Live Test Round 2 (commit 277758e)

- [x] Bug 6 (orig): Diminishing returns tracking — two-tier yieldTracker exhaustion
- [x] Bug 7 (orig): JSON unmarshal resilience
- [x] Bug 8 (orig): nmap IP resolution — resolveTargetForTool()

### Bug Fixes — Live Test Round 3 (testphp.vulnweb.com, this session)

- [x] Bug 1: Anthropic API `type: "custom"` on tool definitions — removed from `anthropicTool` struct (`anthropic.go`)
- [x] Bug 2: Signal analysis returning prose instead of JSON — fallback to `completeViaJSONFallback` (`structured.go`)
- [x] Bug 3: Gap heuristic stuck on "domain" — `implicitEntityForTarget()` in `decider.go`
- [x] Bug 5: Hallucinated presets — show presets in tool listing, synonym resolver in `runner.go`, `Presets` field on `ToolEntry`
- [x] Bug 7: Cost showing $0 — added model aliases to `estimateCost()` in `client.go`
- [x] NEW: LLM flag contamination — LLM appends nuclei flags to nmap/httpx/curl/subscope
  - Prompt fix: Show `AcceptsArgs` per tool, explicit instructions against cross-tool flags (`context.go`)
  - Runtime fix: `sanitizeFlags()` strips cross-tool contamination patterns (`runner.go`)
  - Data: Added `AcceptsArgs` to `ToolSummary` and `ToolEntry`, populated from command templates (`registry.go`)
- [x] NEW: subscope zlib-compressed output — `maybeDecompress()` in `runner.go` handles zlib/gzip
- [x] Fix pre-existing `TestFormatToolSelect_Basic` — updated test to match current prompt format

### Follow-up Tasks — Complete

- [x] Add structured output probes to `zoidberg eval` command — 4 probes (tool_decision, analysis_result, signal_array, discovery_actions), 30% weight in scoring, eval MaxTokens raised to 1024
- [x] LLM call logging to DB — `LLMCallHook` on Router, `WithPurpose()` context annotation, hooked in Agent.Run() and Coordinator.Run(), 10 call sites annotated

### Bug Fixes — Live Test Round 4 (testphp.vulnweb.com)

- [x] CostTracking defaults to false — default to `true` in `applyDefaults()`, removed `if CostTracking` guards from all `trackCost()` call sites (`client.go`, `structured.go`)
- [x] Signal analysis: LLM returns single object instead of array — added single-object-to-array wrapping in `completeViaFunctionCall` (`structured.go`), matching existing logic in `parseJSONContent`
- [x] Discovery engine: LLM returns bool in `args` map — changed `ActionSuggestion.Args` from `map[string]string` to `map[string]any`, added `StringArgs()` converter (`discovery.go`), updated 3 call sites
- [x] Added `cost_tracking: true` to `config.yaml`
- [x] Updated README with install instructions, architecture, tool list, and intelligence layer docs

### Bug Fixes — Live Test Round 5 (192.168.0.1/24 pentest)

- [x] Guardrail warnings displayed as ERROR — new `EventWarning` type + `"warning"` event + yellow `WARN` display in `iteration.go`, `agent.go`, `main.go`
- [x] nmap timeout on /24 subnet with no user feedback — new `EventToolTimeout` event type with rich context (tool, args, timeout duration)
- [x] `ui.ToolTimeout()` formatter: clear box showing target/preset/flags plus 3 actionable tips
- [x] `RecentRunEntry` now includes `DurationMs` and `Args` fields — timeout history surfaced in LLM tool-select prompt with args
- [x] Explicit LLM instruction block when timeouts detected: "DO NOT repeat timed-out commands — reduce scope/use faster preset/pick different tool"
- [x] `executeToolWithRetry` skips retries for timeouts (`isTimeout()` helper in `iteration.go`)
- [x] nmap manifest timeout increased from 600s to 900s (`tools/nmap.yaml`)
- [x] `.gitignore` updated: `*.db-shm`, `*.db-wal`, `.claude/`

### Persistent Status Bar + Model Info Display — Complete

- [x] `StatusBar` struct in `internal/ui/ui.go` — spinning lobster emoji, elapsed/remaining time, color-coded timeout countdown (green >50%, yellow >20%, red <20%)
- [x] Concurrency-safe: deadlock-free `Stop()`, atomic `Println()` (clears bar → prints → redraws)
- [x] Status bar states: active tool (name + elapsed + remaining), idle (lobster + iteration + cost + findings)
- [x] `EventToolSelected` extended with `TimeoutSec` field; emission moved after manifest load in `iteration.go`
- [x] `Router.GetTierInfo()` method — returns `[]TierInfo{Tier, Provider, Model}` (`internal/llm/client.go`)
- [x] `ui.ModelInfo()` formatter — sorted table (cheap → smart → parse → alpha) (`internal/ui/ui.go`)
- [x] Model info displayed at startup in both new-session and resume-session paths (`main.go`)
- [x] `logEvents()` updated to use `StatusBar.Println()` and update status bar state on all events
- [x] Build clean, all tests pass

### Session Resume Memory — Complete

- [x] `session_memory` table added to schema — `(session_id, memory_type, data BLOB)` with zlib compression (`store.go`)
- [x] `SaveMemory()`, `LoadMemory()`, `DeleteMemory()` methods on Store — upsert via `INSERT OR REPLACE` (`store.go`)
- [x] `failureTracker.MarshalJSON()` / `RestoreFrom()` — persists failure counts, blacklist timestamps, global failure counter (`recovery.go`)
- [x] `yieldTracker.MarshalJSON()` / `RestoreFrom()` — persists yield history, low-yield counts, exhausted tools map (`recovery.go`)
- [x] `ActionQueue.MarshalJSON()` / `RestoreFrom()` — persists pending discovery pivot actions with re-sort on restore (`discovery.go`)
- [x] `persistMemory()` — serializes all volatile state to DB via defer on every exit path (`agent.go`)
- [x] `restoreMemory()` — loads state from DB on session resume (iteration > 0), non-fatal on missing/corrupt data (`agent.go`)
- [x] Cost delta baseline fix — `lastCostTotal` and `lastTokenTotal` initialized from DB on resume so per-run deltas are correct
- [x] Resume context note — LLM sees "This is a RESUMED session" note on first iteration after resume, preventing tool re-execution
- [x] `Resuming` field added to `AgentContext` struct (`context.go`)
- [x] 12 new tests: 3 for failureTracker serialization, 3 for yieldTracker serialization, 3 for ActionQueue serialization, 5 for Store memory CRUD
- [x] Build clean, all 50 tests pass

### Port Scanning Strategy Improvements — Complete

- [x] **nmap.yaml rewritten** — removed hardcoded `-sV` from command template, restructured presets into 4 stages (ping → quick/standard → service → deep/specialized), all presets include `-Pn` and `--open`
- [x] **naabu.yaml created** — fast SYN/CONNECT port scanner, JSON output, 7 presets (ping, quick, standard, full, web, service, stealth), JSONL parsing extractors for port and IP entities
- [x] **Port scanning strategy in LLM prompt** — `portScanStrategy()` in `context.go` injects staged scanning guidance (host discovery → port discovery → service detection → deep scans) for pentest/recon/bounty modes, suppressed when port/service counts already high
- [x] Build clean, all 50 tests pass

### nmap /24 Scanning + Sub-Agent Network Safety — Complete

- [x] **nmap timeout increased to 1800s (30min)** — supports full /24 subnet scans without timeout
- [x] **naabu timeout increased to 1800s** — matching nmap for /24 subnet coverage
- [x] **`-vv` added to all nmap presets** — richer post-completion output for parser/LLM review (excludes ping preset which doesn't benefit)
- [x] **max_concurrent_agents lowered to 2** — prevents network saturation during parallel subnet scanning (config.go default + config.yaml)
- [x] **naabu, feroxbuster, wfuzz added to heavy tools** — `heavyTools` map in `limiter.go` now has 13 tools (was 10), all subject to `heavy_tool_limit: 1`
- [x] **naabu added to per-tool cooldown defaults** — 5000ms cooldown in both `config.go` and `config.yaml`
- [x] **Port→service progression verified** — gap analysis chain (port → service) + `portScanStrategy()` LLM guidance already handles staged scanning flow correctly; no coordinator changes needed
- [x] Build clean, all tests pass

### Config Test Fixes — Complete

- [x] **Fixed `TestValidate_UnresolvedEnvVar`** — test now adds a tier referencing the provider so the unresolved env var is a hard error (matches optional-fallback-provider behavior)
- [x] **Fixed `TestLoad_ValidationFails_UnresolvedEnv`** — same fix: adds tier config so provider is required
- [x] **Added `TestValidate_UnresolvedEnvVar_OptionalProvider`** — new test verifying that fallback-only providers with unresolved keys are warned+removed (not errored)
- [x] All tests pass (zero failures)

### Expanded Target Splitting — Complete

- [x] **`expandPerTarget` space-separated support** — LLM may pass `sub1.example.com sub2.example.com`; now splits on spaces in addition to commas/newlines
- [x] **ffuf splitting** — `per_target`, 4 parallel (each instance is heavily threaded), 600s/shard, min 2 targets. Splits when multiple web services discovered on a host (e.g. ports 80, 443, 8080)
- [x] **waybackurls splitting** — `per_target`, 6 parallel (API lookups, not bandwidth-heavy), 120s/shard, min 3 subdomains
- [x] **katana splitting** — `per_target`, 4 parallel (each crawler creates many connections), 300s/shard, min 3 URLs/subdomains
- [x] **dnsx skipped** — uses stdin for bulk input, already handles parallel resolution internally
- [x] **4 new tests** — space-separated subdomains, URLs with ports, space-separated URLs, single domain no-split
- [x] Build clean, all tests pass

### Auth Error Provider Disabling — Complete

- [x] **`isAuthError()` helper** — detects 401, `authentication_error`, `token has expired`, `invalid_api_key`, `Unauthorized`
- [x] **`disableProvider()`** — marks provider as temporarily disabled with timestamp, logs user-facing instructions once (Claude: "run `claude /login`"; others: "check API key in .env")
- [x] **`isProviderDisabled()`** — checks disable map with 5-minute auto-re-enable cooldown
- [x] **`ClientForTier()` skips disabled providers** — goes straight to fallback chain instead of hitting the 401
- [x] **`Complete()` and `CompleteRaw()` detect auth errors** — on primary or fallback auth failure, disables provider immediately so subsequent calls skip it
- [x] **Before**: every LLM call hit Claude 401 → logged error → walked fallback → succeeded. Same cycle repeated on next call.
- [x] **After**: first call hits 401, disables Claude, tells user to run `claude /login`. All subsequent calls skip Claude and go straight to fallback. After 5 minutes, retries in case user refreshed.
- [x] Build clean, all tests pass

### LLM Provider Health Management — Complete

- [x] **`FailureKind` enum + `classifyError()`** — replaces `isAuthError()` with comprehensive error classification: `FailureAuth` (401, expired tokens), `FailureRateLimit` (429, rate_limit_error), `FailureSchema` (400 + tool/schema keywords, tool_use_failed), `FailureTransient` (5xx, timeouts, connection errors). `isAuthError()` kept as backward-compat wrapper.
- [x] **`providerHealth` struct** — replaces simple `map[string]time.Time` with rich health tracking: `DisabledAt`, `Kind`, `Cooldown`, `FailureCount`, `LastError`, `Warned` fields per provider
- [x] **Adaptive cooldowns via `cooldownFor()`** — auth: 5min (user must fix), rate limit: 45s (clears quickly), schema: 24h (session-permanent, won't self-heal), transient: 30s. Escalation: >2 consecutive failures doubles the cooldown (capped at 2x base).
- [x] **`markProviderFailed()` replaces `disableProvider()`** — accepts `FailureKind`, logs context-aware messages once per disable cycle (auth: "run claude /login" or "check API key"; rate limit: "will retry in X"; schema: "disabled for session"; transient: "will retry in X")
- [x] **`markProviderHealthy()`** — resets health state on successful call, clears failure count so provider starts fresh after recovery
- [x] **Provider promotion** — `promotedProviders map[string]FallbackEntry` on Router; when a fallback succeeds, `promoteProvider()` records it as the effective primary for that tier. `ClientForTier()` checks promoted provider first (before configured primary), skipping the failing provider entirely on subsequent calls. `demoteProvider()` clears promotion when promoted provider itself fails.
- [x] **`Complete()` and `CompleteRaw()` fully refactored** — both now: classify all errors (not just auth), mark failures with appropriate kind, demote promoted providers on failure, promote successful fallbacks, mark providers healthy on success. Reduced log verbosity: no more per-fallback "Trying fallback 1/4" spam.
- [x] **10 unit tests in `health_test.go`** — `TestClassifyError` (22 subtests covering all error patterns), `TestCooldownDurations`, `TestFailureKindString`, `TestMarkProviderFailed_AdaptiveCooldown` (escalation), `TestIsProviderDisabled_CooldownExpiry` (auto-re-enable), `TestIsProviderDisabled_StillCoolingDown`, `TestMarkProviderHealthy_ClearsState`, `TestProviderPromotion`, `TestHandleProviderError_FailureNone`, `TestIsAuthError_BackwardCompat`
- [x] Build clean, all tests pass

### Per-Host Sub-Agent Spawning — Complete

- [x] **`PerHostEnabled` config field** — `SubAgentConfig` gains `per_host_enabled` bool; requires `enabled: true`; Go zero-value `false` is the correct default (`config.go`)
- [x] **`config.yaml` updated** — `subagent.enabled: true`, `subagent.per_host_enabled: true`
- [x] **`SubAgent.target` field** — scopes each sub-agent to a specific host IP; empty string falls back to session target (`subagent.go`)
- [x] **`newSubAgent()` gains `target` param** — 8th arg; per-host agents pass `hostIP`, gap agents pass `""`; routes to `toolsForHostAgent()` or `toolsForSubAgent()` based on gap type (`subagent.go`)
- [x] **`toolsForHostAgent()`** — returns broad toolset for full host investigation: httpx, katana, nuclei, ffuf, nikto, curl, waybackurls, nmap, gobuster, feroxbuster, wfuzz, trufflehog, semgrep, jsrecon. Efficiency filter, not permissions (`subagent.go`)
- [x] **Target override in tool execution** — `SubAgent.Run()` uses `sa.target` when set instead of querying session target, so per-host agents always scan their assigned IP (`subagent.go`)
- [x] **`buildScopedContext()` host awareness** — per-host agents get `Target=<hostIP>` and descriptive objective in their LLM context (`subagent.go`)
- [x] **`Coordinator.spawnedHosts` tracking** — `map[string]bool` prevents duplicate sub-agents for the same host IP; initialized in `NewCoordinator()` (`coordinator.go`)
- [x] **`checkAndSpawnHostAgents()`** — queries `entity_type=ip` findings, filters already-spawned hosts, respects `max_concurrent_agents` cap (shared with gap agents), calls `spawnHostSubAgent()` (`coordinator.go`)
- [x] **`spawnHostSubAgent()`** — creates per-host sub-agent with `gapType="host"`, `target=hostIP`, agent ID `sa-N-host-<IP>`, task ID `host:<IP>`; runs in goroutine with panic recovery (`coordinator.go`)
- [x] **Wired into `Run()` loop** — `checkAndSpawnHostAgents()` called after each main agent iteration when both `Enabled` and `PerHostEnabled` are true (`coordinator.go`)
- [x] Build clean, all tests pass, binary rebuilt

### Progressive Scope Narrowing for Port Scanning — Complete

- [x] **Prompt fix (`portScanStrategy()`)** — rewritten with two modes: pre-discovery (staged approach with explicit "NARROW the scope" instructions) and post-discovery (directive: "Target ONLY the discovered live IPs. Do NOT re-scan the full subnet/CIDR") (`context.go`)
- [x] **Programmatic safety net (`resolveTargetForTool()`)** — new Case 2: when tool requires `ip`, target is a CIDR, and there are discovered `ip` findings → replaces CIDR with comma-separated list of live IPs. Even if LLM ignores prompt, code narrows automatically. First scan (no IPs yet) leaves CIDR intact (`agent.go`)
- [x] Build clean, all tests pass, binary rebuilt

### Startup Provider Probe + Effective Model Display — Complete

- [x] **`ProbeProviders()` method on Router** — sends minimal completion request ("Respond with exactly: OK", MaxTokens=4) to each unique provider (tiers + fallback chains) in parallel with 15s timeout. Marks failures via `markProviderFailed()` (triggers health/cooldown system), marks successes via `markProviderHealthy()`. Returns `[]ProbeResult` with provider, model, OK, error, latency (`client.go`)
- [x] **`GetEffectiveTierInfo()` method on Router** — calls `ClientForTier()` per tier to resolve the *actual* provider+model that will be used (respects health state, fallback promotions, disabled providers). Returns `[]TierInfo` with `Fallback bool` flag indicating fallback usage (`client.go`)
- [x] **`TierInfo.Fallback` field** — new bool field on `TierInfo` struct, propagated through `TierModel` in UI (`client.go`, `ui.go`)
- [x] **`ProbeInfo()` UI formatter** — "Providers" section showing each probed provider with OK/FAIL status, latency for successes, truncated error for failures. Uses seafoam green for OK, coral for FAIL (`ui.go`)
- [x] **`ModelInfo()` updated** — fallback tiers annotated with orange "(fallback)" tag; all-failed tiers show coral "no provider available" message (`ui.go`)
- [x] **`tierModelInfo()` in main.go rewritten** — calls `ProbeProviders()` first, then `GetEffectiveTierInfo()`, displays both provider probe results and effective tier assignments
- [x] Build clean, all tests pass, binary rebuilt

### Entity-Driven Sub-Agent Tool Selection — Complete

- [x] **`entityToolMapping` var** — maps entity_type → tool names. IP unlocks nmap/naabu; port unlocks nmap (service scan); service unlocks httpx/katana/ffuf/feroxbuster/nuclei/curl/nikto/gobuster/wfuzz/nmap; domain unlocks dnsx/waybackurls; endpoint unlocks curl/nuclei/ffuf; javascript_source unlocks jsrecon; source_file unlocks trufflehog/semgrep; technology unlocks nuclei (`subagent.go`)
- [x] **`entityDrivenTools()`** — computes available tools from entity counts + mapping, filtered to tools that exist in the registry. IP is always implicitly present for per-host agents (`subagent.go`)
- [x] **`refreshToolsFromFindings()`** — called at start of each turn for per-host agents; recomputes toolset from current entity counts, preserves pruning (blacklisted/exhausted tools stay removed), logs newly unlocked tools (`subagent.go`)
- [x] **`buildHostObjective()`** — stage-aware objective string: "Discover open ports" → "Identify services" → "Probe services, crawl web" → "Deep analysis, scan for vulnerabilities" → "Continue investigating" based on entity count progression (`subagent.go`)
- [x] **Static `toolsForHostAgent()` deprecated** — kept as fallback but no longer called; replaced by `entityDrivenTools()` in `newSubAgent()` constructor
- [x] **Removed inappropriate tools** — waybackurls (needs domain, not IP), semgrep (needs source code), trufflehog (needs repos) no longer in initial toolset; only unlocked when relevant entity types are discovered
- [x] **Spawn log now shows initial tools** — `[nmap naabu]` instead of 14 tools, grows progressively
- [x] Build clean, all tests pass, binary rebuilt

### Hierarchical Recon Tree — Complete

- [x] **Schema: `recon_nodes` table** — `(id, session_id, node_type, value, parent_id, expanded, expanded_at, expanded_by, metadata, source_tool, created_at)` with self-referencing `parent_id` FK. Expression-based unique index `COALESCE(parent_id, 0)` to handle NULL parent dedup (`store.go`)
- [x] **CRUD operations** — `UpsertReconNode()` (insert-or-ignore + fetch existing), `MarkNodeExpanded()`, `MarkNodeExpandedByValue()`, `GetReconNode()`, `FindReconNode()`, `GetChildNodes()`, `GetRootNodes()` (`recontree.go`)
- [x] **Tree queries** — `GetReconTree()` (full hierarchical JSON via in-memory tree building from flat query), `GetUnexpandedNodes()` (filtered by node type, with parent context JOIN), `GetNodeCounts()`, `GetNodeTypeCounts()` (`recontree.go`)
- [x] **Ingestion bridge** — `IngestFindingsToTree()` maps flat findings to tree nodes with correct parent-child relationships: IP→root, port→under IP, service→under port, technology→under service, subdomain→under domain, endpoint/url→root, vulnerability→root. Handles value parsing (`tcp:80` → `80/tcp`, `80:http` → service under port) (`recontree.go`)
- [x] **Wired into both save paths** — `IngestFindingsToTree()` called after `SaveFindings()` in `executeIteration()` (main agent) and `SubAgent.Run()` (sub-agents) (`iteration.go`, `subagent.go`)
- [x] **Text rendering for LLM context** — `RenderTreeText()` produces compact tree with `✓` (expanded) and `○` (unexpanded) markers, indented hierarchy, source tool annotations, configurable max nodes with truncation (`recontree.go`)
- [x] **Tree-aware sub-agent objectives** — `buildHostObjective()` uses `GetUnexpandedNodes()` to generate precise objectives like "Probe 3 unexplored service(s)" instead of generic entity-count-based objectives. Falls back to flat counts when tree is empty (`subagent.go`)
- [x] **Tree-aware tool refresh** — `refreshToolsFromFindings()` uses `GetNodeTypeCounts()` from recon tree when available, falls back to `GetEntityCounts()` from flat findings. Ensures tools unlock based on what's been discovered in the tree (`subagent.go`)
- [x] **Tree summary in LLM context** — `AgentContext.ReconTreeSummary` field populated by `buildScopedContext()` for per-host agents; injected into `FormatToolSelect()` prompt as "Attack surface tree" section (`context.go`, `subagent.go`)
- [x] **16 unit tests** — CRUD (insert, dedup, parent-child, expand, find, roots), tree queries (full tree build, unexpanded filtering, node counts, type counts), ingestion (IP+ports+services, domain+subdomains, idempotency), rendering (markers, empty tree, truncation) (`recontree_test.go`)
- [x] Build clean, all tests pass (full suite)

### Recon Tree Polish — Complete

- [x] **Parent node auto-expansion** — `IngestFindingsToTree()` now marks parent nodes as expanded when children are attached. Ingestion helpers (`ingestPort`, `ingestService`, `ingestTechnology`, `ingestSubdomain`) return parent IDs; collected in `parentsExpanded` map and marked expanded at end of ingestion cycle. Example: when nmap discovers ports on an IP, the IP gets `expanded=true, expanded_by=nmap` (`recontree.go`)
- [x] **Main agent recon tree context** — `ContextBuilder.Build()` now calls `store.RenderTreeText()` to populate `AgentContext.ReconTreeSummary`. Previously only sub-agents got tree context via `buildScopedContext()`; now the main agent also sees the hierarchical attack surface in its `FormatToolSelect()` prompt (`context.go`)
- [x] **Recon tree terminal UI** — `ui.ReconTree()` function renders styled hierarchical tree with color-coded node types (white=IP, ocean=domain, claw=port, seafoam=service, purple=technology, coral=vulnerability), expansion markers (green ✓/yellow ○), source tool annotations, and node count stats. `ui.TreeNode` type keeps UI decoupled from store. Wired into session summary in `main.go` after `SessionSummaryInventory` via `convertReconTreeNodes()` bridge (`ui.go`, `main.go`)
- [x] **5 new tests** — IP expanded when ports added, port expanded when service added, domain expanded when subdomains added, root-only nodes stay unexpanded, service expanded when technology added (`recontree_test.go`)
- [x] Build clean, all tests pass (21 recon tree tests total)

### Deferred

- [ ] Write queue if SQLite contention observed (conditional on real-world load)

### Shard Log Verbosity Fix — Complete

- [x] **Replaced per-shard logging with smart logging** — silent shards (0 bytes, no error) are no longer logged individually; only shards with output or errors are logged
- [x] **Periodic progress summaries** — every N shards (adaptive: max(5, min(len/10, 50))), logs `[split] Progress: X/Y shards complete (Z with output, W failed)` instead of 254 individual lines
- [x] **Atomic counters** — `sync/atomic.Int64` for completed/withOutput/withErrors counts, safe across concurrent goroutines
- [x] Build clean, all tests pass

### Mode Coverage Verification — Complete

- [x] **All 7 tool manifests with splitting configs are mode-agnostic** — no `modes:` field in any YAML; splitting activates based on target shape + manifest config only
- [x] **`splitexec.go`, `splitter.go`, `iteration.go` have zero mode-specific logic** — execution path is entirely mode-independent
- [x] **`portScanStrategy()` correctly handles all 3 security modes** — `pentest`, `recon`, `bounty` (note: mode is `bounty`, not `bugbounty`)
- [x] **Auth error disabling is provider-scoped, not mode-scoped** — no mode references in `client.go`

### jsRecon + reposentry Tool Manifests — Complete

- [x] **`tools/scripts/jsrecon-analyze.sh` created** — wrapper script for jsRecon REST API; supports `--url`, `--file`, and `--stdin` modes; uses `jq` for JSON payload construction, `curl` for API calls; respects `JSRECON_HOST` and `JSRECON_API_KEY` env vars
- [x] **`tools/jsrecon.yaml` created** — JavaScript AST analysis tool manifest; 3 presets (url, file, stdin); produces secret, endpoint, path, technology, graphql_operation, call_pattern; JSON parsing with `json_path` filters per finding type + custom regex extractors for AWS keys, JWT, API endpoints, internal URLs, GitHub tokens, private keys; LLM review for security context
- [x] **`tools/reposentry.yaml` created** — GitHub/Bitbucket org security scanner manifest; 8 presets (quick, standard, deep, secrets_only, deps_only, report, recent, critical); two-step command (`scan --no-progress && report --json`); produces secret, vulnerability, source_file; JSON parsing with extractors for secrets, vulns, dependency vulns, AI findings, file paths, repos, severity; custom regex extractors for AWS keys, GitHub tokens, JWT, private keys, CVE/CWE IDs; LLM review for organizational risk
- [x] **README updated** — tools table: 15 → 17 tools, added jsrecon and reposentry entries
- [x] Build clean, all tests pass

- [x] **Feature 1: Cross-session memory** — `MemoryStore` wired into `ContextBuilder`, previous sessions + historical entity counts + guidance rendered in `FormatToolSelect()` and `FormatAnalysis()` prompts (`context.go`, `store/memory.go`)
- [x] **Feature 2: Tool effectiveness metrics** — `GetToolMetrics(target)` aggregates per-tool success rate, avg yield, timeouts, avg duration from `tool_runs JOIN sessions`; rendered in tool-select prompt (`store.go`, `context.go`)
- [x] **Feature 3: LLM prompt/response logging** — `llm_calls` table extended with `latency_ms`, `fallback_provider`, `prompt_hash`, `response_text`; `trackInfo` struct carries metadata through `trackCost()`; `hashMessages()`, `hashRequest()`, `truncateResponse()` helpers; agent call hook passes all fields through (`client.go`, `agent.go`, `store.go`)
- [x] **Feature 4: Reflection persistence** — `reflections` table with `SaveReflection()` and `GetRecentReflections()`; `ReflectOnResult()` wired into `executeIteration()` after yield tracking (only on failed/zero-yield runs to save costs); recent reflections rendered in LLM prompts as "lessons learned" (`reflection.go`, `iteration.go`, `store.go`, `context.go`)
- [x] Build clean, all tests pass

### LLM Provider Fallback Chains — Complete

- [x] **`FallbackConfig` updated** — added optional `Model` field so each fallback entry specifies which model to use, eliminating fragile `findModelForProvider` search as primary resolution (`config.go`)
- [x] **`FallbackEntry` type added** — `{Provider, Model}` struct returned by new `GetFallbackChain()` method (`config.go`)
- [x] **Router fallbacks changed from single-hop to ordered chain** — `fallbacks map[string][]config.FallbackEntry` replaces `map[string]string`; multiple entries for same `from` provider collected in YAML order (`client.go`)
- [x] **`Router.Complete()` walks full chain** — on primary failure, iterates through all fallback providers with per-hop logging; returns "all providers failed" only when entire chain exhausted (`client.go`)
- [x] **`Router.CompleteRaw()` added** — accepts pre-built `CompletionRequest` (with Tools, JSONSchema, etc.) and walks same fallback chain; used by `CompleteStructured` to get fallback support without duplicating chain logic (`client.go`)
- [x] **`Router.ClientForTier()` walks chain** — primary provider init failure tries each fallback in order before giving up (`client.go`)
- [x] **`CompleteStructured` updated** — both `completeViaFunctionCall` and `completeViaJSONFallback` now route through `Router.CompleteRaw()` instead of calling `client.Complete()` directly, so structured output gets full fallback chain support (`structured.go`)
- [x] **6 providers configured in config.yaml** — claude (primary, OAuth), groq, gemini, mistral, openrouter, nvidia, zai, lmstudio; all with `${ENV_VAR}` API keys from `.env`
- [x] **Fallback chains configured** — claude → groq → gemini → mistral → openrouter; groq → gemini → openrouter; gemini → openrouter; each with model override (`config.yaml`)
- [x] **Detailed fallback logging** — `[llm]` log lines show which provider failed, how many fallbacks available, each fallback attempt, and which succeeded (`client.go`)
- [x] **Total LLM failure: exponential backoff** — `consecutiveLLMFailures` counter on Agent, 2s→4s→8s→16s→32s→64s backoff with clear user-facing event messages (`agent.go`)
- [x] **Total LLM failure: circuit breaker** — after 5 consecutive LLM failures (all providers failed), session pauses instead of burning iterations; iteration counter NOT incremented during LLM backoff to preserve budget (`agent.go`)
- [x] Build clean, all tests pass

### Terminal UI Styling — Complete

- [x] Added `charmbracelet/lipgloss v1.1.0` dependency to go.mod
- [x] Created `internal/ui/ui.go` — lipgloss styles, Zoidberg ASCII art banner, all event formatters, lobster spinner, eval helpers
- [x] Wired styled startup banner into `main.go` (3 variants: prompt extraction, explicit flags, resume session)
- [x] Wired styled iteration/event output in `logEvents` goroutine (all 12 event types including sub-agent spawn/complete)
- [x] Wired styled session summary with rounded border box
- [x] Styled `eval.go` output (score table with color-coded scores, probe results, recommended model)
- [x] Color palette: lobster red-orange, ocean teal, seafoam green, coral errors, purple discoveries
- [x] Lobster spinner for long-running operations (animated walk cycle)
- [x] Build clean, all tests pass

## Key Design Principles

- **Intelligence before parallelism** — signal detection delivers value without any parallelism
- **Output profiles are tool-agnostic** — `port_scan` covers nmap, naabu, masscan; `web_crawl` covers katana, waybackurls, webscope
- **Discovery suggestions are objective-focused** — recommend goals ("test database auth", "dump exposed source"), not specific tools; let selectTool() pick the best available tool. Optional ToolHint allows skipping LLM call when mapping is obvious
- **All prompts in config.yaml** — tunable without recompiling
- **No hardcoded signal patterns** — LLM generalizes from profile examples
- **Runner interface** — consumers (main.go, gateway, webui) program against `Runner` interface; `NewRunner()` factory picks `Agent` or `Coordinator` based on config

### UI Fix — Complete

- [x] Fix broken lobsterArt: create `internal/ui/banner.txt` with ASCII art
- [x] Fix broken lobsterArt: update `ui.go` to use `//go:embed` instead of string literal

### Target-Splitting Parallel Execution — Complete

- [x] **`SplittingConfig` added to `ToolManifest`** — per-tool opt-in with strategy, max_parallel, shard_timeout, min_targets (`registry.go`)
- [x] **`tools/splitter.go` created** — `SplitTarget()`, `ShardTimeout()`, `ShardMaxParallel()`, CIDR expansion (handles /20-/32), comma/newline/space-separated target splitting, per_host and per_target strategies
- [x] **`agent/splitexec.go` created** — `splitAndExecute()` transparent fan-out/fan-in: detects splittable targets, fans out into N parallel subprocesses via goroutines + semaphore, merges stdout/stderr/errors into single `RunResult`
- [x] **Rate limiter bypass for shards** — `RunDirect()` and `RunWithStdinDirect()` on `tools.Runner` create temporary limiter-less runner instances (concurrency-safe) so shards don't serialize on `HeavyToolLimit: 1`
- [x] **Wired into `executeIteration()`** — `splitAndExecute()` called between target resolution and `executeToolWithRetry()`, transparent to parsing/signals/yield tracking
- [x] **`EventToolSplit` event type** — emitted when splitting activates, shows tool, target, shard count, max parallel, strategy
- [x] **`ui.ToolSplit()` formatter** — styled output for the SPLIT event in terminal UI
- [x] **Tool YAMLs updated** — splitting enabled for nmap (per_host, 8 parallel, 180s/shard), naabu (per_host, 10 parallel, 120s), nuclei (per_target, 6 parallel, 300s), httpx (per_target, 10 parallel, 60s)
- [x] **Failure tolerance** — partial shard failures don't block successful ones; partial output from failed shards still included in merged result
- [x] **22 new tests** — 17 splitter tests (CIDR expansion, edge cases, strategies), 5 merge tests (all-success, all-failed, partial failure, nil results, countSuccessful)
- [x] Build clean, all agent+tools tests pass

## Known Issues

- Git repo corrupted (`error: bad tree object HEAD`) — use `go build -buildvcs=false`

## Architecture Summary

```
Entrypoints (main.go, gateway.go)
  └── NewRunner(cfg) → Agent or Coordinator
       ├── Agent (sequential + L1/L2 intelligence)
       │   ├── Layer 1: Signal Analysis (every tool run)
       │   ├── Layer 2: Discovery Engine (on critical signals)
       │   └── Action Queue (objective-focused pivots)
       └── Coordinator (parallel-capable)
           ├── Main Agent (regular Agent loop)
           ├── findReactiveGaps() → signal-derived entity types
           ├── spawnSubAgent() → goroutine per gap
           │   └── SubAgent (gap-scoped tools, own memory, own action queue)
           ├── checkAndSpawnHostAgents() → per-host sub-agents
           │   └── SubAgent (broad toolset, target=host IP, full recon)
           ├── monitorFindings() → findings bus, budget enforcement
            └── TaskRegistry → CRUD lifecycle for all agents
```

### Recon/Quick Mode Pipeline Rework — Complete

Goal: Align both recon ("turtle") and quick ("rabbit") modes with the 9-stage cyclical pipeline defined in `docs/pipeline.yaml`.

- [x] **Full audit** of pipeline.yaml vs codebase — identified gaps in tools, entity types, enrichment techniques, and cycle handling
- [x] **Comprehensive enrichment_map in config.yaml** — covers all 8 actionable pipeline stages with ~40 techniques across 14 entity types (domain, subdomain, ip, cidr, service, tls_endpoint, endpoint, url, parameter, source_file, dependency, vulnerability, secret). Each technique has tools, description, ai_review tier, and requires_enrichment gates.
- [x] **Updated priority chains in decider.go** — all 6 chain sets now include `tls_endpoint`, follow pipeline stage ordering, use consistent entity type names
- [x] **ShouldSkipTechnique() quick whitelist** — updated in `planning.go` to match enrichment map technique names
- [x] **modeStrategy() recon mode** — full pipeline description with backward edges (PTR → subdomain, TLS SAN → subdomain, JS hosts → subdomain)
- [x] **quickModeDirective()** — signal-driven "rabbit" philosophy: same pipeline stages but drill into anomalies, stop early on confirmed findings
- [x] **Entity synthesis engine** — `synthesis.go` with `synthesizeEntities()`:
  - TLS endpoint synthesis: HTTPS services (443:https, 993:imaps, etc.) and HTTPS endpoint URLs automatically create `tls_endpoint` entities
  - Backward edge detection: PTR hostnames, URL-referenced hosts, and JS-discovered hosts automatically create `subdomain` entities (filtered by root domain match)
  - Dedup against existing entities in DB
- [x] **Wired into all 3 save paths** — main agent (`iteration.go`), concurrent execution (`concurrent.go`), sub-agents (`subagent.go`)
- [x] **IngestFindingsToTree tls_endpoint support** — `recontree.go` handles `tls_endpoint` nodes, attaches under port or IP parent
- [x] **UI color for tls_endpoint** — seafoam green in terminal recon tree display
- [x] **Pipeline-aware plan generation** — `buildPlanPrompt()` now includes full 8-stage pipeline description, backward edge awareness, and mode-specific planning guidance (recon/bounty/pentest)
- [x] **Pipeline-aware plan revision** — `buildRevisionPrompt()` prompts LLM to check for backward edges and missing TLS analysis steps
- [x] **28 new tests** — 11 synthesis integration tests + 17 helper function tests (isTLSService, extractRootDomain, isSubdomainCandidate, parseServiceValue, extractHostPort)
- [x] Build clean, all tests pass, binary rebuilt

**Files created:**
- `internal/agent/synthesis.go` — Entity synthesis engine (TLS endpoints + backward edges)
- `internal/agent/synthesis_test.go` — 28 tests

**Files modified:**
- `config.yaml` — Full enrichment_map (~150 lines)
- `internal/agent/decider.go` — Priority chains (6 chain maps)
- `internal/agent/planning.go` — Quick whitelist, plan prompts (pipeline stages + backward edges)
- `internal/agent/context.go` — modeStrategy(), quickModeDirective()
- `internal/agent/iteration.go` — Entity synthesis hook
- `internal/agent/concurrent.go` — Entity synthesis hook
- `internal/agent/subagent.go` — Entity synthesis hook
- `internal/store/recontree.go` — tls_endpoint ingestion
- `internal/ui/ui.go` — tls_endpoint color

### Curated Port List Integration — Complete

- [x] **nmap.yaml — "interesting" preset** — curated ~100 ports covering RDP, SMB, LDAP, Redis, etcd, Kubernetes, VNC, WinRM, management consoles, web servers, caches. Uses explicit `-p` list instead of `--top-ports`
- [x] **nmap.yaml — "http" preset** — all HTTP/HTTPS ports: standard web, app servers (Tomcat, WebLogic, JBoss), API gateways, management UIs, Kubernetes API, proxies. Use before httpx probing
- [x] **naabu.yaml — "interesting" preset** — same curated port list as nmap, high-rate scan
- [x] **naabu.yaml — "web" preset replaced** — old 9-port list (`80,443,8080,8443,8000,8888,3000,5000,9090`) replaced with comprehensive HTTP services list (~60 ports)
- [x] **httpx.yaml — "web_ports" preset** — uses `-ports` flag to probe a domain/IP across all curated HTTP ports; discovers web services on non-standard ports without needing prior port scan
- [x] **portScanStrategy() updated** — both pre-discovery and post-discovery guidance now includes "TARGETED PORT PRESETS" section recommending `interesting`/`web`/`http`/`web_ports` presets with mode-specific advice (quick: use "interesting" instead of top-1000; recon: use "interesting" first, then "standard" to catch stragglers)
- [x] Build clean, all tests pass

**Port list sources:**
- ALL Interesting Services (~100 ports): SSH, HTTP, SMB, LDAP, IPMI, CUPS, RDP, Redis, etcd, K8s, VNC, WinRM, management consoles, web servers, memcached
- HTTP Services (~60 ports): subset of above focused on ports likely to serve HTTP/HTTPS content

### Custom Wordlist Support — Complete

- [x] **`WordlistConfig` structs in config.go** — `WordlistConfig` (BasePath, Categories map), `WordlistCategory` (Description, Default, Lists), `WordlistEntry` (Name, Path, Description)
- [x] **`ResolveWordlistPath()` method** — resolves category names, "category:name" pairs, absolute paths, relative paths, and name-search across all categories
- [x] **`defaultWordlistCategories()`** — 7 built-in categories (content, files, dns, params, vhosts, passwords, api) with SecLists-relative paths and LLM-friendly descriptions
- [x] **`applyDefaults()` updated** — BasePath defaults to `$SECLISTS_PATH` env var or `/usr/share/seclists`; categories default to `defaultWordlistCategories()`
- [x] **Runner wordlist integration** — `SetWordlistConfig()`, `resolveWordlistVar()`, `resolveWordlists()` (handles both `{wordlist}` and auto-populates `{wordlist_flag}` for tools like dnsx)
- [x] **Wordlist resolution wired into both `Run()` and `RunWithStdin()`** — after preset resolution, before variable validation
- [x] **`RunDirect()`/`RunWithStdinDirect()` propagate `wordlistCfg`** to temporary runners
- [x] **`SECLISTS_PATH` added to `safeEnvKeys`**
- [x] **main.go wired** — `runner.SetWordlistConfig(&cfg.Tools.Wordlists)` after limiter setup
- [x] **ffuf.yaml rewritten** — command template uses `{wordlist}` (no hardcoded default); all presets use `params.wordlist` with category references (e.g. `"content:common"`, `"files:raft-medium-files"`); added `api` and `quickhits` presets
- [x] **dnsx.yaml refactored** — command template uses `{wordlist_flag}`; brute preset uses `params.wordlist: "dns:subdomains-5k"` instead of hardcoded path in flags
- [x] **`buildWordlistCatalog()` function** — renders compact LLM-friendly catalog of all wordlists grouped by category with descriptions and usage examples
- [x] **Wordlist catalog populated in agent** — `buildWordlistCatalog(&config.Tools.Wordlists)` called after `ContextBuilder.Build()` in both `agent.go` and `coordinator.go`
- [x] **Wordlist catalog injected into `FormatToolSelect()` prompt** — appears after port scanning strategy, before "Findings so far"
- [x] **Wordlist usage instructions in LLM prompt** — instruction block includes `category:name` reference format guidance
- [x] **config.yaml wordlists section** — documented example under `tools:` showing `base_path` override and custom list addition
- [x] Build clean, all tests pass

**Files modified:**
- `internal/config/config.go` — WordlistConfig/Category/Entry structs, ResolveWordlistPath(), defaultWordlistCategories(), applyDefaults()
- `internal/tools/runner.go` — wordlistCfg field, SetWordlistConfig(), resolveWordlistVar(), resolveWordlists(), SECLISTS_PATH in safeEnvKeys
- `internal/agent/context.go` — WordlistCatalog field on AgentContext, buildWordlistCatalog(), FormatToolSelect() catalog injection + instruction
- `internal/agent/agent.go` — WordlistCatalog populated after Build()
- `internal/agent/coordinator.go` — WordlistCatalog populated after Build()
- `cmd/zoidberg/main.go` — runner.SetWordlistConfig() call
- `tools/ffuf.yaml` — rewritten with params.wordlist category refs
- `tools/dnsx.yaml` — refactored to use params.wordlist + {wordlist_flag}
- `config.yaml` — wordlists section with commented examples

### Bundled Wordlists + Pattern Scanner Integration — Complete

Goal: Full integration of user's personal security wordlists and regex patterns into Zoidberg, plus recommended community wordlists from GitHub.

#### Wordlist Downloads — Complete

- [x] **4 user custom files** downloaded to `tools/wordlists/`:
  - `api.txt` (793 lines) — API paths
  - `defaultPaths.txt` (2640 lines) — web paths
  - `newInteresting.txt` (11 lines) — high-value paths
  - `regex.txt` (2285 lines) — detection regex patterns
- [x] **6 community wordlists** downloaded to `tools/wordlists/`:
  - `n0kovo-subdomains-small.txt` (200k lines) — SSL cert-derived DNS, fast
  - `n0kovo-subdomains-medium.txt` (500k lines) — SSL cert-derived DNS, standard
  - `assetnote-best-dns.txt` (9.5M lines) — BigQuery-derived DNS, exhaustive
  - `assetnote-httparchive-dirs.txt` (702k lines) — real directory paths from HTTP Archive
  - `boom-fuzz.txt` (5366 lines) — curated dangerous/sensitive file paths
  - `assetnote-api-routes.txt` (365k lines) — real API routes from HTTP Archive

#### Bundled Wordlist Path Resolution — Complete

- [x] **`BundledDir` field on `WordlistConfig`** — set automatically from `Tools.Dir + "/wordlists/"` in `applyDefaults()`
- [x] **`absPath()` updated** — paths prefixed with `"bundled:"` resolve against `BundledDir` instead of `BasePath` (SecLists root)
- [x] **9 bundled wordlists registered** in `defaultWordlistCategories()`:
  - `content` category: +4 entries (custom-paths, custom-interesting, assetnote-dirs, fuzz-dangerous)
  - `dns` category: +3 entries (n0kovo-200k, n0kovo-500k, assetnote-best-dns)
  - `api` category: +2 entries (custom-api, assetnote-api-routes)

#### Pattern Scanner — Complete

- [x] **`internal/agent/patterns.go` created** — `PatternScanner` with 17 curated regex categories:
  - private_keys, jwt_tokens, aws_keys, github_tokens, stripe_keys, google_keys, slack_tokens
  - webhook_urls, url_credentials, jdbc_strings, aws_infrastructure, firebase_config
  - serialization_markers, error_messages, dangerous_functions, tech_fingerprints, generic_secrets
- [x] **Vendor pattern loader** — loads additional patterns from `regex.txt` at startup with noise filtering
  - `isVendorAPIKeyPattern()`, `isCredEnvVarPattern()`, `isNamedCredentialPattern()` classifiers
  - `isTooGeneric()` filters ~17 known noisy patterns (bare `secret.+`, `token.+`, generic UUID, etc.)
  - `isCoveredByCurated()` prevents duplicate detection from overlapping curated patterns
- [x] **Thread-safe singleton** via `sync.Once` (`GetPatternScanner(toolsDir)`)
- [x] **`ScanOutput()`** — limits to 512KB, caps at 5 matches per category, dedupes values within category
- [x] **Produces `[]Signal`** compatible with existing intelligence pipeline

#### Pattern Scanner Wired Into Execution — Complete

- [x] **`iteration.go`** — pattern scanner runs as step 5a0 before LLM signal analysis (5a), signals merged
- [x] **`subagent.go`** — pattern scanner runs before LLM analysis, signals merged with LLM signals
- [x] **`agent.go`** — `patternScanner *PatternScanner` field, initialized in `NewAgent()` via `GetPatternScanner(cfg.Tools.Dir)`

#### Tests — Complete

- [x] **`internal/agent/patterns_test.go` created** — 20 tests:
  - Detection: private keys, JWT, AWS keys, GitHub tokens, Stripe keys, Google keys, Slack tokens, AWS infrastructure, error messages, serialization markers, Firebase config, JDBC strings, URL credentials, webhook URLs, multiple secret types
  - Behavioral: empty output, maxBytes limiting, per-category match capping, dedup, no false positives on clean nmap output
- [x] All 20 tests pass, build clean

#### Housekeeping — Complete

- [x] **`.gitignore` updated** — large community wordlists excluded (`assetnote-*.txt`, `n0kovo-*.txt`, `boom-fuzz.txt`); user's custom files (api.txt, defaultPaths.txt, newInteresting.txt, regex.txt) remain tracked

**Files created:**
- `internal/agent/patterns.go` — Pattern scanner (singleton, 17 curated categories, regex.txt vendor loader, ScanOutput)
- `internal/agent/patterns_test.go` — 20 tests
- `tools/wordlists/api.txt`, `defaultPaths.txt`, `newInteresting.txt`, `regex.txt` — User custom files
- `tools/wordlists/n0kovo-subdomains-small.txt`, `n0kovo-subdomains-medium.txt`, `assetnote-best-dns.txt`, `assetnote-httparchive-dirs.txt`, `boom-fuzz.txt`, `assetnote-api-routes.txt` — Community wordlists

**Files modified:**
- `internal/config/config.go` — BundledDir field, absPath() bundled: prefix, applyDefaults() BundledDir, defaultWordlistCategories() +9 entries
- `internal/agent/agent.go` — patternScanner field + init in NewAgent()
- `internal/agent/iteration.go` — Pattern scanner step 5a0, signal merging
- `internal/agent/subagent.go` — Pattern scanner pre-filter, signal merging
- `.gitignore` — Large community wordlist exclusions

### LLM Profile Enhancement (Pattern Scanner Awareness) — Complete

Goal: Enhance all LLM intelligence profiles to be aware of the regex-based pattern scanner, so the LLM focuses on what it uniquely contributes (contextual analysis, obfuscated secrets, cross-correlation) instead of duplicating deterministic regex matches.

#### Layer 1 Output Profiles (config.yaml) — Enhanced

- [x] **web_crawl** — Added scanner-awareness NOTE, +4 examples (credential query params, secret-bearing file paths, Firebase config paths, archived .env snapshots), +2 priorities (config file credentials, cloud config endpoints)
- [x] **http_response** — Added scanner-awareness NOTE, +6 examples (JS config objects, base64 config blobs, Set-Cookie weak attributes, connection strings in errors, HTML comments with debug creds, Sentry DSN/analytics API keys), +3 priorities (JS config secrets, base64 blobs, connection strings)
- [x] **port_scan** — Added scanner-awareness NOTE, +5 examples (nmap script output, service banner details, RDP/VNC/SSH combo, K8s/etcd/Docker ports, IPMI/BMC), +3 priorities (container orchestration, BMC, anonymous FTP/SNMP)
- [x] **vuln_scan** — Added scanner-awareness NOTE, +3 examples (nuclei .env correlation, deserialization+serialization markers, multi-info-disclosure stack reveal), +2 priorities (deserialization matching, combined info disclosure)
- [x] **source_analysis** — Added scanner-awareness NOTE, +6 examples (concatenated secrets, commented-out creds, git history secrets, admin/role bypass, SSRF-prone code, race conditions), +3 priorities (concatenated secrets, auth bypass logic, SSRF paths)
- [x] **fuzz** — Added scanner-awareness NOTE, +5 examples (config/env files, backup archives, API docs, phpinfo, content-length baselines), +3 priorities (env/config files, API docs, phpinfo/server-status)

#### Layer 2 Analysis Profiles (config.go defaults) — Enhanced

- [x] **infrastructure** — Added scanner-awareness NOTE referencing AWS infrastructure/Firebase/tech fingerprint detection, +2 examples (S3+CloudFront correlation, Firebase Firestore rule check), +1 priority (cloud resource misconfiguration)
- [x] **attack_surface** — Added scanner-awareness NOTE, +2 examples (AWS key + S3 correlation, JDBC string in error = new target), +1 priority (scanner-detected secrets + API endpoints)
- [x] **vulnerability** — Added scanner-awareness NOTE referencing serialization markers/error detection, +2 examples (Java serialization + deserialization endpoint, SQL error correlation), +1 priority (deserialization + scanner format match)
- [x] **secrets** — Rewrote guidance with detailed scanner coverage list (17 categories + 700+ vendor patterns), 4-point focus framework (validation, correlation, obfuscated, scope), +4 examples (Slack webhook structure, vendor key prioritization, base64 blobs, JS concatenation), +2 priorities (obfuscated secrets, scanner-service correlation)
- [x] **source_analysis** — Added scanner-awareness NOTE, +3 examples (dangerous function tracing, PHP serialization correlation, config template vs deployed), +2 priorities (dangerous functions at endpoints, deserialization with user input)

#### Verification — Complete

- [x] Build compiles clean (`go build -buildvcs=false ./...`)
- [x] All agent tests pass (20 pattern scanner + all other agent tests)
- [x] All config tests pass

**Files modified:**
- `config.yaml` — All 6 Layer 1 output profiles enhanced (web_crawl, http_response, port_scan, vuln_scan, source_analysis, fuzz)
- `internal/config/config.go` — All 5 Layer 2 analysis profiles enhanced (infrastructure, attack_surface, vulnerability, secrets, source_analysis)

### Report Generator Rewrite — Complete

Goal: Transform the flat data-dump report into a structured, analyst-quality security report with deduplication, host-centric views, and intelligent grouping.

#### Problems Identified (from campuscloud.io report)

- 74 entity types with massive duplication from LLM intelligence signals (e.g., "Security header absence" / "Security header gap" / "Security header gaps" — same finding 3x)
- Admin panel findings duplicated 4 ways with slight label variation
- Raw JSON metadata blobs dumped as finding values
- Endpoints listed without host context (bare "config", "debug", "/")
- False-positive secrets (subdomain fragments: "passwordreset.campuscloud")
- 21 unverified WebSocket probe paths listed as vulnerabilities
- DNS records as flat value dump (47 records, no grouping)
- Recon tree (host→port→service hierarchy) available but unused
- Attack paths only generated for pentest/bounty modes (recon excluded)
- No logical grouping — flat alphabetical entity type tables

#### Changes Implemented

- [x] **Signal deduplication engine** — `canonicalEntityTypes` map normalizes 30+ intelligence signal variants to canonical forms (e.g., "Security header absence" + "Security header gap" + "Security header gaps" → "security header issue"). Within each canonical group, `deduplicateValues()` normalizes finding text (removes parenthetical abbreviations, filler words) and keeps highest-confidence version
- [x] **Junk filtering** — `filterJunkFindings()` removes: `metadata` and `raw` entity types entirely, JSON-blob finding values, false-positive secrets (subdomain fragments without credential markers), bare endpoint words without host context
- [x] **Recon tree attack surface section** — `renderAttackSurface()` renders `store.GetReconTree()` as visual hierarchy with `[+]`/`[ ]` expansion markers, inline metadata (product/version/banner), source tool annotations, discovery summary statistics by node type
- [x] **Logical section grouping** — `sectionDefinitions` maps entity types into 7 report sections: Vulnerabilities, Security Misconfigurations, Sensitive Data Exposure, Infrastructure, DNS & Domains, Web Application, Exposed Environments. Unassigned types go to "Other Findings"
- [x] **Infrastructure rendered as compact lists** — `renderInfraSection()` shows subdomains/IPs/ports as bullet lists grouped by entity type, not wide markdown tables with empty columns
- [x] **Attack paths enabled for all modes** — removed pentest/bounty gate; recon mode framed as "Potential Attack Paths" with "theoretical until verified" caveat
- [x] **Richer LLM context for executive summary** — feeds recon tree text + categorized findings to LLM; system prompt asks for specific hosts/services/findings (not vague counts)
- [x] **Richer LLM context for attack paths** — includes recon tree + mode-aware system prompt
- [x] **Richer LLM context for recommendations** — includes deduplicated security issues from canonical entity types
- [x] **Findings by Category table** — risk overview includes per-section finding counts
- [x] **Human-readable durations** — `formatDuration()` shows "32.5s" or "1.2m" instead of raw milliseconds
- [x] **Value truncation** — `truncateValue()` prevents 2000-char JSON blobs from breaking table layout
- [x] **Helper: `sortedKeys()` generic** — type-parameterized map key sorter

#### ReportData Struct Changes

- Added `ReconTree []*store.ReconTreeNode` — hierarchical attack surface from `store.GetReconTree()`
- Added `ReconTreeText string` — text rendering from `store.RenderTreeText()` for LLM context

#### New Report Structure

1. Session Information
2. Executive Summary (LLM — with recon tree + categorized findings context)
3. Risk Overview (severity table + findings-by-category table)
4. Attack Surface (recon tree visualization + discovery summary)
5. Potential Attack Paths (LLM — all modes, mode-aware framing)
6. Critical & High Severity Findings (table with OWASP mapping)
7. Detailed Findings (by logical section, not raw entity type)
8. Recommendations (LLM — with security issue context)
9. Tool Execution History + Metrics (when IncludeStats=true)

#### Verification

- [x] Build clean (`go build -buildvcs=false ./cmd/zoidberg/`)
- [x] All tests pass (`go test -buildvcs=false ./...`)
- [x] Binary rebuilt (arm64 Mach-O)

**Files modified:**
- `internal/reporting/report.go` — Full rewrite (840 → ~900 lines)

### Entity Type Taxonomy Refactor — Complete (committed 71a4235)

Goal: Eliminate entity type inconsistency upstream — constrain the LLM and normalize at storage time, rather than growing hardcoded maps in downstream consumers.

- [x] **`internal/store/taxonomy.go` created** — single source of truth: 17 canonical entity types, `NormalizeEntityType()` with ~50-entry alias map, `ValidateEntityType()`, `EntityTypeSections` for report grouping, `EntityTypeEnum()` for struct tags
- [x] **Removed duplicate taxonomy from `intelligence.go`** — deleted `SignalTypes`, `signalTypeSet`, `SignalTypeEnum()`, `ValidateSignalType()`, `NormalizeSignalType()` (~110 lines); `signalsToFindings()` and `aiReviewSignalsToFindings()` now use `store.NormalizeEntityType()`
- [x] **Refactored `report.go`** — deleted `canonicalEntityTypes` map (~100 entries), `canonicalizeEntityType()`, `normalizeValue()` (~100 lines), `extractKeywords()`, `isSubsetOf()`, `sectionDefinitions`; replaced with `store.NormalizeEntityType()` and `store.EntityTypeSections`; net -400 lines
- [x] **Full URL requirement in all intelligence prompts** — `defaultSignalAnalysisSystem`, `defaultSignalAnalysis`, `defaultIntelligenceReviewSystem`, `prompts/intelligence_review.md` all require `https://host/path` for web findings
- [x] **Enum struct tag support** — `schemaFromStruct()` reads `enum:"val1,val2"` tags and populates `Schema.Enum` for LLM JSON schema constraints
- [x] Build clean, all tests pass

### Deferred / Future Enhancements

- [x] ~~Enhance LLM output profiles in config.yaml with regex-derived examples (so LLM catches variants regexes miss)~~ — DONE
- [ ] Write queue if SQLite contention observed (conditional on real-world load)
- [ ] Investigate why nuclei never ran in 40 iterations of campuscloud.io session (planning/decider issue)

### Hybrid EntityStore — In Progress

Plan: `.opencode/plans/hybrid-entity-store.md` (12 steps)

**Steps 1-9: Complete (interface + SQLite backend + config + wiring + consumer facades)**

- [x] **Step 1: `internal/store/graph.go`** — EntityStore interface (39 methods across 7 categories) + new types: `GraphEntity`, `EnrichmentRecord`, `EnrichmentGap`, `GraphTreeNode`, `UnexpandedEntity`, `EntityCountItem`, `EntityStatusCount`, `GraphRelationship`, `TargetAnnotationItem`
- [x] **Step 2: `internal/store/graph_sqlite.go`** — Full `sqliteEntityStore` implementation (~700 lines). Adapter functions: `entityToGraphEntity`, `findingToGraphEntity`, `graphEntityToFinding`, `reconTreeNodeToGraphTreeNode`, `enrichmentToRecord`. `resolveEntityID()` helper for (session, type, value) → int64. Cross-session methods with direct SQL against findings table.
- [x] **Step 3: Config wiring** — `GraphStoreConfig` + `Neo4jConfig` structs in `config.go`, `graph_store:` section in `config.yaml`, defaults in `applyDefaults()` (backend=sqlite, bolt://localhost:7687)
- [x] **Step 4: Store integration** — `EntityGraph EntityStore` field on `Store`, `New()` signature changed to accept `*GraphStoreConfig`, `NewEntityStore()` factory dispatching to sqlite/neo4j, updated 4 callers (main.go, report.go, status.go, store_test.go), `Close()` closes EntityGraph before db
- [x] **Step 5: Neo4j stub** — `internal/store/graph_neo4j.go` with all 39 method stubs, compile-time interface check passes
- [x] **Step 6: memory.go migration** — `Recall()`, `RecallRelatedEntities()`, `GetSessionContext()`, `GetTargetSummary()` all delegate to `EntityGraph.*` methods
- [x] **Steps 7-9: Consumer migration (Option A — Facades)** — All 72 consumer call sites across 15 files continue to work via existing Store methods. `sqliteEntityStore` wraps Store methods behind EntityStore interface. No consumer file changes needed. Build passes clean, all tests pass.

**Step 10: EntityStore tests — Complete**

- [x] **`internal/store/graph_sqlite_test.go`** — 41 tests covering all EntityStore method categories:
  - Entity CRUD: UpsertEntity, UpsertEntity_Dedup, UpsertEntities_Batch, UpdateAttrs, UpdateStatus, GetEntity, GetEntityByID
  - Relationships: LinkParent+GetChildren, GetParent, GetParent_Root, GetSiblings, LinkEntities_NoOp
  - Enrichment: FullLifecycle (record→complete→getCompleted), FailEnrichment, FindEnrichmentGaps
  - Queries: GetEntityCounts, GetEntityCountsByStatus, GetEntityValues, GetEntitiesByType, GetAllEntities, GetSeverityCounts, CountEntitiesFiltered, EntitiesMatching, CountEntitiesSince
  - Tree Operations: IngestEntities+GetTree, IngestEntities_Dedup, RenderTreeText, GetUnexpandedEntities, MarkExpanded, GetNodeTypeCounts
  - Cross-Session: RecallEntities, RecallEntities_WithSimilarTo, RecallRelatedEntities, GetCrossSessionEntityCounts, GetTargetEntitySummary
  - Edge cases: GetEntity_NotFound, GetEntityByID_InvalidID, GetChildren_NoEntity, GetEnrichments_NoEntity, EmptySession, DefaultStatus, SessionIsolation, Close

**Bug fixes discovered by tests:**

- [x] **FindEnrichmentGaps UNION ORDER BY** — `entities.go:627`: bare column refs in ORDER BY after UNION ALL caused "1st ORDER BY term does not match any column" in modernc/sqlite. Fix: wrap UNION in subquery (`SELECT ... FROM (...) AS gaps ORDER BY ...`)
- [x] **FindEnrichmentGaps json_extract on empty metadata** — `entities.go:611`: `json_extract(e.metadata, '$.annotation_priority')` fails on empty/null metadata. Fix: guard with `json_valid(e.metadata)` check

**Step 5 (full): Neo4j backend — Complete**

- [x] **`internal/store/graph_neo4j.go` fully rewritten** — all 39 EntityStore methods with real Cypher queries (~1780 lines):
  - Constructor: `newNeo4jEntityStore()` connects, verifies connectivity, creates constraints/indexes
  - Schema init: uniqueness constraints per label on `(session_id, value)`, session_id indexes, enrichment node constraint
  - Label mapping: 17 entity types → PascalCase Neo4j labels (domain→:Domain, ip→:IP, etc.), unknowns→:Entity
  - Entity CRUD: MERGE with `ON CREATE SET`/`ON MATCH SET` for upsert semantics, elementId-based retrieval
  - Relationships: `:HAS_CHILD` for parent-child hierarchy, named relationship types for known rels (RESOLVES_TO, HAS_SUBDOMAIN, etc.), generic `:RELATED_TO {rel_type: ...}` for dynamic types
  - Enrichment: `:Enrichment` nodes linked via `:ENRICHED_BY`, MERGE on `(entity_id, technique, tool)`
  - Tree ops: `autoLinkParent()` mirrors SQLite `IngestFindingsToTree` heuristics, `RenderTreeText()` reuses formatting logic
  - Cross-session: `RecallEntities()` with CONTAINS/regex matching, `GetTargetEntitySummary()` scans session_id values
  - Helper: `globToRegex()` converts SQLite GLOB patterns to Neo4j `=~` regex operator
- [x] **`neo4j-go-driver/v5 v5.28.4`** added to go.mod/go.sum

**Step 11: Neo4j tests — Complete**

- [x] **`internal/store/graph_neo4j_test.go`** — 42 Docker-gated tests (~1070 lines):
  - All tests skip when `NEO4J_URI` env var not set (prints Docker run command hint)
  - Session-based test isolation: each test gets unique session ID, cleanup deletes only test nodes
  - Test categories mirror SQLite tests exactly: Entity CRUD (6), Relationships (5 + LinkEntities), Enrichment (3), Queries (10), Tree Operations (6), Cross-Session (5), Lifecycle (1), Edge Cases (5), GetHostnamesForIP (1)
  - Run with: `NEO4J_URI=bolt://localhost:7687 go test ./internal/store/ -run TestNeo4j -v`

**Test suite status: 128 total (86 pass, 42 skip), 0 fail**

**Build: clean** (`go build -buildvcs=false -o zoidberg ./cmd/zoidberg/`)

### Implementation Complete

All 11 steps of the hybrid EntityStore plan are complete:
- Steps 1-9: Interface + SQLite backend + config + wiring + consumer facades
- Step 10: SQLite EntityStore tests (41 tests)
- Step 5 (full): Neo4j backend implementation (39 methods, ~1780 lines)
- Step 11: Neo4j tests (42 Docker-gated tests)

**To test Neo4j backend:**
```bash
docker run -d --name neo4j-test -p 7687:7687 -e NEO4J_AUTH=none neo4j:5-community
NEO4J_URI=bolt://localhost:7687 go test ./internal/store/ -run TestNeo4j -v -timeout 120s
```

### Startup Display — Graph DB Line — Complete

- [x] Added `graphDB` parameter to `StartupInfo()` and `ResumeInfo()` in `internal/ui/ui.go`
- [x] Added "Graph DB" KV line after "Database" in both functions
- [x] Added "Graph DB" KV line to inline KV block in `cmd/zoidberg/main.go`
- [x] Constructed graph DB display string from `cfg.GraphStore` in `main.go` — shows `sqlite (embedded)` or `neo4j (bolt://...)` based on config
- [x] Enabled neo4j backend in `config.yaml` (`graph_store.backend: neo4j`)
- [x] Build clean

### Full Codebase Review (Apr 2026)

#### CRITICAL — Must fix

- [x] **C1: Template injection** — `runner.go:727`: defense-in-depth sanitization added to `expandTemplate()` — every substituted value now passes through `sanitizeVarValue` at point of use
- [x] **C2: Install command injection** — `runner.go:672`: replaced `sh -c` with direct `exec.Command` using `shellSplit()` — no shell interpretation
- [x] **C3: ClaudeAuth race** — `claude_auth.go:128`: hold lock through entire `inner.Complete()` call
- [x] **C4: Metadata stomp** — `entities.go:414`: replaced read-then-write with atomic `json_patch()` SQL
- [x] **C5: pipeEvents goroutine leak** — `coordinator.go:638`: dedicated `pipeCtx` with cancel on `Run()` return
- [x] **C6: Neo4j IngestEntities swallows errors** — `graph_neo4j.go:1311`: accumulate errors, return joined error with count
- [x] **C7: JSON injection in synthesis** — `synthesis.go:64,106,124`: replaced `fmt.Sprintf` with `marshalMetadata()` using `json.Marshal`

#### HIGH — Should fix soon

- [x] **H1: Fallback reason wrong tool** — `agent.go:1336`, `subagent.go:725`, `agent.go:1291`: capture original tool name before reassignment
- [x] **H2: Session status stuck "running"** — `coordinator.go:243-311`: add `UpdateSessionStatus("done")` on normal exit, `"stopped"` on budget
- [x] **H3: Stale session in coordinator** — `coordinator.go:238`: re-fetch session inside loop like Agent.Run does
- [x] **H4: Anthropic system msg loss** — `anthropic.go:93`: concatenate system messages instead of overwriting
- [x] **H5: Structured output retries on ctx cancel** — `structured.go:83`: check `ctx.Err()` before JSON fallback
- [x] **H6: Unclassified errors bypass disable** — `client.go:316`: classify 403/Forbidden as auth, TLS/EOF as transient, catch-all 4xx (excl 400/401/403/429) as transient
- [x] **H7: Cost uses req.Model not resp.Model** — `anthropic.go:241`, `openai.go:196`: use response model for costing
- [x] **H8: Taxonomy gaps** — `taxonomy.go:15-42`: add `tls_endpoint` to canonical EntityTypes and EntityTypeSections
- [x] **H9: N+1 UpsertEntities** — `graph_sqlite.go:176`: refactored `UpsertEntities` to convert GraphEntity→Entity in bulk, then call `CreateEntities` (tx + prepared stmts). Single-entity path still uses `UpsertEntity` directly.
- [x] ~~**H10: Dual-write defaults mismatch**~~ — NOT A BUG: `SaveFindings` and `CreateEntity` are different entry points with intentionally different defaults
- [x] **H11: RunWithStdin skips GOPATH/bin** — `runner.go:601`: now uses `resolveBinary()` matching `Run()` pattern
- [x] **H12: safeEnvKeys append mutation** — `runner.go:121`: force copy with `append([]string{}, safeEnvKeys...)`
- [x] ~~**H13: Unsynchronized AI review tokens**~~ — FALSE POSITIVE: fields only accessed from sequential agent loop, never concurrent
- [x] **H14: validate before defaults** — `config.go:542`: swapped `applyDefaults()` before `validate()`
- [x] **H15: ANSI padding** — `ui.go:1706`: use `ansi.StringWidth()` for visible-width comparison; `lastLineWidth` field tracks ANSI-stripped width
- [x] **H16: UTF-8 truncation** — `ui.go:728`: use `[]rune` for slicing

#### MEDIUM — Refactoring opportunities

- [x] Extract 3 execution paths from `Agent.Run()` (870+ lines) into separate methods — Run() reduced from ~940 → 213 lines. Created `agent_paths.go` (862 lines) with `runPlanIteration()`, `runEnrichmentIteration()`, `runPipelineIteration()`, `runGapIteration()`, `tryConcurrentExecution()`, `reflectOnPlanStepResult()`, `handleEnrichmentResult()`. Uses `loopAction` return convention (loopContinue/loopReturn/loopFallthrough).
- [x] Extract triplicated LLM backoff into `handleLLMFailure()` helper
- [x] Make `concurrent.go:executeSingleTool` use `executeToolWithRetry` and run intelligence layers
- [x] Close event channels after `Run()` returns — Agent (defer close) + Coordinator (internalWG + defer close, race-safe)
- [x] Fix `looksLikeIP` to use `net.ParseIP` — `agent.go:2241`
- [x] Cache `PatternScanner` in SubAgent struct instead of re-calling `GetPatternScanner` each turn
- [x] Add token budget enforcement to prompt construction in `context.go` — FormatToolSelect() refactored to section-based assembly with priority tiers (required/high/medium/low) and 12K char soft budget
- [x] Batch Neo4j `RecallRelatedEntities` and `FindEnrichmentGaps` (N+1 → UNWIND) — recallRelatedFallback: N queries → 1 query with `entity_type IN $types`; FindEnrichmentGaps: N queries (per pair) → M queries (per entity type) with UNWIND over techniques
- [x] Fix `recontree.go:517` JSON injection (use `json.Marshal`)
- [x] Remove dead code: `toolsForHostAgent` (replaced by entityDrivenTools), `lobsterFrames` (lobsterCycle still used). NOTE: `isAuthError` is NOT dead — used by `health_test.go`
- [x] Deduplicate `Run()`/`RunWithStdin()` (~170 lines shared) into `runInternal()` — f51f27c, net -140 lines

### DNS Priority Bug — Fixed (Apr 2026)

The agent was not prioritizing DNS enumeration on early iterations, instead using `curl` on bare IPs. Root cause: `identifyConcurrentGaps()` used `chainsForMode()` instead of `chainsForContext()` (ignored quick mode), `selectTool()` gave the LLM ALL tools as candidates, and `curl` with `requires: []` bypassed all target validation.

**Fixes applied:**

- [x] **concurrent.go**: `identifyConcurrentGaps()` uses `chainsForContext()` + implicit entity handling (matches `IdentifyGap()` logic). Also fixed requires filter to respect implicit entities.
- [x] **context.go**: Added `isEarlyPipeline()` method — constrains first 2 iterations to gap-suggested tools only
- [x] **agent.go**: `selectTool()` restricts available tools on early pipeline; `resolveTargetForTool()` expands `isWebTool` to include `web`/`http` tags
- [x] **guardrails.go**: Added `CheckCtx` field on `Guardrail` struct for context-aware checks; added `dns_before_ip_for_web` guardrail
- [x] **Prompt overlays**: Added "ABSOLUTE RULE: DNS Before Anything Else" to all non-CTF tool_select.md files
- [x] **subscope.yaml**: Added `web` tag and `domain` to requires (was missing — HTTP probing bypassed `isWebTool` detection)
- [x] **subagent.go**: Aligned `isWebTool` check to also check `web`/`http` tags (was only checking `requires`)

**Tests added (31 new):**

- [x] `guardrails_test.go`: 15 tests — `dns_before_ip_for_web` guardrail (7 cases) + `CheckCtx` dispatch (4 cases) + existing CheckCtx integration (4 cases)
- [x] `context_test.go`: 9 tests — `isEarlyPipeline()` (iteration thresholds, resuming, entity counts, nil counts)
- [x] `concurrent_test.go`: 11 tests — `identifyConcurrentGaps` (domain/IP/URL targets, implicit entities, requires filtering, max concurrent, quick mode, empty registry)

### Single-Target Objective — Created (Apr 2026)

- [x] **objectives/single-target.yaml** — Focused single-domain scan. Excludes `subscope` (redundant for single root). 10 iterations, $10 budget.
- [x] **engine_test.go**: `TestLoadObjective_SingleTarget` — verifies correct loading and tool list

### README Update (Apr 2026)

- [x] Added sections: Quick Mode, Objectives (table), expanded Commands, Planning, Pipeline Engine, Guardrails, Prompt Overlays, Web UI. Updated architecture tree and config table. 448 → 608 lines.

### Nuclei Not Running — Fixed (Apr 2026)

Two bugs prevented nuclei (and potentially other tools) from being selected:

- [x] **ToolSummary.Installed never populated** — `registry.go:loadSummary()` never set the `Installed` field, so it was always `false`. The planner (`planning.go:248`) filtered out all tools with `!t.Installed`. Fix: check `exec.LookPath(binary)` at scan time, or treat as installed if the tool has an auto-install command.
- [x] **Validator rejects `requires: [endpoint]`** — `ClassifyTarget()` never returns `"endpoint"` as an entity type (only `domain`, `url`, `ip`, etc.). When nuclei was selected with a domain target like `campuscloud.io`, `ValidateToolInput()` saw `"endpoint" != "domain"` and rejected it as an input type mismatch. Fix: add compatibility mapping — `"endpoint"` accepts both `domain` and `url` target types.

### Report Redesign v2 — Hierarchical Per-Host Layout (Apr 2026)

Full rewrite of `internal/reporting/report.go` (~2400 lines) from section-based grouping to hierarchical per-host layout with apex→subdomain nesting.

#### Report Structure

1. **Section 2: Executive Summary** — Metrics table, validated findings table (ONLY validated), scope reminder
2. **Section 3: Hierarchical Host Breakdown** — Apex (H3) → Subdomain (H4) → host metadata + ports + validated findings + retest commands + SQL queries
3. **Section 4: Scan Breakdown** — Every tool run with phase/tool/scope/invocation/table columns

#### Bug Fixes — All 4 Fixed

- [x] **Bug 1: Scope line pollution** — `looksLikeFQDN()` rejects file extensions, all-numeric TLDs. `buildHostInventory()` Step 3 guards with `looksLikeFQDN()`. `renderScopeReminder()` filters apex names.
- [x] **Bug 2: Scan breakdown target scope too wide** — `extractTargetScope()` `[split:]` branch parses shard count, returns compact `[20 shards]` format. Truncation fallback at 27 chars.
- [x] **Bug 3: Host column "-" for validated findings** — `renderValidatedFindingsTable()` builds reverse map `findingID → hostname`, three-tier lookup: inventory → `extractHostFromFinding()` → session target fallback.
- [x] **Bug 4: Missing port info for exchange-alpha (UPSTREAM)** — Root cause was in `ingestPort()` in `recontree.go`: IP-qualified port values like `"20.231.251.159:2379"` were parsed with IP treated as protocol, AND port-to-IP parent assignment used first IP node found instead of the correct one. Fixed both `ingestPort()` and `ingestService()` in `recontree.go` to detect IP-qualified format via `net.ParseIP()`, find/create the correct IP parent node, and reject comma-separated aggregate port lists. Added `cleanPortDisplay()` in `report.go` to strip IP from port display values. Fixed nmap retest command to strip annotations and deduplicate port numbers.

#### Files Modified

- `internal/reporting/report.go` — Full redesign (~2400 lines), all 4 bugs fixed + cleanPortDisplay()
- `internal/store/recontree.go` — Fixed `ingestPort()` (IP-qualified format detection + correct parent assignment) + `ingestService()` (IP-qualified delegation to ingestPort)

#### Committed (1209abd)

Report redesign v2 was committed in a prior session. The cleanup batch (1209abd) includes:
- JSON injection fix in recontree.go
- looksLikeIP fix using net.ParseIP
- Event channel close for Agent + Coordinator (race-safe)
- PatternScanner caching in SubAgent
- Dead code removal (toolsForHostAgent, lobsterFrames)
- CTF objective file (objectives/ctf.yaml)

#### Tests — Highest-value additions

- [x] `runner_test.go` — 44 tests: template substitution, env filtering, command construction, shellSplit, extractBinary, resolvePreset, buildSafeEnv, resolveBinary, maybeDecompress, stripFlagAndValue, Run/RunWithStdin integration (f51f27c)
- [x] `client_test.go` — 23 tests: Router.Complete() fallback chain (primary success, fallback walk, promotion, demotion, all-fail, disabled skip, cost tracking, model propagation, context cancel), ClientForTier (promoted, disabled primary, all unavailable), CompleteRaw (primary + fallback)
- [ ] `agent_test.go` — Run() loop with mock LLM + runner (requires DI refactor)
- [x] `guardrails_test.go` — 47 tests: scope enforcement (CIDR, glob, precedence), CheckDecision, defaultGuardrails (destructive/secret/aggressive), ApplyGuardrails (block/warn/log), dns_before_ip_for_web guardrail (7), CheckCtx dispatch (4) (f51f27c + DNS fix)
- [x] Fix existing: `neo4jTestCounter` non-atomic → `atomic.Int64` (f51f27c)
- [x] Fix existing: `os.Setenv` → `t.Setenv`, `time.Sleep` → clock interface — SKIP: no os.Setenv found in tests; time.Sleep usages (recovery_test 5ms TTL, task_registry_test 1ms ordering) are tiny/pragmatic, not worth clock abstraction
