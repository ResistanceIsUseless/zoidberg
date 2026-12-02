# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## MCP Tools: code-review-graph

**IMPORTANT: This project has a knowledge graph. ALWAYS use the
code-review-graph MCP tools BEFORE using Grep/Glob/Read to explore
the codebase.** The graph is faster, cheaper (fewer tokens), and gives
you structural context (callers, dependents, test coverage) that file
scanning cannot.

### When to use graph tools FIRST

- **Exploring code**: `semantic_search_nodes` or `query_graph` instead of Grep
- **Understanding impact**: `get_impact_radius` instead of manually tracing imports
- **Code review**: `detect_changes` + `get_review_context` instead of reading entire files
- **Finding relationships**: `query_graph` with callers_of/callees_of/imports_of/tests_for
- **Architecture questions**: `get_architecture_overview` + `list_communities`

Fall back to Grep/Glob/Read **only** when the graph doesn't cover what you need.

### Key Tools

| Tool | Use when |
|------|----------|
| `detect_changes` | Reviewing code changes — gives risk-scored analysis |
| `get_review_context` | Need source snippets for review — token-efficient |
| `get_impact_radius` | Understanding blast radius of a change |
| `get_affected_flows` | Finding which execution paths are impacted |
| `query_graph` | Tracing callers, callees, imports, tests, dependencies |
| `semantic_search_nodes` | Finding functions/classes by name or keyword |
| `get_architecture_overview` | Understanding high-level codebase structure |
| `refactor_tool` | Planning renames, finding dead code |

### Workflow

1. The graph auto-updates on file changes (via hooks).
2. Use `detect_changes` for code review.
3. Use `get_affected_flows` to understand impact.
4. Use `query_graph` pattern="tests_for" to check coverage.

---

## Build & Test

```bash
# Source env before running (API keys for LLM providers)
source .envrc

# Build
go build -o zoidberg ./cmd/zoidberg

# Run all tests
go test ./...

# Run tests for a single package
go test ./internal/agent/...
go test ./internal/channel/...

# Lint / vet
go vet ./...
```

Tests that hit live LLM providers or Neo4j are skipped when those env vars are absent — all unit tests run offline.

## Architecture Overview

Zoidberg is the **operator interface and orchestration layer** in a three-repo architecture:

| Repo | Role |
|------|------|
| **zoidberg** (this repo) | Decides what to run, routes LLM calls, enforces scope |
| **autotron** (`../autotron`, local replace) | Executes tool chains deterministically |
| **fieldkit-mcp** | MCP tool execution layer |

### Operating Modes

`cmd/zoidberg/main.go` is the single entry point. All subcommands dispatch from there:

| Invocation | Mode |
|-----------|------|
| `zoidberg --target <t>` or `zoidberg "<prompt>"` | **Scan mode** — autonomous agent loop |
| `zoidberg chat` | **Chat mode** — conversational AI REPL (`operator.REPL`) |
| `zoidberg solve --goal <g> --target <t>` | **Solver** — goal-directed, budget-capped |
| `zoidberg run <skill-or-chain>` | **Run** — single skill or autotron chain |
| `zoidberg --agent --channel discord` | **Agent mode** — listens on Discord/iMessage |

### Core Agent Loop (`internal/agent/`)

The scan-mode agent follows this loop per iteration:

1. **Gap heuristic** — what hasn't been scanned yet? (coverage-first if pipeline engine is active, otherwise heuristic)
2. **Cheap LLM** — selects the next tool from manifests given the gap
3. **Tool runner** — executes the CLI subprocess, rate-limited
4. **Parser engine** — compresses raw output into typed findings; raw output is NEVER sent to an LLM
5. **Signal analysis** (Layer 1, `parse` tier) — extracts high-value signals from parsed output
6. **Discovery engine** (Layer 2, `smart` tier) — recommends follow-up objectives from signals
7. **Context builder** → SQLite store → back to gap heuristic

Every N iterations, the `smart` tier evaluates whether the session is done or stagnating. The `Coordinator` variant runs multiple sub-agents in parallel when `subagent.enabled: true`.

### LLM Router (`internal/llm/`)

Four tiers route to different models by task complexity:

| Tier | Used for |
|------|----------|
| `cheap` | Tool selection, signal analysis, JSON extraction |
| `smart` | Strategic planning, discovery engine, done-evaluation |
| `parse` | Structured output extraction (low temperature) |
| `chat` | User-facing responses in chat/agent mode |

Providers (anthropic, claude OAuth, bedrock, groq, gemini, openrouter, azure_openai, ollama, etc.) are configured in `config.yaml` with automatic failover chains. Required providers (those assigned to a tier) fail fast on init; fallback-only providers fail silently.

### Channel / Agent Mode (`internal/channel/`)

`SessionRouter` receives inbound messages from channel adapters (Discord, iMessage) and routes them to scan sessions. The `dispatcher` package runs deterministic autotron chain compositions as the structured replacement for the freeform Claude Code subprocess path. `SolverRunner` wraps the solver for chat-triggered scans.

### Storage (`internal/store/`, `internal/store/assetgraph/`)

Dual-write fan-out: `store.Writer` writes findings to SQLite always, and optionally to Neo4j (when `graphstore.backend: neo4j` is configured). Neo4j enables pipeline coverage tracking, the asset graph model, and `zoidberg graph --cypher` queries.

### Exported Packages (`pkg/`)

These three packages have **zero imports from `internal/`** and are imported by autotron and fieldkit-mcp:

| Package | Purpose |
|---------|---------|
| `pkg/scope` | Engagement scope DSL — CIDR/domain/wildcard matching, exclusions |
| `pkg/audit` | Hash-chained JSONL audit logger |
| `pkg/proto` | Shared types — `Verdict`, `Session`, `Job`, `Result` |

### Key Files

| Path | What it does |
|------|-------------|
| `config.yaml` / `config.yaml.example` | LLM tiers, providers, rate limits, channels, pipeline |
| `tools/*.yaml` | Tool manifests — name, args, parser, timeout, rate limits |
| `prompts/` | Prompt templates for agent reasoning steps |
| `skills/` | SKILL.md frontmatter-based skills (loaded by `internal/skills/`) |
| `docs/pipeline.yaml` | Pipeline spec — stage order, required tools per stage |
| `docs/ARCHITECTURE.md` | Deep architecture reference |

### Design Invariants

- Raw tool output is **never** sent to an LLM — parsers compress it first.
- Behavior is tuned via YAML manifests and prompt templates, not Go code changes.
- `pkg/` packages have no `internal/` imports — keep it that way.
- The `autotron` module is a local `replace` directive pointing to `../autotron`.
