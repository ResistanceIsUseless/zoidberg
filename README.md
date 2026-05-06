# Zoidberg

Autonomous security agent that chains tools, detects signals in output, and pivots without human intervention.

![zoidberg](/docs/woopwoopwoop.png)

## What it does

Zoidberg is the **operator interface and orchestration layer** in a three-repo architecture for autonomous security testing. It decides what to run, enforces engagement scope, routes LLM calls across providers, and maintains a hash-chained audit trail.

Zoidberg **decides**; [autotron](https://github.com/ResistanceIsUseless/autotron) and [fieldkit-mcp](https://github.com/ResistanceIsUseless/fieldkit-mcp) **execute**.

| Layer | What it does | Lives in |
|-------|-------------|----------|
| **Scanner** | Single deterministic tool invocation | fieldkit-mcp (MCP) or autotron (exec) |
| **Technique** | Multi-step procedure with branching | autotron chain |
| **Investigation** | Open-ended reasoning about what to try | zoidberg + Claude Code |

### Exported packages

Zoidberg exports three packages under `pkg/` that autotron and fieldkit-mcp import:

| Package | Purpose |
|---------|---------|
| `pkg/scope` | Canonical engagement scope DSL — YAML parser, domain/CIDR/wildcard matching, exclusions, active-scanning gates |
| `pkg/audit` | Hash-chained JSONL audit logger — daily file rotation, tamper-evident verification |
| `pkg/proto` | Shared types — `Verdict`, `Session`, `Job`, `Result` |

These packages have **zero imports from `internal/`** and serve as the contract between all three Go repos.

## Install

**Requirements:** Go 1.24+, macOS or Linux

```bash
go install github.com/ResistanceIsUseless/zoidberg/cmd/zoidberg@latest
```

Or build from source:

```bash
git clone https://github.com/ResistanceIsUseless/zoidberg.git
cd zoidberg
go build -o zoidberg ./cmd/zoidberg
```

### External Tools

Zoidberg orchestrates external security tools via YAML manifests in `tools/`. Install the ones you need:

```bash
# ProjectDiscovery suite (Go tools)
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest

# Other Go tools
go install github.com/tomnomnom/waybackurls@latest
go install github.com/ffuf/ffuf/v2@latest

# System packages (macOS)
brew install nmap curl

# Python tools (if needed for code_review mode)
pip install pip-audit semgrep

# trufflehog
brew install trufflehog
```

`subscope` and `webscope` are custom tools — install them separately if available. Zoidberg gracefully skips any tool not found in `$PATH`.

### LLM Provider Setup

Zoidberg supports multiple LLM providers simultaneously with automatic failover. Configure providers in `config.yaml` under `llm:`, and store API keys in a `.env` file in the project root (auto-loaded on startup).

#### Supported Providers

| Provider | Auth Method | Config Key | Notes |
|----------|------------|------------|-------|
| `anthropic` | API key | `api_key: "${ANTHROPIC_API_KEY}"` | Direct Anthropic API |
| `claude` | OAuth | *(none — auto-detected)* | Claude Code credentials via macOS Keychain. No API key needed |
| `bedrock` | AWS SDK | `region:`, `profile:` | Uses AWS credential chain (SSO, env vars, instance metadata) |
| `copilot` | GitHub token | *(none — auto-detected)* | Reads from `GITHUB_TOKEN` env or `gh auth token` |
| `azure_openai` | API key | `api_key:`, `base_url:`, `api_version:` | Azure OpenAI deployments |
| `groq` | API key | `api_key: "${GROQ_API_KEY}"` | Fast inference (Llama, Mixtral) |
| `gemini` | API key | `api_key: "${GEMINI_API_KEY}"` | Google Gemini models |
| `openrouter` | API key | `api_key: "${OPENROUTER_API_KEY}"` | Multi-model proxy |
| `nvidia` | API key | `api_key: "${NVIDIA_API_KEY}"` | NVIDIA NIM endpoints |
| `mistral` | API key | `api_key: "${MISTRAL_API_KEY}"` | Mistral AI models |
| `ollama` | None | `base_url: "http://localhost:11434/v1"` | Local models, OpenAI-compatible |
| `lmstudio` | None | `base_url: "http://localhost:1234/v1"` | Local models, OpenAI-compatible |

Any OpenAI-compatible endpoint works with the default client — just give it a unique name and set `base_url` + `api_key`.

#### Quick Start

Create a `.env` file in the project root:

```bash
GROQ_API_KEY=gsk_...
GEMINI_API_KEY=AI...
OPENROUTER_API_KEY=sk-or-...
```

Or run the setup wizard:

```bash
./zoidberg setup
```

#### Tiers

Zoidberg routes LLM calls through four tiers based on the task:

| Tier | Purpose | Recommended Model |
|------|---------|-------------------|
| `cheap` | Tool selection, signal analysis, quick decisions | Fast/cheap model (Haiku, Llama 3.3, Gemini Flash) |
| `smart` | Strategic planning, complex analysis, discovery engine | Capable model (Sonnet, GPT-4o, Gemini Pro) |
| `parse` | JSON extraction, structured output | Low-temperature model with good instruction following |
| `chat` | User-facing responses (web UI, chat channels) | Balanced model |

Configure tiers in `config.yaml`:

```yaml
llm:
  tiers:
    cheap:
      provider: groq
      model: "llama-3.3-70b-versatile"
      max_tokens: 4096
      temperature: 0.7
    smart:
      provider: anthropic
      model: "claude-sonnet-4-5"
      max_tokens: 4096
      temperature: 0.7
    parse:
      provider: groq
      model: "llama-3.3-70b-versatile"
      max_tokens: 512
      temperature: 0.1
    chat:
      provider: anthropic
      model: "claude-sonnet-4-5"
      max_tokens: 2048
      temperature: 0.5
```

#### Fallback Chains

When a provider fails (auth error, rate limit, downtime), Zoidberg walks a fallback chain. Define chains as ordered lists:

```yaml
llm:
  fallbacks:
    # Primary down → try these in order
    - { from: anthropic, to: groq, model: "llama-3.3-70b-versatile" }
    - { from: anthropic, to: gemini, model: "gemini-2.5-flash" }
    - { from: anthropic, to: openrouter, model: "meta-llama/llama-3.3-70b-instruct" }
    # Groq down → try Gemini, then OpenRouter
    - { from: groq, to: gemini, model: "gemini-2.5-flash" }
    - { from: groq, to: openrouter, model: "meta-llama/llama-3.3-70b-instruct" }
```

Each `{ from, to, model }` entry means: "when `from` fails, try `to` with `model`." Chains compose — if groq fails as a fallback for anthropic, the groq→gemini chain is also walked.

**Resilience behavior:**
- **Auth errors** (401, expired tokens) — provider disabled for 5 minutes with a user-facing instruction ("run `claude /login`" or "check API key in .env"), then auto-retried
- **Rate limits** (429) — provider disabled for 45 seconds, then retried
- **Transient errors** (5xx, timeouts) — provider disabled for 30 seconds, then retried
- **Schema errors** (tool/function call mismatch) — provider disabled for the rest of the session
- **Successful fallbacks are promoted** — subsequent calls skip the failing primary and go straight to the working fallback until the primary recovers

#### Required vs Optional Providers

Providers referenced by a tier (`llm.tiers.*.provider`) are **required** — if they can't initialize, Zoidberg exits with an error. This prevents starting a session with no working primary.

Providers that only appear in fallback chains are **optional** — if they can't initialize (e.g., AWS credentials missing for bedrock, no GitHub token for copilot), they are silently removed from fallback chains and the agent starts normally.

Similarly, API keys using `${ENV_VAR}` syntax that don't resolve are handled gracefully:
- Required provider with missing key → fatal error
- Fallback-only provider with missing key → warning + removed from pool

#### Example: Minimal Config (Single Provider)

```yaml
llm:
  providers:
    groq:
      api_key: "${GROQ_API_KEY}"
  tiers:
    cheap:  { provider: groq, model: "llama-3.3-70b-versatile", max_tokens: 4096, temperature: 0.7 }
    smart:  { provider: groq, model: "llama-3.3-70b-versatile", max_tokens: 4096, temperature: 0.7 }
    parse:  { provider: groq, model: "llama-3.3-70b-versatile", max_tokens: 512, temperature: 0.1 }
    chat:   { provider: groq, model: "llama-3.3-70b-versatile", max_tokens: 2048, temperature: 0.5 }
```

#### Example: Multi-Provider with Fallbacks

```yaml
llm:
  providers:
    claude:
      base_url: "https://api.anthropic.com/v1"
    groq:
      api_key: "${GROQ_API_KEY}"
    gemini:
      api_key: "${GEMINI_API_KEY}"
    bedrock:
      region: "us-east-1"
      profile: "my-aws-profile"

  tiers:
    cheap:  { provider: groq, model: "llama-3.3-70b-versatile", max_tokens: 4096, temperature: 0.7 }
    smart:  { provider: claude, model: "claude-sonnet-4-5", max_tokens: 4096, temperature: 0.7 }
    parse:  { provider: groq, model: "llama-3.3-70b-versatile", max_tokens: 512, temperature: 0.1 }
    chat:   { provider: claude, model: "claude-sonnet-4-5", max_tokens: 2048, temperature: 0.5 }

  fallbacks:
    - { from: claude, to: bedrock, model: "us.anthropic.claude-sonnet-4-20250514-v1:0" }
    - { from: claude, to: groq, model: "llama-3.3-70b-versatile" }
    - { from: groq, to: gemini, model: "gemini-2.5-flash" }
    - { from: bedrock, to: groq, model: "llama-3.3-70b-versatile" }
```

In this config, bedrock is fallback-only. On machines without AWS credentials, you'll see:
```
[llm] Provider "bedrock" init failed (fallback-only, non-fatal): ...
```
The agent starts normally and falls through to groq if claude fails.

#### Azure OpenAI / Model Router

```yaml
llm:
  providers:
    azure_openai:
      api_key: "${AZURE_OPENAI_API_KEY}"
      base_url: "https://your-resource.openai.azure.com/openai/deployments/your-deployment"
      api_version: "2025-04-01-preview"
  tiers:
    cheap:  { provider: azure_openai, model: "your-deployment", max_tokens: 4096, temperature: 0.7 }
    smart:  { provider: azure_openai, model: "your-deployment", max_tokens: 4096, temperature: 0.7 }
    parse:  { provider: azure_openai, model: "your-deployment", max_tokens: 512, temperature: 0.1 }
    chat:   { provider: azure_openai, model: "your-deployment", max_tokens: 2048, temperature: 0.5 }
```

#### Local Models (Ollama / LM Studio)

```yaml
llm:
  providers:
    ollama:
      base_url: "http://localhost:11434/v1"
      supports_tool_use: false  # set true if your model supports function calling
  tiers:
    cheap:  { provider: ollama, model: "llama3.3:70b", max_tokens: 4096, temperature: 0.7 }
    smart:  { provider: ollama, model: "llama3.3:70b", max_tokens: 4096, temperature: 0.7 }
    parse:  { provider: ollama, model: "llama3.3:70b", max_tokens: 512, temperature: 0.1 }
    chat:   { provider: ollama, model: "llama3.3:70b", max_tokens: 2048, temperature: 0.5 }
```

Set `supports_tool_use: false` if your model doesn't support function calling — Zoidberg will use JSON-based structured output as a fallback.

## Usage

### Conversational Operator (Chat Mode)

```bash
zoidberg chat
```

Drops into an interactive AI-powered REPL that acts as your gateway into the entire scanning ecosystem. Talk to Zoidberg in natural language — it can list and execute autotron chains, query findings from previous sessions, check service health, and manage scans on your behalf.

```
zoidberg> Run a basic recon scan on campuscloud.io
  [tools: list_chains, run_chain]

I'll run the recon-basic chain against campuscloud.io. This chain performs:
1. Subdomain enumeration (subfinder)
2. DNS resolution (dnsx)
3. HTTP probing (httpx)
...
```

The operator uses LLM tool calling (smart tier) to decide which tools to invoke. Available tools:

| Tool | Description |
|------|-------------|
| `list_chains` | List all available autotron chains with descriptions |
| `run_chain` | Execute a chain against a target (confirms with you first) |
| `query_findings` | Query findings by session, severity, or entity type |
| `check_services` | Check health of autotron, jsrecon, fleet workers, LLM providers |
| `list_sessions` | List recent scan sessions |
| `session_details` | Detailed session info (entity counts, cost, tools run) |

Slash commands for direct access without going through the LLM: `/chains`, `/sessions`, `/services`, `/tier <name>`.

Also available in the web UI as the "Chat AI" tab when running with `--webui`.

### Natural Language

```bash
zoidberg "do recon on example.com and find vulnerabilities"
zoidberg "do a network penetration test of 192.168.0.0/24"
zoidberg "review the source code at https://github.com/org/repo for p0/p1 bugs"
```

### Explicit Flags

```bash
zoidberg --target example.com --mode recon
zoidberg --target 192.168.0.0/24 --mode pentest
zoidberg --target example.com --mode bounty --webui :8080
zoidberg --target example.com --quick                        # Fast triage scan
```

### Commands

```bash
zoidberg chat                                       # Interactive AI operator (conversational REPL)
zoidberg report <session-id|latest> [output-dir]   # Generate markdown report
zoidberg eval [--provider X] [--quick]              # Benchmark LLM models
zoidberg status [session-id|latest]                 # Session status: findings, cost, errors
zoidberg coverage [session-id]                      # Per-stage pipeline coverage (Neo4j)
zoidberg validate                                   # Validate pipeline spec vs tool manifests
zoidberg graph --cypher "MATCH (n) RETURN n"        # Raw Cypher against the asset graph
zoidberg stage --run <stage-id> --target <target>   # Inspect/dry-run a pipeline stage
zoidberg objective --show <name>                    # Display objective config + resolved tools
zoidberg fleet status                               # Show fleet worker health and routing
zoidberg setup                                      # Interactive config wizard
zoidberg --resume <session-id|latest>               # Resume a session
zoidberg --agent --channel discord                  # Listen on chat channels
```

### Run a Skill or Chain

```bash
zoidberg run recon-basic --target example.com --scope scope.yaml
zoidberg run technique-ssrf-deep --target https://example.com/api
zoidberg run chains/custom-chain.yaml --target 10.0.0.1
```

`zoidberg run` accepts either a skill name or a chain file/name. Skills launch Claude Code with the skill's guidance injected; chains run directly via autotron.

### Goal-Directed Solver

```bash
zoidberg solve --goal "find all exposed admin panels" --target example.com --scope scope.yaml
zoidberg solve --goal "validate the SSRF on api.example.com" --target api.example.com --budget-usd 2
```

The solver wraps Claude Code in a supervised loop with budget enforcement. It injects the skills index (names + descriptions) so the LLM knows what guidance is available, along with scope context and the goal prompt. Budget limits cover tokens, USD, tool calls, and wall clock time.

### Modes

| Mode | Description |
|------|-------------|
| `recon` | Passive + active reconnaissance, attack surface mapping |
| `bounty` | Bug bounty focused — breadth-first, then depth on findings |
| `pentest` | Network penetration testing, private network support |
| `ctf` | CTF challenge solving with credential chaining |
| `code_review` | Static analysis of source code repos |

### Quick Mode

`--quick` enables a fast triage approach. Also auto-enabled when the prompt contains "quick scan", "fast recon", etc.

- Caps cost at $3.00 per session
- Stagnation threshold of 2 (pivots fast)
- Disables per-host sub-agent deep dives
- Favors "quick" tool presets over exhaustive ones
- Injects a triage-focused directive into LLM prompts

### Objectives

Objectives define what a scan should accomplish — which pipeline stages to run, which tools are allowed, scope constraints, safety flags, and stopping conditions. Defined as YAML files in `objectives/`.

```bash
# Use an objective
zoidberg --target example.com --mode recon --objective objectives/single-target.yaml

# Inspect an objective
zoidberg objective --show bounty
```

| Objective | Description | Tools | Max Iterations | Budget |
|-----------|-------------|-------|----------------|--------|
| `recon` | Comprehensive non-intrusive ASM | All except sqlmap/zap | 8 | $15 |
| `bounty` | Bug bounty vuln discovery | Web-focused set (11 tools) | 10 | $8 |
| `pentest` | Full offensive engagement | All tools, intrusive | 15 | $25 |
| `ctf` | CTF challenge solving | All tools, intrusive | 10 | $10 |
| `code-review` | Source/supply-chain audit | semgrep, trufflehog, pip-audit, reposentry | 5 | $5 |
| `quick` | Fast shallow triage | subfinder, dnsx, httpx, naabu, nuclei | 3 | $3 |
| `single-target` | Focused single-domain scan | Individual tools (no subscope) | 10 | $10 |

Each objective YAML controls:

```yaml
id: single-target
name: Single Target
pipeline_stages: [seed, subdomain, ip_host, service, tls, web_recon, web_vuln, triage]
allowed_tools: [subfinder, dnsx, httpx, naabu, katana, waybackurls, ffuf, nuclei, ...]
intrusive: false
llm_freeform_commands: false
stopping_conditions:
  max_iterations: 10
  max_cost_usd: 10.00
  stagnation_threshold: 3
```

The `single-target` objective is designed for scanning a single domain. It excludes `subscope` (a compound wrapper around subfinder+httpx+shuffledns+alterx that's redundant when you only have one root domain) and uses the individual tools directly for finer control.

## Architecture

### Cross-repo overview

```
zoidberg (this repo)         — operator layer: scope, audit, LLM routing, agent loop
  └── pkg/{scope,audit,proto}  — exported packages imported by the other two repos

autotron                     — deterministic chain engine: YAML chains, step execution
  └── imports zoidberg/pkg/scope, zoidberg/pkg/audit

fieldkit-mcp                 — MCP tool server: wraps security binaries as MCP tools
  └── imports zoidberg/pkg/scope, zoidberg/pkg/audit
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full boundary document.

### Internal layout

```
zoidberg
├── cmd/zoidberg/          CLI entry, eval, report, status, coverage, graph, stage, objective
├── pkg/                   EXPORTED — imported by autotron + fieldkit-mcp
│   ├── audit/             Hash-chained JSONL audit log
│   ├── scope/             Engagement scope DSL parser + validator
│   └── proto/             Shared types (Verdict, Session, Job, Result)
├── internal/
│   ├── agent/             Core agent loop + intelligence layers
│   │   ├── agent.go       Main agent: tool select → execute → parse → iterate
│   │   ├── intelligence.go Layer 1: signal detection on raw tool output
│   │   ├── discovery.go   Layer 2: objective-focused pivot suggestions
│   │   ├── coordinator.go Parallel coordinator (spawns sub-agents)
│   │   ├── subagent.go    Scoped sub-agent with own memory + tool set
│   │   ├── splitexec.go   Target splitting: transparent fan-out/fan-in
│   │   ├── iteration.go   Extracted iteration helpers
│   │   ├── decider.go     Gap analysis + entity chain heuristics
│   │   ├── context.go     LLM context builder (tool listing, anti-contamination)
│   │   ├── planning.go    Strategic planning + revision
│   │   ├── guardrails.go  Scope enforcement + safety guardrails
│   │   └── reflection.go  Post-iteration reflection + persistence
│   ├── llm/               Multi-provider LLM client with fallback chains
│   │   ├── client.go      Router, tier system, cost tracking, call hooks
│   │   ├── structured.go  CompleteStructured[T] — function calling + JSON fallback
│   │   └── claude_auth.go OAuth token management (macOS Keychain)
│   ├── tools/             Tool execution engine
│   │   ├── registry.go    YAML manifest loading, preset resolution
│   │   ├── runner.go      Process execution, flag sanitization, decompression
│   │   ├── parser.go      Output parsing (extractors per entity type)
│   │   └── splitter.go    CIDR/target splitting for parallel execution
│   ├── pipeline/          Stage-driven execution engine
│   │   ├── engine.go      Coverage-first stage walker (requires Neo4j)
│   │   ├── spec.go        Pipeline stage definitions + topology
│   │   ├── objective.go   Objective YAML loader + tool resolution
│   │   └── tracker.go     Per-asset stage completion tracking
│   ├── store/             Hybrid entity store (SQLite default + optional Neo4j)
│   │   ├── store.go       Core SQLite store (sessions, tool runs, LLM calls)
│   │   ├── graph.go       EntityStore interface (39 methods, 7 categories)
│   │   ├── graph_sqlite.go SQLite EntityStore backend (default, zero-dep)
│   │   ├── graph_neo4j.go  Neo4j EntityStore backend (optional, via Docker)
│   │   ├── taxonomy.go    17 canonical entity types + normalization
│   │   ├── entities.go    Enrichment tracking + gap analysis
│   │   ├── recontree.go   Hierarchical recon tree visualization
│   │   └── memory.go      Cross-session intelligence queries
│   ├── operator/          Conversational AI operator (chat mode + webui chat)
│   │   ├── operator.go    Core conversation loop with LLM tool calling
│   │   ├── tools.go       Operator tool definitions + dispatch
│   │   └── repl.go        Interactive CLI REPL with styled output
│   ├── skills/            Skill loader (progressive disclosure, lazy body loading)
│   ├── solver/            Goal-directed solver with budget enforcement
│   ├── launcher/          Claude Code subprocess launcher (MCP config, prompt builder)
│   ├── budget/            Budget tracking (tokens, USD, tool calls, wall clock)
│   ├── fleet/             Remote worker dispatch, routing policy, health checking
│   ├── config/            YAML config loading with env var expansion + .env auto-load
│   ├── channel/           Chat adapters (Discord, Slack, iMessage)
│   ├── webui/             Web dashboard + REST API + WebSocket events + reverse proxy
│   └── ratelimit/         Tool execution rate limiting
├── skills/                10 SKILL.md files (Agent Skills open standard)
├── tools/                 17 YAML tool manifests
├── objectives/            7 scan objectives (recon, bounty, pentest, ctf, etc.)
├── prompts/               LLM prompt templates with per-mode overlays
├── config.yaml            All configuration including LLM prompts
└── docs/                  Design docs + architecture reference
```

### Intelligence Layers

The agent has two intelligence layers that run after every tool execution:

**Layer 1 — Signal Detection** analyzes raw tool output using LLM + output-type profiles (8 profiles: `web_crawl`, `http_response`, `port_scan`, `dns_resolve`, `vuln_scan`, `source_analysis`, `fuzz`, `web_screenshot`). Detects signals that structural parsers miss — exposed source control, dangling CNAMEs, default credentials.

**Layer 2 — Discovery Engine** runs when critical signals are found. Suggests objective-focused actions ("dump exposed source code", "test database auth") rather than specific tools. The action queue feeds into tool selection, letting the agent pivot reactively to unexpected discoveries.

### Sub-Agent Architecture

When `subagent.enabled: true` in config, a Coordinator replaces the single Agent:

- Main agent runs the normal loop
- Coordinator detects reactive gaps (signal-derived entity types with no chain coverage)
- Sub-agents are spawned as goroutines with scoped tool sets and independent memory
- Findings bus aggregates results; budget enforcement prevents runaway costs

### Target Splitting

Tools with large targets (CIDR ranges, lists of URLs/subdomains) are automatically split into parallel shards. This is transparent to the LLM — it picks one tool with one target, and the execution layer fans out.

Configured per-tool in YAML manifests:
- **CIDR splitting** (`per_host`): nmap and naabu split /20–/32 ranges into individual hosts
- **Target list splitting** (`per_target`): nuclei, httpx, ffuf, waybackurls, katana split comma/space/newline-separated targets
- Partial shard failures don't block successful ones
- Shards bypass the rate limiter (the parent tool already holds its slot)

### Historical Intelligence

Zoidberg learns across sessions:

- **Cross-session memory** — previous sessions for the same target are surfaced in LLM context so the agent builds on prior work instead of re-discovering known entities
- **Tool effectiveness metrics** — per-tool success rate, average yield, timeout count aggregated from historical runs; low-performing tools are deprioritized
- **Reflections** — after failed or zero-yield runs, the agent self-evaluates and persists lessons learned for future iterations

### Entity Store

All discovered entities (domains, IPs, ports, services, vulnerabilities, etc.) route through a unified `EntityStore` interface with 39 methods across 7 categories: entity CRUD, relationships, enrichment tracking, queries, tree operations, cross-session queries, and lifecycle management.

**Two backends:**

| Backend | Config | Use Case |
|---------|--------|----------|
| SQLite (default) | `graph_store: { backend: sqlite }` | Zero-config, single-file DB, works everywhere |
| Neo4j (optional) | `graph_store: { backend: neo4j }` | Full graph database with typed relationships, Cypher queries |

SQLite is the default — no extra setup needed. Neo4j is opt-in for users who want real graph traversal (e.g., "find all hosts 2 hops from this vulnerable service"):

```bash
# Start Neo4j (optional)
docker run -d -p 7687:7687 -e NEO4J_AUTH=none neo4j:5-community
```

```yaml
# config.yaml
graph_store:
  backend: neo4j
  neo4j:
    uri: "bolt://localhost:7687"
```

The Neo4j backend stores entities as typed nodes (`:Domain`, `:IP`, `:Port`, `:Vulnerability`, etc.) with named relationships (`:HAS_SUBDOMAIN`, `:RESOLVES_TO`, `:HAS_PORT`), enrichment tracking via `:Enrichment` nodes, and automatic tree hierarchy construction.

### Session Resume

`--resume <session-id|latest>` restores volatile agent state from SQLite: failure tracker blacklists, yield exhaustion maps, pending discovery actions, and cost baselines. The LLM sees a "resumed session" note to avoid re-executing tools.

### LLM Call Logging

Every LLM call is logged to SQLite with purpose annotation (`tool_select`, `signal_analysis`, `discovery`, `raw_review`, `done_eval`, etc.), token counts, cost, and model used. The web UI surfaces session costs from this data.

### Planning

When `agent.planning.enabled: true`, the smart LLM generates a 3-7 step execution plan before the agent loop begins. Each step specifies a preferred tool, preset, target filter, expected output types, and dependencies.

Plans are revised at configurable intervals or when stagnation is detected. Cyclical back-edges (new subdomains from TLS SANs, PTR records, JS-discovered hosts) trigger re-planning of earlier stages.

A companion enrichment strategy system controls depth per entity — full investigation for high-value targets (APIs, admin panels), quick probe for low-value ones (CDN edges, parked domains).

```yaml
agent:
  planning:
    enabled: true
    max_revisions: 3
    revise_interval: 5
```

### Pipeline Engine

The pipeline engine replaces gap-heuristic tool selection with a coverage-first approach. It walks 9 pipeline stages in topological order, ensuring every discovered asset is processed by every applicable stage before advancing.

Requires Neo4j (`graph_store.backend: neo4j`). Falls back to entity-count gap heuristics when Neo4j is unavailable.

```yaml
pipeline:
  enabled: true
  spec_path: "docs/pipeline.yaml"
  objective_path: "objectives/recon.yaml"
```

### Skills

Skills are markdown files (`SKILL.md`) that provide specialized guidance to the LLM for specific tasks. They follow the [Agent Skills open standard](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/overview) — compatible with Claude Code, Codex CLI, Cursor, Gemini CLI, and all 32+ spec adopters.

**Progressive disclosure:** At startup, only skill names and descriptions are loaded (frontmatter parsing). Full skill bodies are loaded on demand when a skill is explicitly invoked via `zoidberg run`. The solver and launcher inject a lightweight skills index into the prompt so the LLM knows what's available without paying the token cost of every body.

```
skills/
├── recon-basic/                Passive reconnaissance workflow
├── recon-summarize/            Structure raw recon into asset inventory
├── dedup-findings/             Deduplicate findings before reporting
├── nuclei-template-generate/   Author nuclei YAML from CVE/finding
├── report-draft-from-log/      Draft HackerOne-style vulnerability report
├── scope-validate-before-action/  Pre-flight scope check (safety-critical)
├── scope-expand-on-discovery/  Evaluate mid-session asset scope decisions
├── finding-triage-by-impact/   Prioritize findings by likelihood × impact
├── handoff-technique-to-autotron/  Recognize multi-step techniques → autotron chain
└── session-bootstrap-from-memory/  Bootstrap from cross-session memory
```

Skill descriptions use third-person voice with explicit trigger phrases and negative bounds for reliable auto-triggering. User skills in `~/.zoidberg/skills/` override built-in ones by name.

### Guardrails

Two layers of guardrails run before every tool execution:

**Scope guardrails** (config-driven) enforce target boundaries:

```yaml
scope:
  in_scope: ["*.example.com", "192.168.1.0/24"]
  out_of_scope: ["*.internal.example.com"]
  block_destructive: true
```

**Built-in guardrails** (always active):

| Rule | Action | Purpose |
|------|--------|---------|
| `no_destructive` | Block | Prevents catastrophic shell commands (`rm -rf`, `dd`, fork bombs) |
| `no_secret_leakage` | Block | Prevents API keys/tokens from leaking into tool arguments |
| `rate_limit_check` | Warn | Flags aggressive scan flags on heavy tools |
| `dns_before_ip_for_web` | Warn | Catches web tools targeting bare IPs instead of DNS hostnames |

### Prompt Overlays

LLM prompt templates live in `prompts/` as editable Markdown files. Per-mode subdirectories override the base templates:

```
prompts/
├── tool_select.md              Base tool selection prompt
├── analysis.md                 Base output analysis
├── done_eval.md                Session completion evaluation
├── plan.md                     Plan generation
├── recon/
│   ├── tool_select.md          Recon-specific tool selection
│   ├── analysis.md             Recon-specific analysis
│   └── ...
├── bounty/                     Bounty-specific overrides
├── pentest/                    Pentest-specific overrides
├── ctf/                        CTF-specific overrides
└── code_review/                Code review-specific overrides
```

The agent loads `prompts/{mode}/{filename}` first, falling back to `prompts/{filename}`. This lets each mode customize LLM behavior without code changes.

### Web UI

Enable with `--webui :8080`. Provides a tabbed dashboard with 7 views, a REST API, and real-time WebSocket event stream.

**Views:** Agent (original 4-panel) | Dashboard (unified KPIs) | ASM (autotron data) | JS Analysis (jsrecon data) | Fleet (worker health) | LLM Profiles (model scores) | Chat (AI operator)

The dashboard aggregates data from all services through a single proxy hop:

```
Browser → zoidberg :8080
            ├── /api/*              (zoidberg endpoints)
            ├── /api/asm/*          → autotron :8090/api/*
            ├── /api/jsrecon/*      → autotron :8090/api/jsrecon/*  → jsrecon :37232
            ├── /api/fleet/status   (local fleet health)
            ├── /api/chat           (conversational operator)
            └── /ws                 (WebSocket events)
```

Configure the autotron URL in `config.yaml`:

```yaml
webui:
  enabled: true
  listen: ":8080"
  jsrecon_url: "http://localhost:8090"  # optional: enables the JS Analysis tab proxy
  scores_db: "path/to/llm-eval-results.json"  # enables LLM Profiles tab
```

The ASM tab is always available — its data is served directly from the
local SQLite store (no external service required). `jsrecon_url`
is the only remote upstream the dashboard talks to, and it's optional;
without it the JS Analysis tab shows an inline notice.

> **Migration note:** `webui.autotron_url` is the deprecated YAML key
> for the same setting. It still works (a warning is logged at load
> time) but should be renamed to `webui.jsrecon_url`.

| Endpoint | Description |
|----------|-------------|
| `GET /api/session` | Active session details |
| `GET /api/findings` | Entity counts + findings (filterable) |
| `GET /api/runs` | Tool execution history |
| `GET /api/cost` | Cost breakdown by LLM tier |
| `GET/PUT /api/config` | Live config editing |
| `GET/PUT /api/tools/{name}` | Tool manifest editing |
| `GET/PUT /api/prompts/{name}` | Prompt template editing |
| `POST /api/session/{pause,resume,stop}` | Session control |
| `GET /api/coverage` | Per-stage pipeline coverage (Neo4j) |
| `GET /api/graph?cypher=...` | Raw Cypher queries |
| `GET /api/upstream/health` | Upstream service health (autotron, jsrecon) |
| `GET /api/fleet/status` | Fleet worker health |
| `GET /api/dashboard/summary` | Aggregated dashboard KPIs |
| `GET /api/scores/models` | LLM-Eval model scores |
| `POST /api/chat` | Send message to AI operator |
| `POST /api/chat/reset` | Clear operator conversation |
| `GET /api/asm/*` | Reverse proxy to autotron |
| `GET /api/jsrecon/*` | Reverse proxy to jsrecon (via autotron) |
| `WS /ws` | Real-time agent events |

## Fleet — Remote Worker Dispatch

Zoidberg can route tool execution to remote fieldkit-mcp workers running on Azure Container Apps, Cloudflare Workers/Containers, or any host exposing the `/job` HTTP endpoint. All jobs are HMAC-SHA256 signed with a shared secret and have a 60-second freshness window.

### Quick Start

Create `~/.zoidberg/fleet.yaml`:

```yaml
workers:
  azure-east:
    url: https://fieldkit-worker-eastus.azurecontainerapps.io
    secret: ${FLEET_SECRET_AZURE}
  cloudflare:
    url: https://fieldkit-worker.account.workers.dev
    secret: ${FLEET_SECRET_CF}

routing:
  tool_overrides:
    nuclei: azure-east       # heavy scanner → remote container
    subfinder: local         # fast, keep local
  category_routes:
    active: azure-east       # active scans → remote
    browser: cloudflare      # browser rendering → edge
  default: local
```

### Routing Precedence

1. **Tool overrides** — exact tool name → worker pool
2. **Category routes** — tool category (passive, active, browser) → worker pool
3. **Default** — fallback pool (typically `local`)

If a remote worker is unhealthy or returns an error, zoidberg falls back to local execution and logs `fallback=true` in the audit trail.

### Health Checking

A background goroutine pings each worker's `GET /health` endpoint every 30 seconds. Unhealthy workers are skipped during routing. Recovery is auto-detected.

```bash
zoidberg fleet status    # show worker health and routing table
```

### Deployment

See the fieldkit-mcp repo for deployment recipes:
- [Azure Container Apps](https://github.com/ResistanceIsUseless/fieldkit-mcp/tree/main/deploy/azure) — Bicep + ACR + deploy script
- [Cloudflare Workers + Containers](https://github.com/ResistanceIsUseless/fieldkit-mcp/tree/main/deploy/cloudflare) — wrangler + edge routing

## Configuration

All LLM prompts (signal analysis, discovery engine, tool selection) live in `prompts/` as Markdown files with per-mode overlays. Other config is in `config.yaml`.

Key config sections:

| Section | Purpose |
|---------|---------|
| `llm.providers` | LLM provider credentials and endpoints |
| `llm.tiers` | Model assignments per tier (cheap, smart, parse, chat) |
| `llm.fallbacks` | Multi-hop provider fallback chains |
| `agent` | Max iterations, stagnation threshold, eval interval |
| `agent.planning` | Strategic planning (enabled, max_revisions, revise_interval) |
| `budget` | Per-session cost limits and warning thresholds |
| `rate_limits` | Concurrent tool limits, per-tool cooldowns |
| `intelligence` | Signal detection + discovery engine toggles and profiles |
| `subagent` | Parallel sub-agent settings (disabled by default) |
| `pipeline` | Pipeline engine + objective path (requires Neo4j) |
| `scope` | In-scope/out-of-scope target constraints |
| `graph_store` | Entity store backend (`sqlite` or `neo4j`) + Neo4j connection |
| `webui` | Web dashboard listen address, autotron proxy URL, scores path |
| `channels` | Discord, Slack, iMessage adapter config |

## Tools

17 tool manifests included:

| Tool | Category | Description |
|------|----------|-------------|
| `nmap` | Port scan | Network discovery and port scanning |
| `naabu` | Port scan | Fast SYN/CONNECT port scanner (JSON output) |
| `nuclei` | Vuln scan | Template-based vulnerability scanner |
| `httpx` | HTTP probe | HTTP response analysis and tech detection |
| `ffuf` | Fuzzing | Web fuzzer for directory/parameter discovery |
| `katana` | Web crawl | Active web crawler |
| `waybackurls` | Web crawl | Historical URL discovery via Wayback Machine |
| `subfinder` | DNS | Passive subdomain enumeration |
| `dnsx` | DNS | DNS resolution and record queries |
| `subscope` | DNS/HTTP | Subdomain enum + DNS resolve + HTTP probe |
| `webscope` | Web crawl | Compound web discovery (crawl + JS + patterns) |
| `curl` | HTTP | Raw HTTP requests |
| `trufflehog` | Source | Secret detection in repos |
| `semgrep` | Source | Static analysis rules engine |
| `pip-audit` | Source | Python dependency vulnerability audit |
| `jsrecon` | Source | JavaScript AST analysis for secrets, API paths, GraphQL ops |
| `reposentry` | Source | GitHub/Bitbucket org scanner for secrets, vulns, SAST |

Tool manifests define command templates, presets, output formats, and accepted arguments. Add new tools by dropping a YAML file in `tools/`.

## License

This project is proprietary and confidential.
