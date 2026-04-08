# Zoidberg
Autonomous security agent that chains tools, detects signals in output, and pivots without human intervention.
![zoidberg](/docs/woopwoopwoop.png)
## What It Does

Zoidberg runs security reconnaissance and penetration testing autonomously. It selects tools, parses output, identifies gaps in coverage, and iterates until the attack surface is mapped or a budget limit is reached.

The intelligence layer analyzes raw tool output for signals that structural parsers miss (exposed `.git` directories, dangling CNAMEs, default credentials) and spawns follow-up actions automatically.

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
```

### Other Commands

```bash
zoidberg report <session-id|latest> [output-dir]   # Generate markdown report
zoidberg eval [--provider X] [--quick]              # Benchmark LLM models
zoidberg --resume <session-id|latest>               # Resume a session
zoidberg --agent --channel discord                  # Listen on chat channels
```

### Modes

| Mode | Description |
|------|-------------|
| `recon` | Passive + active reconnaissance, attack surface mapping |
| `bounty` | Bug bounty focused — breadth-first, then depth on findings |
| `pentest` | Network penetration testing, private network support |
| `ctf` | CTF challenge solving with credential chaining |
| `code_review` | Static analysis of source code repos |

## Architecture

```
zoidberg
├── cmd/zoidberg/          CLI entry, eval, report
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
│   ├── store/             Hybrid entity store (SQLite default + optional Neo4j)
│   │   ├── store.go       Core SQLite store (sessions, tool runs, LLM calls)
│   │   ├── graph.go       EntityStore interface (39 methods, 7 categories)
│   │   ├── graph_sqlite.go SQLite EntityStore backend (default, zero-dep)
│   │   ├── graph_neo4j.go  Neo4j EntityStore backend (optional, via Docker)
│   │   ├── taxonomy.go    17 canonical entity types + normalization
│   │   ├── entities.go    Enrichment tracking + gap analysis
│   │   ├── recontree.go   Hierarchical recon tree visualization
│   │   └── memory.go      Cross-session intelligence queries
│   ├── config/            YAML config loading with env var expansion + .env auto-load
│   ├── channel/           Chat adapters (Discord, Slack, iMessage)
│   ├── webui/             Web dashboard
│   └── ratelimit/         Tool execution rate limiting
├── tools/                 15 YAML tool manifests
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

## Configuration

All LLM prompts (signal analysis, discovery engine, tool selection) are defined in `config.yaml` under the `intelligence:` section. Profiles and prompts are tunable without recompiling.

Key config sections:

| Section | Purpose |
|---------|---------|
| `llm.providers` | LLM provider credentials and endpoints |
| `llm.tiers` | Model assignments per tier (cheap, smart, parse, chat) |
| `llm.fallbacks` | Multi-hop provider fallback chains |
| `agent` | Max iterations, stagnation threshold, eval interval |
| `budget` | Per-session cost limits and warning thresholds |
| `rate_limits` | Concurrent tool limits, per-tool cooldowns |
| `intelligence` | Signal detection + discovery engine toggles and profiles |
| `subagent` | Parallel sub-agent settings (disabled by default) |
| `graph_store` | Entity store backend (`sqlite` or `neo4j`) + Neo4j connection |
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
