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

Zoidberg uses Claude via OAuth (Claude Code credentials). No API key is required if you have Claude Code installed — tokens are read from macOS Keychain automatically.

For additional providers, create a `.env` file (auto-loaded on startup — no `direnv` or shell hooks needed):

```bash
GROQ_API_KEY=gsk_...
GEMINI_API_KEY=AI...
OPENROUTER_API_KEY=sk-or-...
```

Run the setup wizard to configure providers interactively:

```bash
./zoidberg setup
```

Or edit `config.yaml` directly. Fallback chains ensure resilience — when a provider fails, the next in the chain is tried automatically:

```yaml
llm:
  providers:
    claude:
      base_url: "https://api.anthropic.com/v1"
    groq:
      api_key: "${GROQ_API_KEY}"
    gemini:
      api_key: "${GEMINI_API_KEY}"

  tiers:
    cheap:
      provider: claude
      model: "claude-haiku-4-5"
    smart:
      provider: claude
      model: "claude-sonnet-4-5"

  fallbacks:
    - { from: claude, to: groq, model: "llama-3.3-70b-versatile" }
    - { from: claude, to: gemini, model: "gemini-2.5-flash" }
```

Providers only used in fallback chains are optional — missing API keys are silently removed at startup. Auth errors (expired OAuth tokens, invalid keys) auto-disable the provider for 5 minutes with a user-facing instruction, then retry.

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
│   ├── store/             SQLite persistence (sessions, findings, LLM calls, reflections)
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
