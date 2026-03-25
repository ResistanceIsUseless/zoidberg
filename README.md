# Zoidberg

Autonomous tool-chaining agent with multimodel LLM routing and context compression.

> A Go binary that runs CLI tools, parses their output, stores compressed findings, and uses LLMs to decide what to run next. Domain-agnostic at its core — the tools could be security scanners, CI/CD utilities, or code analysis. The intelligence is in the loop, not the payload.

## Features

- **Autonomous Tool Chaining** — Agent decides what tools to run based on findings gaps
- **Multi-Model Routing** — Cheap LLM for mechanical tool selection, smart LLM for reasoning
- **Context Compression** — Structural parsers + context builder keep prompts token-efficient
- **Multiple Modes** — bounty, ctf, pentest, recon, code_review
- **Web UI** — Real-time event streaming, findings dashboard, config editor
- **Compound Tools** — SubScope and WebScope integration for efficient scanning

## Installation

```bash
# Install latest version
go install github.com/ResistanceIsUseless/zoidberg@latest

# Or clone and build
git clone https://github.com/ResistanceIsUseless/zoidberg.git
cd zoidberg
go build -o zoidberg ./cmd/zoidberg
```

## Quick Start

```bash
# Run the setup wizard to configure LLM providers
zoidberg setup

# Natural language prompt (auto-extracts target/mode)
zoidberg "do recon on example.com and find vulnerabilities"

# Explicit target and mode
zoidberg --target example.com --mode recon

# With web UI
zoidberg --target example.com --mode bounty --webui :8080

# Resume a previous session
zoidberg --resume latest
```

## Configuration

Create or edit `config.yaml`:

```yaml
llm:
  providers:
    openai:
      api_key: "${OPENAI_API_KEY}"
    anthropic:
      api_key: "${ANTHROPIC_API_KEY}"

  tiers:
    cheap:
      provider: openai
      model: gpt-4o-mini
      max_tokens: 1024
    smart:
      provider: anthropic
      model: claude-sonnet-4-20250514
      max_tokens: 4096

agent:
  max_iterations: 30
  smart_eval_interval: 5
  stagnation_threshold: 3
  default_mode: recon

tools:
  dir: "./tools"
  auto_install: true

webui:
  enabled: false
  listen: ":8080"
```

## Usage

### Command Line

```bash
# Bug bounty recon
zoidberg --target example.com --mode bounty

# CTF challenges
zoidberg --target https://overthewire.org/wargames/natas/ --mode ctf

# Network pentest
zoidberg --target 192.168.0.0/24 --mode pentest

# Source code review
zoidberg --target https://github.com/org/repo --mode code_review

# Override models
zoidberg --target example.com --cheap-model gpt-4o-mini --smart-model claude-sonnet-4-20250514
```

### Web UI

Start with `--webui` flag:
```bash
zoidberg --target example.com --webui :8080
```

Access at http://localhost:8080 to see:
- Real-time event stream
- Findings dashboard
- Tool execution history
- Cost tracking
- Config editor

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        Agent loop                           │
│  ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌─────────┐ │
│  │   Gap     │──▶│  Cheap   │──▶│   Tool   │──▶│ Parser  │ │
│  │ heuristic │   │  LLM     │   │  runner  │   │ engine  │ │
│  └──────────┘   └──────────┘   └──────────┘   └────┬────┘ │
│       ▲                                              │      │
│       │         ┌──────────┐                         │      │
│       │         │  Smart   │◀── every N iterations   │      │
│       │         │  LLM     │    or on stagnation    │      │
│       │         └────┬─────┘                         │      │
│       │              │ done? ──▶ stop                 │      │
│       │         ┌────▼─────┐                         │      │
│       └─────────│ Context  │◀────────────────────────┘      │
│                 │ builder  │                                 │
│                 └────┬─────┘                                 │
│                      │                                       │
│                 ┌────▼─────┐                                 │
│                 │  SQLite  │                                 │
│                 └──────────┘                                 │
└─────────────────────────────────────────────────────────────┘
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for detailed architecture.

## Modes

| Mode | Description |
|------|-------------|
| `recon` | General reconnaissance, enumeration |
| `bounty` | Bug bounty hunting, vulnerability discovery |
| `pentest` | Network penetration testing |
| `ctf` | Capture the flag challenges |
| `code_review` | Source code analysis |

## Agentic Design Patterns

See [docs/AGENTIC_PATTERNS_GUIDANCE.md](docs/AGENTIC_PATTERNS_GUIDANCE.md) for recommendations on implementing additional agentic patterns (Reflection, Planning, Multi-Agent, etc.).

## Project Structure

```
zoidberg/
├── cmd/zoidberg/          # CLI entry point
├── internal/
│   ├── agent/             # Core agent loop
│   ├── llm/               # LLM client, router, structured output
│   ├── tools/             # Registry, runner, parser
│   ├── store/             # SQLite storage
│   ├── config/            # Config loading
│   └── webui/             # Web UI server
├── tools/                 # Tool manifests (YAML)
├── prompts/               # Prompt templates
├── docs/                  # Documentation
├── config.yaml            # Configuration
└── go.mod                # Go module
```

## Requirements

- Go 1.24+
- LLM API keys (OpenAI, Anthropic, or OpenAI-compatible)
- Security tools (nmap, httpx, subfinder, etc.) — auto-installed on first run

## License

MIT
