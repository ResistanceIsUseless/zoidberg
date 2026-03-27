# Zoidberg - Autonomous Security Agent

Zoidberg is an autonomous security agent that can perform network reconnaissance, penetration testing, and vulnerability scanning without human intervention.

## Features

- **Autonomous Tool Chaining**: Intelligently selects and chains security tools
- **Multi-Model LLM Integration**: Works with OpenRouter and local LLM Studio models
- **Smart Planning**: Uses planning and reflection to optimize security workflows
- **Comprehensive Reporting**: Generates detailed Markdown reports of findings
- **Private Network Support**: Enhanced guardrails allow private network pentesting in appropriate modes
- **Multiple Channel Support**: Discord, iMessage integration for command-driven scans

## New Features

- **Improved Reporting**: Added comprehensive Markdown report generation
- **OpenRouter Integration**: Full support for Claude 3.5 Sonnet
- **Private Network Testing**: Modified guardrail behavior in pentest mode
- **Vulnerability Scanning**: Enhanced nmap and nuclei tool configurations
- **Automation Scripts**: Added scan_and_report.sh for automated scanning pipelines

## Configuration

The `config.yaml` file can be configured to use various LLM providers:

```yaml
llm:
  providers:
    openrouter:
      api_url: "https://openrouter.ai/api/v1"
      api_key: "${OPENROUTER_API_KEY}"
      supports_tool_use: true
    lmstudio:
      base_url: "http://192.168.0.30:1234/v1" 
      supports_tool_use: false

  tiers:
    cheap:
      provider: openrouter
      model: "anthropic/claude-3.5-sonnet"
      max_tokens: 1024
      temperature: 0.3
    smart:
      provider: openrouter 
      model: "anthropic/claude-3.5-sonnet"
      max_tokens: 4096
      temperature: 0.7
```

## Usage

Basic scanning:
```
./zoidberg --target example.com --mode recon
./zoidberg --target 192.168.0.0/24 --mode pentest
```

Natural language commands:
```
./zoidberg "do a network penetration test of 192.168.0.0/24"
./zoidberg "do recon on example.com and find vulnerabilities"
```

Generating reports:
```
./zoidberg report latest ./reports
```

Automated scanning and reporting:
```
./scripts/scan_and_report.sh 192.168.0.1/24 pentest ./reports
```

## Requirements

- Go 1.21 or higher
- For LM Studio integration: LM Studio running with API endpoint
- For OpenRouter: Valid API key

## License

This project is proprietary and confidential.