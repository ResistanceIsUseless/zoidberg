// Package config handles loading, validation, and environment variable
// expansion for zoidberg's YAML configuration.
package config

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the top-level configuration structure.
type Config struct {
	LLM          LLMConfig          `yaml:"llm"`
	Agent        AgentConfig        `yaml:"agent"`
	Scope        *ScopeConfig       `yaml:"scope,omitempty"`
	WebUI        WebUIConfig        `yaml:"webui"`
	Tools        ToolsConfig        `yaml:"tools"`
	Prompts      PromptsConfig      `yaml:"prompts"`
	Channels     ChannelsConfig     `yaml:"channels"`
	RateLimits   RateLimitsConfig   `yaml:"rate_limits"`
	Budget       BudgetConfig       `yaml:"budget"`
	Intelligence IntelligenceConfig `yaml:"intelligence"`
	SubAgent     SubAgentConfig     `yaml:"subagent"`
}

// RateLimitsConfig groups all rate limiting settings.
type RateLimitsConfig struct {
	Tools ToolRateLimitConfig `yaml:"tools"`
}

// BudgetConfig controls cost management and budget enforcement.
type BudgetConfig struct {
	// Maximum cost in USD for a single session. Set to 0 for unlimited.
	MaxCostPerSession float64 `yaml:"max_cost_per_session"`
	// Warning threshold as a fraction of max_cost_per_session (0.0 to 1.0)
	WarningThreshold float64 `yaml:"warning_threshold"`
	// Critical threshold as a fraction of max_cost_per_session (0.0 to 1.0)
	CriticalThreshold float64 `yaml:"critical_threshold"`
}

// ToolRateLimitConfig controls how aggressively tools can run in parallel.
// Prevents network saturation and target-side IDS triggers.
type ToolRateLimitConfig struct {
	// MaxConcurrentTools caps total simultaneous tool executions.
	MaxConcurrentTools int `yaml:"max_concurrent_tools"`
	// GlobalCooldownMs is minimum ms between any two tool launches.
	GlobalCooldownMs int `yaml:"global_cooldown_ms"`
	// PerToolCooldownMs maps tool names to per-tool cooldowns in ms.
	PerToolCooldownMs map[string]int `yaml:"per_tool_cooldown_ms"`
	// HeavyToolLimit caps how many bandwidth-intensive tools run at once.
	HeavyToolLimit int `yaml:"heavy_tool_limit"`
}

// ChannelsConfig groups all messaging platform configurations.
type ChannelsConfig struct {
	Discord  DiscordConfig  `yaml:"discord"`
	Slack    SlackConfig    `yaml:"slack"`
	IMessage IMessageConfig `yaml:"imessage"`
}

// DiscordConfig configures the Discord bot adapter.
type DiscordConfig struct {
	Enabled         bool     `yaml:"enabled"`
	BotToken        string   `yaml:"bot_token"`
	AllowedChannels []string `yaml:"allowed_channels"`
	AllowedUsers    []string `yaml:"allowed_users"`
	UseThreads      bool     `yaml:"use_threads"`
	MaxConcurrent   int      `yaml:"max_concurrent"`
}

// SlackConfig configures the Slack Socket Mode adapter.
type SlackConfig struct {
	Enabled         bool     `yaml:"enabled"`
	BotToken        string   `yaml:"bot_token"`
	AppToken        string   `yaml:"app_token"`
	AllowedChannels []string `yaml:"allowed_channels"`
	AllowedUsers    []string `yaml:"allowed_users"`
	UseThreads      bool     `yaml:"use_threads"`
	MaxConcurrent   int      `yaml:"max_concurrent"`
}

// IMessageConfig configures the iMessage adapter via a BlueBubbles server.
type IMessageConfig struct {
	Enabled        bool     `yaml:"enabled"`
	ServerURL      string   `yaml:"server_url"` // e.g. "http://localhost:1234"
	Password       string   `yaml:"password"`
	PollInterval   int      `yaml:"poll_interval"`   // seconds between message polls
	AllowedHandles []string `yaml:"allowed_handles"` // phone numbers/emails; empty = all
	MaxConcurrent  int      `yaml:"max_concurrent"`
}

// LLMConfig configures LLM providers and tier routing.
type LLMConfig struct {
	Providers    map[string]ProviderConfig `yaml:"providers"`
	Tiers        map[string]TierConfig     `yaml:"tiers"`
	Fallbacks    []FallbackConfig          `yaml:"fallbacks"`
	CostTracking bool                      `yaml:"cost_tracking"`
}

// ProviderConfig configures a single LLM provider.
type ProviderConfig struct {
	APIKey          string `yaml:"api_key"`
	BaseURL         string `yaml:"base_url"`
	SupportsToolUse *bool  `yaml:"supports_tool_use"` // nil means auto-detect (true for OpenAI-compatible)
	// AWS Bedrock-specific fields.
	Region  string `yaml:"region,omitempty"`  // AWS region (e.g. "us-east-2")
	Profile string `yaml:"profile,omitempty"` // AWS SSO/CLI profile name
	// Azure OpenAI-specific fields.
	APIVersion string `yaml:"api_version,omitempty"` // API version (e.g. "2024-12-01-preview"); triggers Azure auth mode in OpenAIClient
}

// TierConfig maps a tier name (cheap/smart/parse) to a provider+model.
type TierConfig struct {
	Provider    string  `yaml:"provider"`
	Model       string  `yaml:"model"`
	MaxTokens   int     `yaml:"max_tokens"`
	Temperature float64 `yaml:"temperature"`
}

// FallbackConfig defines a single link in a provider fallback chain.
// Multiple entries with the same From provider form an ordered chain.
// The optional Model field specifies which model to use with the
// fallback provider; if empty, the router searches configured tiers.
type FallbackConfig struct {
	From  string `yaml:"from"`
	To    string `yaml:"to"`
	Model string `yaml:"model,omitempty"`
}

// AgentConfig controls the agent loop behavior.
type AgentConfig struct {
	MaxIterations       int              `yaml:"max_iterations"`
	StagnationThreshold int              `yaml:"stagnation_threshold"`
	SmartEvalInterval   int              `yaml:"smart_eval_interval"`
	DefaultMode         string           `yaml:"default_mode"`
	Quick               bool             `yaml:"-"` // set via --quick CLI flag, not config file
	Planning            PlanningConfig   `yaml:"planning"`
	Reflection          ReflectionConfig `yaml:"reflection"`
}

// PlanningConfig controls the execution plan feature (Change 1).
type PlanningConfig struct {
	// Enabled turns on smart LLM plan generation before the tool loop.
	Enabled bool `yaml:"enabled"`
	// MaxRevisions caps how many times the plan can be revised mid-session.
	MaxRevisions int `yaml:"max_revisions"`
	// ReviseInterval triggers a plan revision every N iterations (in addition
	// to stagnation-triggered revisions).
	ReviseInterval int `yaml:"revise_interval"`
	// Strict requires a plan — agent won't fall back to gap-based selection
	// if plan generation fails.
	Strict bool `yaml:"strict"`
}

// ReflectionConfig controls post-tool reflection (Change 3).
type ReflectionConfig struct {
	// Enabled turns on plan-aware reflection after each plan step.
	// When false, only the legacy zero-yield/error reflection runs.
	Enabled bool `yaml:"enabled"`
	// Tier is the LLM tier to use for reflection ("cheap" or "smart").
	// Default: "cheap" — fast and low cost.
	Tier string `yaml:"tier"`
	// MaxRetriesPerStep caps how many times a plan step can be retried
	// before the agent accepts the result and moves on.
	MaxRetriesPerStep int `yaml:"max_retries_per_step"`
}

// ScopeConfig defines what the agent is allowed to target (Change 4).
// When nil / not present in config, all targets are allowed.
type ScopeConfig struct {
	// InScope are glob patterns for allowed targets.
	// Examples: "*.example.com", "192.168.1.0/24", "https://example.com/*"
	InScope []string `yaml:"in_scope"`

	// OutOfScope are glob patterns for explicitly denied targets.
	// Takes precedence over InScope.
	OutOfScope []string `yaml:"out_of_scope"`

	// BlockDestructive prevents tools tagged as "destructive" from running.
	BlockDestructive bool `yaml:"block_destructive"`
}

// ApplyQuickOverrides adjusts configuration values for quick mode — a triage
// approach that favors signal-driven investigation over exhaustive enumeration.
// Quick mode is orthogonal to scan mode: --quick --mode pentest and
// --quick --mode recon both make sense.
func (c *Config) ApplyQuickOverrides() {
	c.Agent.MaxIterations = 15
	c.Agent.StagnationThreshold = 2
	c.Agent.SmartEvalInterval = 3
	c.Budget.MaxCostPerSession = 2.0
	c.Intelligence.SignalPriorityThreshold = 3 // widen from 2 → 3 (fires on medium signals)
	c.SubAgent.PerHostEnabled = false          // no per-host deep dives
	c.SubAgent.PerAgentMaxIterations = 5       // shorter investigation budget
}

// WebUIConfig controls the embedded web dashboard.
type WebUIConfig struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`
}

// ToolsConfig controls tool manifest discovery.
type ToolsConfig struct {
	Dir         string `yaml:"dir"`
	AutoInstall bool   `yaml:"auto_install"`
}

// PromptsConfig controls prompt template discovery.
type PromptsConfig struct {
	Dir string `yaml:"dir"`
}

// IntelligenceConfig controls the intelligence layers (signal detection + discovery engine).
type IntelligenceConfig struct {
	// Master switch — false disables all signal analysis, legacy behavior.
	Enabled bool `yaml:"enabled"`
	// Layer 1: output-type intelligence profiles.
	OutputProfiles bool `yaml:"output_profiles"`
	// Layer 2: discovery engine pivot suggestions.
	DiscoveryEngine bool `yaml:"discovery_engine"`
	// Layer 2 only runs for signals at or below this priority (1=highest).
	SignalPriorityThreshold int `yaml:"signal_priority_threshold"`
	// Skip Layer 1 if raw output is smaller than this (bytes).
	MinOutputBytes int `yaml:"min_output_bytes"`

	// Output type profiles — guidance for the LLM on what to look for.
	// Keyed by output category (e.g., "web_crawl", "port_scan").
	Profiles map[string]OutputTypeProfile `yaml:"profiles"`

	// LLM prompts — all tunable, no prompt text hardcoded in Go.
	Prompts IntelligencePrompts `yaml:"prompts"`
}

// OutputTypeProfile defines what to look for in a specific category of tool output.
// Profiles are tool-agnostic: "port_scan" covers nmap, naabu, masscan, etc.
type OutputTypeProfile struct {
	// Human guidance for the LLM on what signals matter for this output type.
	Guidance string `yaml:"guidance"`
	// Concrete examples of signals to look for.
	Examples []string `yaml:"examples"`
	// Priority indicators that should trigger immediate follow-up.
	Priorities []string `yaml:"priorities"`
}

// IntelligencePrompts holds all LLM prompt templates for intelligence layers.
// Format strings use %s placeholders filled at runtime.
type IntelligencePrompts struct {
	// Layer 1: signal analysis system prompt.
	SignalAnalysisSystem string `yaml:"signal_analysis_system"`
	// Layer 1: signal analysis user prompt (format string).
	SignalAnalysis string `yaml:"signal_analysis"`
	// Layer 2: discovery engine system prompt.
	DiscoveryEngineSystem string `yaml:"discovery_engine_system"`
	// Layer 2: discovery engine user prompt (format string).
	DiscoveryEngine string `yaml:"discovery_engine"`
}

// SubAgentConfig controls the parallel sub-agent backbone (Phase 3+).
type SubAgentConfig struct {
	// Master switch — false means sequential with intelligence layers only.
	Enabled bool `yaml:"enabled"`
	// Per-host sub-agents — spawn a dedicated sub-agent per discovered host IP.
	// Requires Enabled=true. When a port scan discovers new hosts (entity_type=ip),
	// each gets its own sub-agent running the full web recon toolchain.
	PerHostEnabled bool `yaml:"per_host_enabled"`
	// Maximum sub-agents running simultaneously (host + gap combined).
	MaxConcurrentAgents int `yaml:"max_concurrent_agents"`
	// Maximum tool runs per sub-agent before forced stop.
	PerAgentMaxIterations int `yaml:"per_agent_max_iterations"`
	// "llm" or "heuristic" — how sub-agents select tools.
	ToolSelectStrategy string `yaml:"tool_select_strategy"`
	// If coordinator fails, fall back to legacy sequential loop.
	FallbackToSequential bool `yaml:"fallback_to_sequential"`
	// Compact agent memory after N turns.
	MemoryCompactAfterTurns int `yaml:"memory_compact_after_turns"`
}

// envVarRegex matches ${VAR_NAME} patterns.
var envVarRegex = regexp.MustCompile(`\$\{([^}]+)\}`)

// Load reads a YAML config file, expands environment variables, and
// validates the result.
func Load(path string) (*Config, error) {
	// Load .env file (same dir as config, then cwd) before expanding
	// env vars so API keys are available without external direnv/shell hooks.
	loadDotEnv(path)

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	// Expand ${VAR} references before parsing YAML.
	expanded := expandEnvVars(string(data))

	var cfg Config
	if err := yaml.Unmarshal([]byte(expanded), &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}

	cfg.applyDefaults()
	return &cfg, nil
}

// loadDotEnv loads variables from a .env file into the process environment.
// It checks the config file's directory first, then cwd. Variables already
// set in the environment are NOT overwritten, so real env always wins.
// Errors are silently ignored — .env is a convenience, not a requirement.
func loadDotEnv(configPath string) {
	candidates := []string{
		filepath.Join(filepath.Dir(configPath), ".env"),
	}
	// Add cwd/.env if different from config dir.
	if cwd, err := os.Getwd(); err == nil {
		cwdEnv := filepath.Join(cwd, ".env")
		if cwdEnv != candidates[0] {
			candidates = append(candidates, cwdEnv)
		}
	}

	for _, path := range candidates {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		loaded := 0
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			// Skip blanks, comments.
			if line == "" || line[0] == '#' {
				continue
			}
			// Strip optional "export " prefix.
			line = strings.TrimPrefix(line, "export ")
			// Split on first '='.
			eq := strings.IndexByte(line, '=')
			if eq < 1 {
				continue
			}
			key := strings.TrimSpace(line[:eq])
			val := strings.TrimSpace(line[eq+1:])
			// Remove surrounding quotes if present.
			if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
				val = val[1 : len(val)-1]
			}
			// Don't overwrite existing env vars.
			if _, exists := os.LookupEnv(key); exists {
				continue
			}
			os.Setenv(key, val)
			loaded++
		}
		f.Close()
		if loaded > 0 {
			log.Printf("[config] loaded %d env vars from %s", loaded, path)
		}
		return // only load from first found .env
	}
}

// expandEnvVars replaces ${VAR} with os.Getenv(VAR).
func expandEnvVars(s string) string {
	return envVarRegex.ReplaceAllStringFunc(s, func(match string) string {
		key := match[2 : len(match)-1] // strip ${ and }
		if val, ok := os.LookupEnv(key); ok {
			return val
		}
		return match // leave unresolved if env var not set
	})
}

// validate checks that the config is internally consistent.
func (c *Config) validate() error {
	// Must have at least one provider.
	if len(c.LLM.Providers) == 0 {
		return fmt.Errorf("llm.providers: at least one provider required")
	}

	// Each tier must reference a known provider.
	for tierName, tier := range c.LLM.Tiers {
		if _, ok := c.LLM.Providers[tier.Provider]; !ok {
			return fmt.Errorf("llm.tiers.%s: provider %q not defined in providers", tierName, tier.Provider)
		}
		if tier.Model == "" {
			return fmt.Errorf("llm.tiers.%s: model is required", tierName)
		}
	}

	// Fallback references must be valid provider names.
	for _, fb := range c.LLM.Fallbacks {
		if _, ok := c.LLM.Providers[fb.From]; !ok {
			return fmt.Errorf("llm.fallbacks: from provider %q not defined", fb.From)
		}
		if _, ok := c.LLM.Providers[fb.To]; !ok {
			return fmt.Errorf("llm.fallbacks: to provider %q not defined", fb.To)
		}
	}

	// Build set of providers that are required (referenced by a tier).
	// Providers only used in fallback chains are optional — missing keys
	// degrade gracefully instead of blocking startup.
	requiredProviders := make(map[string]bool)
	for _, tier := range c.LLM.Tiers {
		requiredProviders[tier.Provider] = true
	}

	// Detect unresolved ${VAR} in API keys — these indicate missing env vars.
	// Skip the "claude" provider — it uses Claude Code OAuth, no API key needed.
	// Skip "bedrock" — uses AWS SDK credential chain (SSO, env vars, instance metadata).
	// Skip "copilot" — uses GitHub token from gh CLI or GITHUB_TOKEN env var.
	// Required providers (used by a tier): hard error.
	// Optional providers (fallback-only): warn and remove from config.
	var removedProviders []string
	for name, p := range c.LLM.Providers {
		if name == "claude" || name == "bedrock" || name == "copilot" {
			continue
		}
		if !envVarRegex.MatchString(p.APIKey) {
			continue // key resolved fine
		}
		unresolved := envVarRegex.FindString(p.APIKey)
		if requiredProviders[name] {
			return fmt.Errorf("llm.providers.%s.api_key: environment variable %s is not set", name, unresolved)
		}
		// Optional (fallback-only) — warn and remove.
		log.Printf("[config] Provider %q API key not set (%s) — removing from fallback pool", name, unresolved)
		removedProviders = append(removedProviders, name)
		delete(c.LLM.Providers, name)
	}

	// Prune fallback entries that reference removed providers.
	if len(removedProviders) > 0 {
		removed := make(map[string]bool, len(removedProviders))
		for _, name := range removedProviders {
			removed[name] = true
		}
		var pruned []FallbackConfig
		for _, fb := range c.LLM.Fallbacks {
			if removed[fb.From] || removed[fb.To] {
				log.Printf("[config] Removing fallback %s → %s (provider unavailable)", fb.From, fb.To)
				continue
			}
			pruned = append(pruned, fb)
		}
		c.LLM.Fallbacks = pruned
	}

	// Validate mode if set.
	if c.Agent.DefaultMode != "" {
		validModes := map[string]bool{
			"bounty": true, "ctf": true, "pentest": true,
			"recon": true, "code_review": true,
		}
		if !validModes[c.Agent.DefaultMode] {
			return fmt.Errorf("agent.default_mode: %q is not valid (bounty|ctf|pentest|recon|code_review)", c.Agent.DefaultMode)
		}
	}

	return nil
}

// ── Default intelligence prompts ───────────────────────────────────────────
// These are used when config.yaml doesn't provide overrides.

const defaultSignalAnalysisSystem = `You are a security signal analyst. Identify significant findings in tool output that automated parsers missed. Be precise and avoid false positives. Return only a JSON array of signals.`

const defaultSignalAnalysis = `Output type: %s (tool: %s)

GUIDANCE:
%s

EXAMPLES OF SIGNALS TO LOOK FOR:
%s

PRIORITY INDICATORS (trigger immediate follow-up):
%s

ALREADY EXTRACTED BY PARSERS (do not duplicate):
%s

RAW OUTPUT SAMPLE:
%s

Return a JSON array of signals. Each signal:
{"signal_type": "...", "value": "...", "confidence": "high|medium|low",
 "priority": 1-4, "context": "why this matters"}
Only report genuinely novel signals not already captured by parsers.`

const defaultDiscoveryEngineSystem = `You are a security operations expert. Given detected signals from reconnaissance, recommend specific follow-up objectives. Be precise about what needs to happen next. Describe objectives, not specific tools — the agent will select the best available tool for each objective. Only recommend objectives achievable with the available tools.`

const defaultDiscoveryEngine = `HIGH-PRIORITY SIGNALS DETECTED:
%s

CURRENT STATE:
%s

AVAILABLE TOOLS (grouped by capability):
%s

Based on these signals, what specific follow-up objectives should the agent pursue?
For each objective, describe the goal and any required parameters.
Return a JSON array of actions:
{"objective": "...", "args": {...}, "reason": "...", "priority": 1-3,
 "signal_source": "..."}
Focus on objectives, not tool names. The agent will select the best tool.`

// applyDefaults fills in zero-valued fields with sensible defaults.
func (c *Config) applyDefaults() {
	if c.Agent.MaxIterations == 0 {
		c.Agent.MaxIterations = 30
	}
	if c.Agent.StagnationThreshold == 0 {
		c.Agent.StagnationThreshold = 3
	}
	if c.Agent.SmartEvalInterval == 0 {
		c.Agent.SmartEvalInterval = 5
	}
	if c.Agent.DefaultMode == "" {
		c.Agent.DefaultMode = "recon"
	}
	// Planning defaults — enabled by default with sensible limits.
	if c.Agent.Planning.MaxRevisions == 0 {
		c.Agent.Planning.MaxRevisions = 5
	}
	if c.Agent.Planning.ReviseInterval == 0 {
		c.Agent.Planning.ReviseInterval = 5
	}
	// Reflection defaults (Change 3) — enabled by default.
	if c.Agent.Reflection.Tier == "" {
		c.Agent.Reflection.Tier = "cheap"
	}
	if c.Agent.Reflection.MaxRetriesPerStep == 0 {
		c.Agent.Reflection.MaxRetriesPerStep = 2
	}
	if c.WebUI.Listen == "" {
		c.WebUI.Listen = ":8080"
	}
	if c.Tools.Dir == "" {
		c.Tools.Dir = "tools"
	}
	if c.Prompts.Dir == "" {
		c.Prompts.Dir = "prompts"
	}
	if c.Channels.Discord.MaxConcurrent == 0 {
		c.Channels.Discord.MaxConcurrent = 3
	}
	if c.Channels.Slack.MaxConcurrent == 0 {
		c.Channels.Slack.MaxConcurrent = 3
	}
	if c.Channels.IMessage.MaxConcurrent == 0 {
		c.Channels.IMessage.MaxConcurrent = 5
	}
	if c.Channels.IMessage.PollInterval == 0 {
		c.Channels.IMessage.PollInterval = 5
	}
	if c.Channels.IMessage.ServerURL == "" {
		c.Channels.IMessage.ServerURL = "http://localhost:1234"
	}

	// Cost tracking should always be on — negligible overhead,
	// and LLM call logging depends on it.
	c.LLM.CostTracking = true

	// Budget defaults
	if c.Budget.MaxCostPerSession == 0 {
		c.Budget.MaxCostPerSession = 10.0 // $10 default max per session
	}
	if c.Budget.WarningThreshold == 0 {
		c.Budget.WarningThreshold = 0.8 // 80% warning
	}
	if c.Budget.CriticalThreshold == 0 {
		c.Budget.CriticalThreshold = 0.95 // 95% critical
	}

	// Rate limit defaults — safe values that prevent network saturation.
	if c.RateLimits.Tools.MaxConcurrentTools == 0 {
		c.RateLimits.Tools.MaxConcurrentTools = 3
	}
	if c.RateLimits.Tools.GlobalCooldownMs == 0 {
		c.RateLimits.Tools.GlobalCooldownMs = 500
	}
	if c.RateLimits.Tools.HeavyToolLimit == 0 {
		c.RateLimits.Tools.HeavyToolLimit = 1
	}
	if c.RateLimits.Tools.PerToolCooldownMs == nil {
		c.RateLimits.Tools.PerToolCooldownMs = map[string]int{
			// Heavy active scanning tools
			"nmap":    5000,
			"naabu":   5000,
			"masscan": 10000,
			"nuclei":  5000,
			"nikto":   5000,
			"sqlmap":  5000,
			"hydra":   10000,
			// Web fuzzing/enumeration
			"ffuf":        3000,
			"gobuster":    3000,
			"dirb":        3000,
			"feroxbuster": 3000,
			"wfuzz":       3000,
			// Recon tools (lighter, faster cooldowns)
			"subfinder":   2000,
			"amass":       3000,
			"massdns":     2000,
			"dnsx":        1500,
			"httpx":       2000,
			"waybackurls": 1000,
			"katana":      2000,
			"webscope":    1500,
			"subscope":    1500,
			"trufflehog":  2000,
			// Code analysis
			"semgrep":   3000,
			"pip-audit": 1000,
		}
	}

	// Default base URLs for known providers.
	for name, p := range c.LLM.Providers {
		if p.BaseURL == "" {
			switch name {
			case "openai":
				p.BaseURL = "https://api.openai.com/v1"
			case "anthropic":
				p.BaseURL = "https://api.anthropic.com/v1"
			case "groq":
				p.BaseURL = "https://api.groq.com/openai/v1"
			case "nvidia":
				p.BaseURL = "https://integrate.api.nvidia.com/v1"
			case "glm", "zai":
				p.BaseURL = "https://api.z.ai/api/paas/v4"
			case "deepseek":
				p.BaseURL = "https://api.deepseek.com/v1"
			case "openrouter":
				p.BaseURL = "https://openrouter.ai/api/v1"
			case "gemini":
				p.BaseURL = "https://generativelanguage.googleapis.com/v1beta/openai"
			case "mistral":
				p.BaseURL = "https://api.mistral.ai/v1"
			case "lmstudio":
				p.BaseURL = "http://localhost:1234/v1"
			case "copilot":
				p.BaseURL = "https://api.githubcopilot.com/chat/completions"
			}
			c.LLM.Providers[name] = p
		}
	}

	// Default API version for Azure OpenAI.
	if p, ok := c.LLM.Providers["azure_openai"]; ok && p.APIVersion == "" {
		p.APIVersion = "2025-04-01-preview"
		c.LLM.Providers["azure_openai"] = p
	}

	// Intelligence layer defaults.
	if c.Intelligence.SignalPriorityThreshold == 0 {
		c.Intelligence.SignalPriorityThreshold = 2
	}
	if c.Intelligence.MinOutputBytes == 0 {
		c.Intelligence.MinOutputBytes = 100
	}
	if c.Intelligence.Prompts.SignalAnalysisSystem == "" {
		c.Intelligence.Prompts.SignalAnalysisSystem = defaultSignalAnalysisSystem
	}
	if c.Intelligence.Prompts.SignalAnalysis == "" {
		c.Intelligence.Prompts.SignalAnalysis = defaultSignalAnalysis
	}
	if c.Intelligence.Prompts.DiscoveryEngineSystem == "" {
		c.Intelligence.Prompts.DiscoveryEngineSystem = defaultDiscoveryEngineSystem
	}
	if c.Intelligence.Prompts.DiscoveryEngine == "" {
		c.Intelligence.Prompts.DiscoveryEngine = defaultDiscoveryEngine
	}

	// Sub-agent defaults (Phase 3+ — disabled by default).
	// Max 2 concurrent agents to prevent network saturation during /24 scans.
	if c.SubAgent.MaxConcurrentAgents == 0 {
		c.SubAgent.MaxConcurrentAgents = 2
	}
	if c.SubAgent.PerAgentMaxIterations == 0 {
		c.SubAgent.PerAgentMaxIterations = 10
	}
	if c.SubAgent.ToolSelectStrategy == "" {
		c.SubAgent.ToolSelectStrategy = "llm"
	}
	if c.SubAgent.MemoryCompactAfterTurns == 0 {
		c.SubAgent.MemoryCompactAfterTurns = 8
	}
}

// GetTier returns the TierConfig for a named tier, or an error.
func (c *Config) GetTier(name string) (TierConfig, error) {
	tier, ok := c.LLM.Tiers[name]
	if !ok {
		return TierConfig{}, fmt.Errorf("tier %q not configured", name)
	}
	return tier, nil
}

// GetProvider returns the ProviderConfig for a named provider, or an error.
func (c *Config) GetProvider(name string) (ProviderConfig, error) {
	p, ok := c.LLM.Providers[name]
	if !ok {
		return ProviderConfig{}, fmt.Errorf("provider %q not configured", name)
	}
	return p, nil
}

// GetFallbackProvider returns the first fallback provider name for a given
// provider, or empty string if none configured.
func (c *Config) GetFallbackProvider(providerName string) string {
	for _, fb := range c.LLM.Fallbacks {
		if strings.EqualFold(fb.From, providerName) {
			return fb.To
		}
	}
	return ""
}

// FallbackEntry is one step in a fallback chain: provider + optional model override.
type FallbackEntry struct {
	Provider string
	Model    string // empty = auto-detect from tiers
}

// GetFallbackChain returns the ordered fallback chain for a provider.
// Multiple FallbackConfig entries with the same From are collected in order.
func (c *Config) GetFallbackChain(providerName string) []FallbackEntry {
	var chain []FallbackEntry
	for _, fb := range c.LLM.Fallbacks {
		if strings.EqualFold(fb.From, providerName) {
			chain = append(chain, FallbackEntry{
				Provider: fb.To,
				Model:    fb.Model,
			})
		}
	}
	return chain
}
