// Package config handles loading, validation, and environment variable
// expansion for zoidberg's YAML configuration.
package config

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the top-level configuration structure.
type Config struct {
	LLM        LLMConfig        `yaml:"llm"`
	Agent      AgentConfig      `yaml:"agent"`
	WebUI      WebUIConfig      `yaml:"webui"`
	Tools      ToolsConfig      `yaml:"tools"`
	Prompts    PromptsConfig    `yaml:"prompts"`
	Channels   ChannelsConfig   `yaml:"channels"`
	RateLimits RateLimitsConfig `yaml:"rate_limits"`
	Budget     BudgetConfig     `yaml:"budget"`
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
}

// TierConfig maps a tier name (cheap/smart/parse) to a provider+model.
type TierConfig struct {
	Provider    string  `yaml:"provider"`
	Model       string  `yaml:"model"`
	MaxTokens   int     `yaml:"max_tokens"`
	Temperature float64 `yaml:"temperature"`
}

// FallbackConfig defines provider fallback chains.
type FallbackConfig struct {
	From string `yaml:"from"`
	To   string `yaml:"to"`
}

// AgentConfig controls the agent loop behavior.
type AgentConfig struct {
	MaxIterations       int    `yaml:"max_iterations"`
	StagnationThreshold int    `yaml:"stagnation_threshold"`
	SmartEvalInterval   int    `yaml:"smart_eval_interval"`
	DefaultMode         string `yaml:"default_mode"`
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

// envVarRegex matches ${VAR_NAME} patterns.
var envVarRegex = regexp.MustCompile(`\$\{([^}]+)\}`)

// Load reads a YAML config file, expands environment variables, and
// validates the result.
func Load(path string) (*Config, error) {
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

	// Detect unresolved ${VAR} in API keys — these indicate missing env vars
	// and would cause silent auth failures at runtime.
	// Skip the "claude" provider — it uses Claude Code OAuth, no API key needed.
	for name, p := range c.LLM.Providers {
		if name == "claude" {
			continue
		}
		if envVarRegex.MatchString(p.APIKey) {
			unresolved := envVarRegex.FindString(p.APIKey)
			return fmt.Errorf("llm.providers.%s.api_key: environment variable %s is not set", name, unresolved)
		}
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
			}
			c.LLM.Providers[name] = p
		}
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

// GetFallbackProvider returns the fallback provider name for a given
// provider, or empty string if none configured.
func (c *Config) GetFallbackProvider(providerName string) string {
	for _, fb := range c.LLM.Fallbacks {
		if strings.EqualFold(fb.From, providerName) {
			return fb.To
		}
	}
	return ""
}
