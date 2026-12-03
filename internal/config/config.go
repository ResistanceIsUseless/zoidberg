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
	Enrichment   EnrichmentConfig   `yaml:"enrichment"`
	WebUI        WebUIConfig        `yaml:"webui"`
	Tools        ToolsConfig        `yaml:"tools"`
	Prompts      PromptsConfig      `yaml:"prompts"`
	Channels     ChannelsConfig     `yaml:"channels"`
	RateLimits   RateLimitsConfig   `yaml:"rate_limits"`
	Budget       BudgetConfig       `yaml:"budget"`
	Intelligence IntelligenceConfig `yaml:"intelligence"`
	SubAgent     SubAgentConfig     `yaml:"subagent"`
	GraphStore   GraphStoreConfig   `yaml:"graph_store"`
	Pipeline     PipelineConfig     `yaml:"pipeline"`
	Solver       SolverConfig       `yaml:"solver"`
}

// SolverConfig controls the Claude Code subprocess launched by solver-mode
// (chat-mode `pentest` and the `zoidberg solve` CLI). Unset → claude
// inherits the operator's shell env unchanged.
type SolverConfig struct {
	Claude SolverClaudeConfig `yaml:"claude"`
}

// SolverClaudeConfig configures the auth endpoint Claude Code subprocess
// uses. Lets a deployment route claude through an Anthropic-compatible
// endpoint (Azure AI Foundry, Bedrock proxy) without mutating the
// operator's shell. When BaseURL is empty, claude hits api.anthropic.com
// using whatever auth (ANTHROPIC_API_KEY or `claude login` OAuth) the
// inherited env provides.
type SolverClaudeConfig struct {
	// BaseURL is exported as ANTHROPIC_BASE_URL to the claude subprocess.
	// Example: "https://my-resource.services.ai.azure.com/anthropic"
	BaseURL string `yaml:"base_url"`

	// APIKeyEnv is the name of an environment variable holding the API
	// key for BaseURL. The value of that env var (NOT the var name) is
	// exported as ANTHROPIC_API_KEY to the subprocess. Indirection
	// keeps secrets out of YAML. Ignored when BaseURL is empty.
	// Example: "FIELDKIT_VALIDATOR_API_KEY"
	APIKeyEnv string `yaml:"api_key_env"`
}

// PipelineConfig controls the stage-driven pipeline execution engine (Phase 2).
type PipelineConfig struct {
	// Enabled activates the pipeline engine. When false, the agent uses the
	// legacy gap-heuristic for tool selection.
	Enabled bool `yaml:"enabled"`
	// SpecPath is the path to the pipeline YAML spec (default: docs/pipeline.yaml).
	SpecPath string `yaml:"spec_path"`
	// ObjectivePath is the path to an objective YAML file (default: objectives/recon.yaml).
	// Set to empty string to use the built-in default objective.
	ObjectivePath string `yaml:"objective_path"`
}

// GraphStoreConfig controls the entity graph backend.
// Default: SQLite (zero-dep, uses existing tables in zoidberg.db).
// Optional: Neo4j (requires Docker or remote instance).
type GraphStoreConfig struct {
	// Backend selects the entity graph storage engine: "sqlite" (default) or "neo4j".
	Backend string `yaml:"backend"`
	// Neo4j connection settings (only used when backend == "neo4j").
	Neo4j Neo4jConfig `yaml:"neo4j"`
}

// Neo4jConfig holds connection parameters for the Neo4j graph database.
type Neo4jConfig struct {
	// URI is the Bolt connection string (e.g. "bolt://localhost:7687").
	URI string `yaml:"uri"`
	// Username for Neo4j authentication.
	Username string `yaml:"username"`
	// Password for Neo4j authentication.
	Password string `yaml:"password"`
	// Database name (empty = default "neo4j" database).
	Database string `yaml:"database"`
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

	// Phase 2b: additional budget dimensions for solver sessions.
	MaxTokensPerSession int    `yaml:"max_tokens_per_session"`
	MaxToolCalls        int    `yaml:"max_tool_calls"`
	MaxWallClock        string `yaml:"max_wall_clock"` // duration string, e.g. "30m"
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

// EnrichmentConfig controls the entity enrichment map (Change 6).
// The enrichment map defines which techniques apply to each entity type.
// The agent uses it to find "under-enriched" entities — entities where
// applicable techniques haven't been run yet.
type EnrichmentConfig struct {
	// Enabled turns on entity-graph-driven enrichment gap analysis.
	Enabled bool `yaml:"enabled"`
	// Map defines the enrichment techniques per entity type.
	// Key: entity type (domain, subdomain, ip, cidr, url, endpoint, parameter, service, secret).
	// Value: ordered list of techniques (order = priority, first = do first).
	Map map[string][]EnrichmentTechnique `yaml:"enrichment_map"`
}

// EnrichmentTechnique defines a single enrichment technique applicable to
// an entity type.
type EnrichmentTechnique struct {
	// Technique is the canonical name (e.g. "port_scan", "web_probe", "crawl").
	Technique string `yaml:"technique"`
	// Tools lists the tool names that can perform this technique, in preference order.
	Tools []string `yaml:"tools"`
	// Description is a human-readable explanation for LLM prompts.
	Description string `yaml:"description"`
	// AIReview controls whether the output of this technique should be
	// reviewed by an LLM. Values: "" or "false" = no review, "cheap" = cheap tier,
	// "smart" = smart tier. Default: "" (no review). Set in Change 7.
	AIReview string `yaml:"ai_review,omitempty"`
	// RequiresEnrichment lists techniques that must complete on this entity
	// before this technique should run. E.g., vuln_scan requires crawl.
	RequiresEnrichment []string `yaml:"requires_enrichment,omitempty"`
}

// TechniqueNames returns just the technique name strings for a given entity type.
func (ec *EnrichmentConfig) TechniqueNames(entityType string) []string {
	techs := ec.Map[entityType]
	names := make([]string, len(techs))
	for i, t := range techs {
		names[i] = t.Technique
	}
	return names
}

// TechniqueMap returns a map of entity_type → []technique_name for use with
// the store's FindEnrichmentGaps query.
func (ec *EnrichmentConfig) TechniqueMap() map[string][]string {
	m := make(map[string][]string, len(ec.Map))
	for entityType, techs := range ec.Map {
		names := make([]string, len(techs))
		for i, t := range techs {
			names[i] = t.Technique
		}
		m[entityType] = names
	}
	return m
}

// GetTechnique looks up a specific technique for an entity type.
func (ec *EnrichmentConfig) GetTechnique(entityType, technique string) *EnrichmentTechnique {
	for i := range ec.Map[entityType] {
		if ec.Map[entityType][i].Technique == technique {
			return &ec.Map[entityType][i]
		}
	}
	return nil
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

// ApplyQuickOverrides adjusts configuration values for quick mode — a targeted
// approach that runs the full pipeline with fewer iterations and signal-driven
// focus. Quick mode uses more powerful models for tool selection to make better
// decisions with limited iteration budget.
func (c *Config) ApplyQuickOverrides() {
	c.Agent.MaxIterations = 20                 // enough for full pipeline pass (was 15)
	c.Agent.StagnationThreshold = 2            // pivot fast on stagnation
	c.Agent.SmartEvalInterval = 4              // check done slightly more often
	c.Budget.MaxCostPerSession = 3.0           // allow smart model for tool_select
	c.Intelligence.SignalPriorityThreshold = 3 // widen from 2 → 3 (fires on medium signals)
	c.SubAgent.PerHostEnabled = false          // no per-host deep dives in quick mode
	c.SubAgent.PerAgentMaxIterations = 5       // shorter investigation budget
	c.Agent.Quick = true                       // propagate to context builder
}

// WebUIConfig controls the embedded web dashboard.
type WebUIConfig struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`

	// JsreconURL is the optional remote jsRecon HTTP API the dashboard's
	// "JS Analysis" tab proxies to. Empty disables the proxy (the tab
	// shows an inline "not connected" notice). Format: "http://host:port".
	JsreconURL string `yaml:"jsrecon_url"`

	// AutotronURL is the legacy YAML key for the same upstream. The
	// "ASM" view used to proxy here too, but is now served from the
	// local SQLite store (see internal/webui/asm.go), so this key only
	// affects the JS Analysis proxy. Kept for backward compatibility:
	// if jsrecon_url is unset and autotron_url is set, the value is
	// migrated and a deprecation warning is logged at load time.
	//
	// Deprecated: use jsrecon_url instead.
	AutotronURL string `yaml:"autotron_url"`

	ScoresDB string `yaml:"scores_db"` // path to LLM-Eval scores.db

	// AllowedOrigins is the WebSocket Origin allowlist. Empty defaults
	// to same-origin only (loopback variants of the listen address).
	// Set to ["*"] to disable the check entirely (NOT recommended —
	// any page in the user's browser could mount a websocket to the
	// dashboard and exfiltrate scan events).
	AllowedOrigins []string `yaml:"allowed_origins"`
}

// ToolsConfig controls tool manifest discovery.
type ToolsConfig struct {
	Dir         string         `yaml:"dir"`
	AutoInstall bool           `yaml:"auto_install"`
	Wordlists   WordlistConfig `yaml:"wordlists"`
}

// WordlistConfig controls wordlist path resolution and available wordlists.
// Tools reference wordlists by category name (e.g. "content", "dns") and the
// runner resolves them to absolute paths using BasePath + the category's default
// or any user-supplied custom lists.
type WordlistConfig struct {
	// BasePath is the root directory containing wordlists (typically a SecLists checkout).
	// Relative paths in categories are resolved against this.
	// Default: /usr/share/seclists (Kali/Parrot), overridden by SECLISTS_PATH env var.
	BasePath string `yaml:"base_path"`

	// BundledDir is the directory containing wordlists bundled with the tool.
	// Paths prefixed with "bundled:" are resolved against this directory.
	// Set automatically by applyDefaults() based on Tools.Dir.
	BundledDir string `yaml:"-"`

	// Categories maps a purpose name to a set of wordlists for that purpose.
	// Built-in categories: content, dns, files, params, vhosts, passwords, api.
	// Users can add custom categories or extend existing ones.
	Categories map[string]WordlistCategory `yaml:"categories"`
}

// WordlistCategory groups wordlists for a specific purpose (e.g. "content discovery").
type WordlistCategory struct {
	// Description is shown to the LLM so it understands when to use this category.
	Description string `yaml:"description"`

	// Default is the relative path (under BasePath) to the default wordlist for this category.
	// Used when the LLM picks the category but doesn't specify a specific list.
	Default string `yaml:"default"`

	// Lists are all available wordlists in this category (including the default).
	// Each entry has a name, relative path, and description for the LLM.
	Lists []WordlistEntry `yaml:"lists"`
}

// WordlistEntry is a single wordlist file available for tool use.
type WordlistEntry struct {
	// Name is a short identifier the LLM can reference (e.g. "common", "raft-large", "api-endpoints").
	Name string `yaml:"name"`
	// Path is relative to BasePath (e.g. "Discovery/Web-Content/common.txt").
	// If it starts with "/" it is treated as an absolute path (for user-supplied custom lists).
	Path string `yaml:"path"`
	// Description helps the LLM choose the right wordlist for the task.
	Description string `yaml:"description"`
}

// PromptsConfig controls prompt template discovery.
type PromptsConfig struct {
	Dir string `yaml:"dir"`
}

// ResolveWordlistPath resolves a wordlist reference to an absolute path.
// Accepts:
//   - A category name (e.g. "content") → resolves to category's default list
//   - A "category:name" pair (e.g. "content:quickhits") → resolves specific list
//   - An absolute path (starts with "/") → returned as-is
//   - A relative path → resolved against BasePath
//
// Returns the absolute path and true if resolution succeeded, or ("", false) if not found.
func (wc *WordlistConfig) ResolveWordlistPath(ref string) (string, bool) {
	if ref == "" {
		return "", false
	}

	// Absolute path — return as-is.
	if filepath.IsAbs(ref) {
		return ref, true
	}

	// Check "category:name" format.
	if parts := strings.SplitN(ref, ":", 2); len(parts) == 2 {
		cat, name := parts[0], parts[1]
		if category, ok := wc.Categories[cat]; ok {
			for _, entry := range category.Lists {
				if entry.Name == name {
					return wc.absPath(entry.Path), true
				}
			}
		}
		return "", false
	}

	// Check if it's a category name → use default.
	if category, ok := wc.Categories[ref]; ok && category.Default != "" {
		return wc.absPath(category.Default), true
	}

	// Search all categories for a list with this name.
	for _, category := range wc.Categories {
		for _, entry := range category.Lists {
			if entry.Name == ref {
				return wc.absPath(entry.Path), true
			}
		}
	}

	// Treat as a relative path under BasePath.
	return wc.absPath(ref), true
}

// absPath resolves a path against BasePath. Absolute paths are returned as-is.
// Paths prefixed with "bundled:" are resolved against BundledDir instead of BasePath.
func (wc *WordlistConfig) absPath(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	if strings.HasPrefix(p, "bundled:") {
		return filepath.Join(wc.BundledDir, strings.TrimPrefix(p, "bundled:"))
	}
	return filepath.Join(wc.BasePath, p)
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
	// LEGACY: retained for backward compatibility. New code uses AnalysisProfiles.
	Profiles map[string]OutputTypeProfile `yaml:"profiles"`

	// AnalysisProfiles — analysis-objective profiles (Change 7.3).
	// Keyed by analytical objective: infrastructure, attack_surface,
	// security_posture, vulnerability, secrets, source_analysis.
	// These only fire when the enrichment technique's ai_review is "smart" or "cheap".
	AnalysisProfiles map[string]AnalysisProfile `yaml:"analysis_profiles"`

	// TokenBudget controls AI review token spend per session (Change 7.6).
	TokenBudget TokenBudgetConfig `yaml:"token_budget"`

	// LLM prompts — all tunable, no prompt text hardcoded in Go.
	Prompts IntelligencePrompts `yaml:"prompts"`
}

// AnalysisProfile defines an analysis-objective intelligence profile (Change 7.3).
// These replace the tool-output-type profiles with profiles organized by
// what kind of insight the LLM should produce.
type AnalysisProfile struct {
	// Guidance is the system-level instruction for the LLM reviewer.
	Guidance string `yaml:"guidance"`
	// Examples are concrete examples of valuable findings.
	Examples []string `yaml:"examples"`
	// Priorities define what findings are most critical.
	Priorities []string `yaml:"priorities"`
}

// TokenBudgetConfig controls AI review token spend per session (Change 7.6).
type TokenBudgetConfig struct {
	// MaxSmartTokens is the maximum smart-tier tokens per session for AI review.
	// When exhausted, falls back to structural parsing only. Default: 50000.
	MaxSmartTokens int `yaml:"max_smart_tokens"`
	// MaxCheapTokens is the maximum cheap-tier tokens per session for AI review.
	// Default: 20000.
	MaxCheapTokens int `yaml:"max_cheap_tokens"`
	// OnBudgetExhausted controls behavior when budget is exceeded.
	// "parse_only" (default): stop AI review, continue structural parsing.
	// "stop": stop the entire session.
	OnBudgetExhausted string `yaml:"on_budget_exhausted"`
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

	// Apply defaults before validation so that zero-valued fields get
	// populated before being checked. Previously validation ran first,
	// which could reject valid configs that rely on defaults.
	cfg.applyDefaults()

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}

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
			"bounty": true, "ctf": true, "pentest": true, "pentest-deep": true,
			"recon": true, "code_review": true,
		}
		if !validModes[c.Agent.DefaultMode] {
			return fmt.Errorf("agent.default_mode: %q is not valid (bounty|ctf|pentest|pentest-deep|recon|code_review)", c.Agent.DefaultMode)
		}
	}

	return nil
}

// ── Default intelligence prompts ───────────────────────────────────────────
// These are used when config.yaml doesn't provide overrides.

const defaultSignalAnalysisSystem = `You are a security signal analyst. Identify significant findings in tool output that automated parsers missed. Be precise and avoid false positives. Return only a JSON array of signals.

IMPORTANT: signal_type MUST be one of these exact values:
subdomain, domain, ip, port, service, endpoint, technology,
vulnerability, secret, misconfiguration, info_disclosure,
infrastructure, config_leak, fingerprint, source_file, dependency, other

Do NOT invent new signal types. Use "misconfiguration" for missing headers, weak cookies, etc.
Use "info_disclosure" for exposed files, data leaks, etc. Use "other" only as a last resort.

Each finding's "value" field must be specific and concrete — include the actual URL, IP:port,
header name, file path, or config key. Do NOT use vague descriptions as values.

CRITICAL: For web-related findings (exposed files, endpoints, admin panels, config leaks, etc.),
the "value" MUST include the full URL with scheme and host — e.g. "https://target.example.com/.git/HEAD",
NOT just ".git/HEAD" or "/.git/HEAD". The raw output contains the target host; use it to build full URLs.`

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
{"signal_type": "<must be from allowed list>", "value": "<specific: full URL like https://host/path, IP:port, header name>",
 "confidence": "high|medium|low", "priority": 1-4, "context": "why this matters"}
Only report genuinely novel signals not already captured by parsers.
Do NOT report the same finding multiple times with different wording.
Web findings MUST use full URLs (https://host/path), not bare paths.`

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
	// Migrate the deprecated webui.autotron_url key onto the canonical
	// jsrecon_url field. Only fires if the new key is empty so an
	// explicit jsrecon_url always wins. Logged once at load time so
	// users notice and update their configs.
	if c.WebUI.JsreconURL == "" && c.WebUI.AutotronURL != "" {
		c.WebUI.JsreconURL = c.WebUI.AutotronURL
		log.Printf("[config] webui.autotron_url is deprecated; rename it to webui.jsrecon_url (using value %q)", c.WebUI.AutotronURL)
	}
	if c.Tools.Dir == "" {
		c.Tools.Dir = "tools"
	}
	// Wordlist defaults.
	if c.Tools.Wordlists.BasePath == "" {
		// Check SECLISTS_PATH env var first, then common install locations.
		if envPath := os.Getenv("SECLISTS_PATH"); envPath != "" {
			c.Tools.Wordlists.BasePath = envPath
		} else {
			c.Tools.Wordlists.BasePath = "/usr/share/seclists"
		}
	}
	if c.Tools.Wordlists.Categories == nil {
		c.Tools.Wordlists.Categories = defaultWordlistCategories()
	}
	// Set BundledDir for resolving "bundled:" prefixed paths in wordlist entries.
	// This points to tools/wordlists/ where custom and community wordlists are stored.
	if c.Tools.Wordlists.BundledDir == "" {
		c.Tools.Wordlists.BundledDir = filepath.Join(c.Tools.Dir, "wordlists")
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

	// Token budget defaults (Change 7.6).
	if c.Intelligence.TokenBudget.MaxSmartTokens == 0 {
		c.Intelligence.TokenBudget.MaxSmartTokens = 50000
	}
	if c.Intelligence.TokenBudget.MaxCheapTokens == 0 {
		c.Intelligence.TokenBudget.MaxCheapTokens = 20000
	}
	if c.Intelligence.TokenBudget.OnBudgetExhausted == "" {
		c.Intelligence.TokenBudget.OnBudgetExhausted = "parse_only"
	}

	// Analysis profiles defaults (Change 7.3).
	if len(c.Intelligence.AnalysisProfiles) == 0 {
		c.Intelligence.AnalysisProfiles = defaultAnalysisProfiles()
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

	// Enrichment map defaults (Change 6).
	// Only populated if the user hasn't provided their own enrichment_map.
	if c.Enrichment.Map == nil {
		c.Enrichment.Map = defaultEnrichmentMap()
	}

	// Graph store defaults — SQLite by default (zero-dep).
	if c.GraphStore.Backend == "" {
		c.GraphStore.Backend = "sqlite"
	}
	// Env overrides for Neo4j let operators wire the bolt endpoint
	// from .env (NEO4J_URI / NEO4J_USERNAME / NEO4J_PASSWORD) without
	// editing YAML. Env wins over file — matches the validator
	// FIELDKIT_VALIDATOR_API_KEY override pattern. Without a password
	// (file or env), handleChain still tries to connect; Neo4j 5
	// refuses unauth'd Bolt, so the chain runs without graph
	// persistence (runner.Graph stays nil) and parsers no-op. That's
	// the same fail-open behaviour as before this block existed.
	if v := os.Getenv("NEO4J_URI"); v != "" {
		c.GraphStore.Neo4j.URI = v
	}
	if v := os.Getenv("NEO4J_USERNAME"); v != "" {
		c.GraphStore.Neo4j.Username = v
	}
	if v := os.Getenv("NEO4J_PASSWORD"); v != "" {
		c.GraphStore.Neo4j.Password = v
	}
	if c.GraphStore.Neo4j.URI == "" {
		c.GraphStore.Neo4j.URI = "bolt://localhost:7687"
	}
	if c.GraphStore.Neo4j.Username == "" {
		c.GraphStore.Neo4j.Username = "neo4j"
	}
	if c.GraphStore.Neo4j.Database == "" {
		c.GraphStore.Neo4j.Database = "neo4j"
	}
}

// defaultAnalysisProfiles returns the built-in analysis-objective profiles
// for AI review of enrichment output (Change 7.3). These are organized by
// what kind of insight the LLM should produce, not by tool output type.
func defaultAnalysisProfiles() map[string]AnalysisProfile {
	return map[string]AnalysisProfile{
		"infrastructure": {
			Guidance: `You are reviewing enrichment data for infrastructure intelligence.
Your job: identify what technology is running, how services connect,
and where the interesting boundaries between systems are.

Focus on PATTERNS ACROSS ENTITIES, not individual data points.
The structural parsers already extracted the individual values —
you're looking for what they can't see: correlations, anomalies,
and architectural insights.

NOTE: A regex-based pattern scanner has already run on the raw output.
It detects: AWS infrastructure (S3 buckets, EC2 hostnames, ARNs, CloudFront,
ELB, RDS, ElastiCache), Firebase configurations, and technology fingerprints
(Drupal, PHP, ASP.NET, Express, Django, Jira, Grafana, Kibana, Elasticsearch).
DO NOT re-report these. Focus on cross-entity correlations and architectural
insights the scanner cannot detect.`,
			Examples: []string{
				"Server header on api.* subdomains is nginx, but admin.* returns Apache — different backend infrastructure, possibly different security controls",
				"Three subdomains CNAME to the same CloudFront distribution but one has a different origin — worth probing the odd one out",
				"Port 8080 on 192.168.1.50 returns a Jenkins header but 443 returns a corporate proxy — Jenkins is behind the proxy, test direct 8080 access",
				"Redirect chain: /app → /auth/saml → external-idp.com → /app/callback — SAML flow, check for relay state manipulation",
				"dev.example.com and staging.example.com resolve to the same IP as prod but return different Server headers — shared hosting with different configs",
				"All subdomains return X-Request-Id headers except payments.* — different infrastructure stack for payment processing",
				"S3 bucket and CloudFront detected by scanner — correlate: if bucket name matches subdomain pattern, test for public listing and upload permissions",
				"Firebase config detected by scanner — check if Firestore rules allow unauthenticated read/write (common misconfiguration)",
			},
			Priorities: []string{
				"Dangling CNAME / subdomain takeover candidate — CRITICAL",
				"Database port exposed without auth evidence — CRITICAL",
				"Management interface (Jenkins, Grafana, phpMyAdmin) accessible — HIGH",
				"Internal/dev/staging environment reachable from outside — HIGH",
				"Different backend behind reverse proxy (path-based routing) — HIGH: may have different auth controls",
				"Known vulnerable service version in banner — HIGH",
				"Cloud resource misconfiguration correlating scanner-detected endpoints with access controls — HIGH",
			},
		},
		"attack_surface": {
			Guidance: `You are a penetration tester reviewing web content discovery results.
This is your most important analysis task. The structural parsers
extracted URLs, endpoints, and parameters. YOUR job is to see what
a human tester would see:

1. CORRELATION: Connect findings across different sources.
   A JS file referencing /api/internal/users + a 403 on /api/internal
   = there's a gated API behind that 403, and the JS tells you the paths.

2. ANOMALIES: Spot the thing that's different.
   If 50 endpoints return 200 but 3 return 500, those 3 are processing
   input differently — potential injection points.

3. ATTACK CHAINS: Think in sequences, not individual findings.
   Open redirect + missing CSP = potential XSS via redirect chain.
   Exposed Swagger + API key in JS = full API access.

4. DEPTH INDICATORS: Identify where to dig deeper.
   A /graphql endpoint with introspection enabled is worth 10x more
   analysis than a static marketing page.

NOTE: A regex-based pattern scanner has already run on the raw output.
It detects exact-format secrets (AWS keys, JWTs, private keys, vendor
tokens, webhook URLs, JDBC strings, etc.) and error messages/stack traces.
DO NOT re-report those. Focus on contextual patterns: secrets in JS config
objects, base64-encoded blobs, API keys constructed via concatenation,
and cross-correlation between secrets and discovered endpoints.

Do NOT list every URL. Focus on the 3-5 most significant patterns
or findings that should change what the agent does next.`,
			Examples: []string{
				"/api/v2/users returns 200, /api/v1/users returns 403 — version downgrade bypasses the new access control. Test v1 endpoints with v2 auth tokens",
				"JavaScript bundle references internal-api.corp.example.com:8443 — not in our subdomain list, add as new entity and probe",
				"Three JS files all import from /static/config.js which contains REACT_APP_API_KEY — extract and test against discovered API endpoints",
				"Crawl found /admin/login returning 200 but /admin/dashboard returning 302→/admin/login — auth exists but the login page is reachable, test for default creds and brute force",
				"GraphQL endpoint at /graphql with introspection enabled — full schema available, enumerate all mutations for auth bypass",
				"File upload at /api/documents accepts POST with multipart — test for unrestricted upload, path traversal in filename, SSRF via URL parameter",
				"Wayback shows /api/debug was accessible 6 months ago, currently 404 — try /api/v1/debug, /debug, /api/debug/ with trailing slash",
				"Response to /search?q=test reflects the parameter in 3 places: title tag, body, and a hidden input — multiple XSS vectors, test each context",
				"Scanner detected AWS key in crawled JS — correlate with discovered S3 bucket or CloudFront endpoint to test actual access scope",
				"Scanner detected JDBC string in error page found during crawl — database host in connection string may be a new target entity",
			},
			Priorities: []string{
				"Source control exposure (.git/HEAD accessible) — CRITICAL: enables full source dump",
				"Environment/config file accessible (.env, web.config) — CRITICAL: likely contains secrets",
				"GraphQL with introspection + no auth — CRITICAL: full API surface exposed",
				"Internal hostname/IP discovered in client-side code — HIGH: new attack surface",
				"API version downgrade possible — HIGH: older versions may lack security controls",
				"File upload endpoint — HIGH: test for RCE, path traversal",
				"Admin panel login page accessible — HIGH: test default creds, brute force",
				"Reflected parameter in multiple response contexts — HIGH: likely XSS",
				"Scanner-detected secrets correlating with discovered API endpoints — HIGH: immediate exploitation path",
			},
		},
		"security_posture": {
			Guidance: `Analyze HTTP response data for defensive configuration gaps.
These aren't exploitable on their own, but they indicate where
security controls are weak and testing is more likely to succeed.
Focus on findings that CHANGE TESTING STRATEGY, not checkbox items.`,
			Examples: []string{
				"CORS Access-Control-Allow-Origin: * on /api/* endpoints — cross-origin requests accepted, test for auth token theft via malicious page",
				"No rate limiting on /auth/login — brute force is viable",
				"Session cookie missing SameSite attribute — CSRF may be possible",
				"CSP header absent on pages with user input — XSS payloads won't be blocked",
				"HSTS missing on login subdomain — SSL stripping possible on the auth flow",
				"Verbose error pages with stack traces — framework version and code paths exposed",
				"Different TLS configurations across subdomains — oldest config is the weakest link",
			},
			Priorities: []string{
				"Debug/verbose error mode enabled — HIGH",
				"CORS wildcard on authenticated API — HIGH",
				"No rate limiting on auth endpoint — HIGH",
				"Missing CSP on input-accepting pages — MEDIUM (enables XSS)",
				"Missing HSTS on auth pages — MEDIUM",
			},
		},
		"vulnerability": {
			Guidance: `Assess vulnerability scan results for real-world impact.
Scanner output contains false positives and duplicate findings.
Your job: determine what's actually exploitable, what chains
together, and what the realistic impact is.

NOTE: A regex-based pattern scanner has already run on the raw output.
It detects serialization markers (Java BinaryFormatter, PHP serialize,
.NET BinaryFormatter, gzipped serialized objects) and error messages
(SQL errors, stack traces, PHP errors). DO NOT re-report exact matches.
Instead focus on: (1) exploitability assessment using full context,
(2) vulnerability chaining with other findings (e.g., deserialization
marker + unserialize endpoint = confirmed RCE path), (3) false positive
filtering, (4) blast radius estimation.

For each significant finding, consider:
- Is this confirmed or theoretical?
- What is the blast radius? (one endpoint vs. systemic)
- Does it chain with other findings to increase impact?
- What would you need to prove exploitability?`,
			Examples: []string{
				"Nuclei found CVE-2024-XXXX on /api — confirmed by response pattern. Same service version on 3 other endpoints means systemic, not isolated",
				"Dalfox reports reflected XSS on /search?q= but the response has CSP with script-src 'self' — XSS is real but CSP blocks execution, need CSP bypass or alternative context",
				"SQL injection on /products?id= confirmed by time-based detection — combine with the DB port (3306) being open to assess whether direct DB access is also possible",
				"SSRF via /proxy?url= parameter — test against cloud metadata (169.254.169.254), internal services found during port scan",
				"Auth bypass on /api/v1/* (from version downgrade finding) — test whether v1 auth tokens work on v2 endpoints too",
				"Scanner detected Java serialization markers in response — if nuclei also found a deserialization endpoint, this confirms the attack vector is live",
				"Scanner detected SQL error in vuln scan output — correlate with the specific parameter that triggered it for confirmed injection point",
			},
			Priorities: []string{
				"Confirmed RCE — CRITICAL",
				"Auth bypass confirmed — CRITICAL",
				"SSRF with demonstrated internal access — CRITICAL",
				"SQL injection confirmed — HIGH",
				"Stored XSS — HIGH",
				"Vulnerability chain (two mediums = one high) — assess combined impact",
				"Deserialization vulnerability with scanner-confirmed serialization format — HIGH",
			},
		},
		"secrets": {
			Guidance: `Assess discovered secrets for real impact. Most exposed keys are
either rotated, scoped to dev environments, or placeholder values.
Your job: determine which ones are likely live and dangerous.

NOTE: A regex-based pattern scanner has already run on the raw output.
It detects: AWS keys (AKIA/ASIA), GitHub/GitLab tokens, Stripe keys,
Google API keys/OAuth tokens, Slack tokens/webhooks, Discord/Zapier/Teams
webhooks, JWTs, private keys (RSA/EC/DSA/PGP/OpenSSH), JDBC connection
strings, URL-embedded credentials, 700+ vendor-specific API key formats,
credential environment variable assignments, and generic secret patterns.
These are already captured as signals — DO NOT re-report exact matches.

Instead focus on:
1. VALIDATION: Are the scanner-detected secrets live or placeholder?
   (Check entropy, surrounding context, variable names like "example" or "test")
2. CORRELATION: Match secrets to discovered services
   (AWS key + S3 bucket found in infrastructure = test access)
3. OBFUSCATED SECRETS: Keys split across variables, base64-encoded config
   objects, string concatenation patterns the scanner cannot match
4. SCOPE ASSESSMENT: What is the blast radius if this key is live?`,
			Examples: []string{
				"AWS access key in main.js matches AKIA format with high entropy — likely real. Correlate with the CloudFront CNAME on cdn.example.com to test S3 bucket access",
				"JWT_SECRET in .env.bak from wayback archive — may be rotated, but test against current JWT tokens on /api endpoints",
				"Google Maps API key in page source — low impact, likely restricted to specific referrers. Don't waste time validating",
				"Internal API base URL in config.js: https://internal-api.corp:8443 — not a secret per se, but a new target entity. Add to entity graph and probe",
				"Three different API keys found across two JS files — test each against the /api/v1 endpoints discovered during crawl",
				"Scanner detected Slack webhook URL — check if the channel name in the URL reveals internal team structure; test if webhook accepts arbitrary payloads",
				"Multiple vendor API keys detected by scanner (Stripe, Twilio, SendGrid) — prioritize Stripe (financial) over SendGrid (email) for validation",
				"Base64-encoded JSON blob in a data attribute decodes to {apiKey, secret} — scanner cannot catch encoded secrets, extract and test",
				"Config object: window.ENV = {API_URL, KEY: prefix + suffix} — scanner cannot match concatenated keys, reconstruct and validate",
			},
			Priorities: []string{
				"Cloud provider credentials (AWS/GCP/Azure) — CRITICAL: test immediately",
				"Database connection strings — CRITICAL",
				"JWT signing secrets — CRITICAL: enables token forgery",
				"Admin/service account tokens — HIGH",
				"Third-party SaaS API keys — MEDIUM (depends on service)",
				"Internal hostnames/IPs (not a secret, but a new attack vector) — HIGH",
				"Obfuscated/encoded secrets not caught by pattern scanner — HIGH: unique LLM contribution",
				"Scanner-detected secrets correlated with discovered services — HIGH: actionable validation targets",
			},
		},
		"source_analysis": {
			Guidance: `Assess source code findings for exploitability in the deployed app.
Static analysis tools produce many findings — focus on what's
reachable and exploitable given what we know about the running services.

NOTE: A regex-based pattern scanner has already run on the raw output.
It detects: all major secret formats (AWS, GitHub, Stripe, Google, Slack,
JWTs, private keys, JDBC strings, webhook URLs, 700+ vendor API keys),
dangerous function calls (eval, exec, system, popen, unserialize, assert),
serialization markers (Java/.NET/PHP), and error messages. DO NOT re-report
exact matches. Focus on: (1) whether source-found secrets are reachable from
discovered endpoints, (2) business logic flaws the scanner cannot detect,
(3) exploitability assessment given the deployed architecture.`,
			Examples: []string{
				"Hardcoded DB password in config.py — cross-reference with the exposed MySQL on port 3306 found in port scan",
				"SQL injection in /api/search handler (semgrep) — we found /api/search in the crawl, test it live",
				"Vulnerable dependency: lodash < 4.17.21 in package.json — check if the prototype pollution is reachable from any discovered endpoint",
				"Debug flag set to true in settings.py — explains the verbose error pages we saw during web probing",
				"Scanner detected dangerous function (eval) — trace the code path: is user input reaching it? If endpoint /api/template was found in crawl, it may be the entry point",
				"Scanner detected PHP serialization markers — correlate with the unserialize() calls also detected; if the endpoint accepts user-controlled data, it is a deserialization RCE",
				"Multiple secrets found by scanner in same file — assess if this is a config template (placeholder values) or deployed config (real credentials)",
			},
			Priorities: []string{
				"Hardcoded production secrets in current code — CRITICAL",
				"CVE with public exploit in dependency — HIGH (if reachable)",
				"RCE-class code pattern — HIGH (if endpoint is accessible)",
				"Scanner-detected dangerous functions reachable from discovered endpoints — HIGH",
				"Deserialization vulnerability with user-controlled input — CRITICAL",
			},
		},
	}
}

// defaultWordlistCategories returns the built-in wordlist categories with
// SecLists-relative paths and bundled community/custom wordlists. Paths prefixed
// with "bundled:" are resolved against Tools.Dir/wordlists/ instead of BasePath.
// Users can override or extend these in config.yaml.
func defaultWordlistCategories() map[string]WordlistCategory {
	return map[string]WordlistCategory{
		"content": {
			Description: "Web content discovery — directories, paths, and common files",
			Default:     "Discovery/Web-Content/common.txt",
			Lists: []WordlistEntry{
				{Name: "common", Path: "Discovery/Web-Content/common.txt", Description: "~4700 common paths — fast, good default for initial content discovery"},
				{Name: "raft-medium-dirs", Path: "Discovery/Web-Content/raft-medium-directories.txt", Description: "~30k directories — good balance of coverage and speed"},
				{Name: "directory-medium", Path: "Discovery/Web-Content/directory-list-2.3-medium.txt", Description: "~220k paths — thorough directory brute-force (slow)"},
				{Name: "directory-large", Path: "Discovery/Web-Content/directory-list-2.3-big.txt", Description: "~1.2M paths — exhaustive discovery, very slow"},
				{Name: "quickhits", Path: "Discovery/Web-Content/quickhits.txt", Description: "~2500 high-value paths (admin panels, config files, backups)"},
				{Name: "api-endpoints", Path: "Discovery/Web-Content/api/api-endpoints.txt", Description: "Common REST API paths (/api/v1/users, /graphql, etc.)"},
				{Name: "combined-words", Path: "Discovery/Web-Content/combined_words.txt", Description: "Combined wordlist — large general-purpose web content"},
				// Bundled community + custom wordlists
				{Name: "custom-paths", Path: "bundled:defaultPaths.txt", Description: "~2640 comprehensive web content paths — admin panels, SAP/WebSphere/WebLogic, config files, framework paths, debug endpoints, CMS admin"},
				{Name: "custom-interesting", Path: "bundled:newInteresting.txt", Description: "11 high-value focused paths — owncloud, Confluence, CFIDE, VPN traversals. Use alongside other lists for quick wins"},
				{Name: "assetnote-dirs", Path: "bundled:assetnote-httparchive-dirs.txt", Description: "~700k real directory paths from HTTP Archive (Assetnote, monthly refresh). Thorough but slow"},
				{Name: "fuzz-dangerous", Path: "bundled:boom-fuzz.txt", Description: "~5400 potentially dangerous/sensitive file paths (Bo0oM) — backup files, config files, traversals, misconfigurations"},
			},
		},
		"files": {
			Description: "File discovery — specific file names with extensions",
			Default:     "Discovery/Web-Content/raft-medium-files.txt",
			Lists: []WordlistEntry{
				{Name: "raft-medium-files", Path: "Discovery/Web-Content/raft-medium-files.txt", Description: "~17k common file names (index, config, readme, etc.)"},
				{Name: "raft-large-files", Path: "Discovery/Web-Content/raft-large-files.txt", Description: "~57k file names — thorough file discovery"},
				{Name: "backup-files", Path: "Discovery/Web-Content/CommonBackdoors-PHP.fuzz.txt", Description: "PHP backdoor/backup file patterns"},
			},
		},
		"dns": {
			Description: "DNS subdomain brute-force wordlists — tiered from fast (5k) to exhaustive (10M)",
			Default:     "Discovery/DNS/subdomains-top1million-5000.txt",
			Lists: []WordlistEntry{
				// SecLists — classic community defaults
				{Name: "subdomains-5k", Path: "Discovery/DNS/subdomains-top1million-5000.txt", Description: "Top 5000 subdomain names — fast, good default"},
				{Name: "subdomains-20k", Path: "Discovery/DNS/subdomains-top1million-20000.txt", Description: "Top 20k subdomain names — moderate coverage"},
				{Name: "subdomains-110k", Path: "Discovery/DNS/subdomains-top1million-110000.txt", Description: "Top 110k subdomain names — thorough (slow)"},
				{Name: "bitquark-top100k", Path: "Discovery/DNS/bitquark-subdomains-top100000.txt", Description: "Bitquark's top 100k — alternative large subdomain list"},
				{Name: "dns-jhaddix", Path: "Discovery/DNS/dns-Jhaddix.txt", Description: "Jason Haddix all.txt — comprehensive bug bounty subdomain list (~2M)"},
				// Bundled community wordlists — SSL cert and HTTP Archive derived
				{Name: "n0kovo-200k", Path: "bundled:n0kovo-subdomains-small.txt", Description: "200k subdomains from SSL certs across entire IPv4 space (n0kovo). Fast, high hit-rate — real subdomains that actually exist"},
				{Name: "n0kovo-500k", Path: "bundled:n0kovo-subdomains-medium.txt", Description: "500k subdomains from SSL certs (n0kovo medium). Good balance of speed and coverage for standard recon"},
				{Name: "assetnote-best-dns", Path: "bundled:assetnote-best-dns.txt", Description: "~9.5M subdomains (Assetnote best-dns). Exhaustive — BigQuery-derived from real-world data. Use for thorough DNS brute-force only"},
			},
		},
		"params": {
			Description: "Parameter discovery — query parameters and POST body parameter names",
			Default:     "Discovery/Web-Content/burp-parameter-names.txt",
			Lists: []WordlistEntry{
				{Name: "burp-params", Path: "Discovery/Web-Content/burp-parameter-names.txt", Description: "~6k common parameter names from Burp Suite traffic analysis"},
				{Name: "arjun-params", Path: "Discovery/Web-Content/burp-parameter-names.txt", Description: "Parameter names for hidden parameter discovery"},
			},
		},
		"vhosts": {
			Description: "Virtual host discovery — subdomain names used as Host headers",
			Default:     "Discovery/DNS/subdomains-top1million-5000.txt",
			Lists: []WordlistEntry{
				{Name: "subdomains-5k", Path: "Discovery/DNS/subdomains-top1million-5000.txt", Description: "Top 5000 subdomain names — default for vhost brute-force"},
				{Name: "subdomains-20k", Path: "Discovery/DNS/subdomains-top1million-20000.txt", Description: "Top 20k for thorough vhost discovery"},
			},
		},
		"passwords": {
			Description: "Password lists for authentication brute-force and credential testing",
			Default:     "Passwords/Common-Credentials/10-million-password-list-top-1000.txt",
			Lists: []WordlistEntry{
				{Name: "top-1000", Path: "Passwords/Common-Credentials/10-million-password-list-top-1000.txt", Description: "Top 1000 most common passwords"},
				{Name: "top-10000", Path: "Passwords/Common-Credentials/10-million-password-list-top-10000.txt", Description: "Top 10k passwords — good balance"},
				{Name: "rockyou-50k", Path: "Passwords/Common-Credentials/10-million-password-list-top-100000.txt", Description: "Top 100k passwords from RockYou breach"},
				{Name: "default-creds", Path: "Passwords/Default-Credentials/default-passwords.csv", Description: "Default credentials for common services/devices"},
			},
		},
		"api": {
			Description: "API-specific wordlists for REST/GraphQL/SOAP endpoint discovery",
			Default:     "Discovery/Web-Content/api/api-endpoints.txt",
			Lists: []WordlistEntry{
				{Name: "api-endpoints", Path: "Discovery/Web-Content/api/api-endpoints.txt", Description: "Common REST API endpoint paths"},
				{Name: "graphql", Path: "Discovery/Web-Content/graphql.txt", Description: "GraphQL introspection and common query paths"},
				// Bundled community + custom wordlists
				{Name: "custom-api", Path: "bundled:api.txt", Description: "~793 curated API paths — Spring Boot actuators, K8s API, Swagger/OpenAPI, GraphQL v1-v4, REST CRUD, health/metrics/status endpoints"},
				{Name: "assetnote-api-routes", Path: "bundled:assetnote-api-routes.txt", Description: "~365k real API routes from HTTP Archive (Assetnote, monthly refresh). Thorough API endpoint brute-force"},
			},
		},
	}
}

// defaultEnrichmentMap returns the built-in enrichment techniques per entity
// type. Derived from the 12-phase security pipeline. Order within each type
// defines priority: earlier techniques run first.
func defaultEnrichmentMap() map[string][]EnrichmentTechnique {
	return map[string][]EnrichmentTechnique{
		"domain": {
			{Technique: "whois", Tools: []string{"whoxyrm"}, Description: "WHOIS intelligence, registrar, org data", AIReview: "smart"},
			{Technique: "cert_graph", Tools: []string{"certgraph"}, Description: "Certificate transparency graph traversal"},
			{Technique: "passive_enum", Tools: []string{"subscope", "subfinder", "amass", "assetfinder", "chaos"}, Description: "Passive subdomain enumeration from third-party sources"},
			{Technique: "dns_brute", Tools: []string{"subscope", "shuffledns", "puredns"}, Description: "DNS brute force with wordlists and permutations"},
			{Technique: "asn_map", Tools: []string{"asnmap"}, Description: "ASN/CIDR mapping for the domain"},
			{Technique: "archive_enum", Tools: []string{"gau", "waybackurls"}, Description: "Historical subdomain discovery from web archives"},
			{Technique: "repo_scan", Tools: []string{"trufflehog", "gitleaks", "gitgraber"}, Description: "Scan GitHub/GitLab org for secrets", AIReview: "smart"},
			{Technique: "google_dork", Tools: []string{"manual"}, Description: "Google dork for exposed resources"},
		},
		"subdomain": {
			{Technique: "dns_resolve", Tools: []string{"dnsx"}, Description: "DNS resolution — A, AAAA, CNAME, TXT records"},
			{Technique: "port_scan", Tools: []string{"nmap", "naabu"}, Description: "Port scan with service detection"},
			{Technique: "web_probe", Tools: []string{"httpx"}, Description: "HTTP probing — status, title, tech, headers", AIReview: "smart"},
			{Technique: "screenshot", Tools: []string{"gowitness", "webscreenshot"}, Description: "Visual screenshot for manual triage"},
			{Technique: "cdn_check", Tools: []string{"cdncheck"}, Description: "CDN/WAF detection — filter for direct targets"},
			{Technique: "tech_fingerprint", Tools: []string{"webanalyze"}, Description: "Technology stack identification", AIReview: "cheap"},
			{Technique: "postleaks", Tools: []string{"postleaks"}, Description: "Postman workspace leak check", AIReview: "smart"},
			{Technique: "wayback", Tools: []string{"waybackurls", "gau"}, Description: "Historical URL discovery"},
			{Technique: "google_dork", Tools: []string{"manual"}, Description: "Google dork for this specific subdomain"},
		},
		"ip": {
			{Technique: "port_scan", Tools: []string{"nmap", "naabu", "zmap"}, Description: "Port scan with service detection"},
			{Technique: "reverse_dns", Tools: []string{"hakrevdns"}, Description: "Reverse DNS to find other domains on this IP"},
			{Technique: "ipv6_scan", Tools: []string{"nmap"}, Description: "IPv6 scan if applicable"},
		},
		"cidr": {
			{Technique: "host_discovery", Tools: []string{"nmap", "zmap"}, Description: "Discover live hosts in the CIDR range"},
			{Technique: "reverse_dns", Tools: []string{"hakrevdns", "prips"}, Description: "Reverse DNS sweep of the range"},
		},
		"url": {
			{Technique: "crawl", Tools: []string{"webscope", "katana", "gospider"}, Description: "Deep crawling for endpoints, forms, JS files", AIReview: "smart"},
			{Technique: "js_analysis", Tools: []string{"webscope", "subjs"}, Description: "JavaScript static analysis for secrets and endpoints", AIReview: "smart"},
			{Technique: "vuln_scan", Tools: []string{"nuclei"}, Description: "Vulnerability scanning with template matching", RequiresEnrichment: []string{"crawl"}, AIReview: "cheap"},
			{Technique: "xss_test", Tools: []string{"kxss", "dalfox"}, Description: "XSS reflection and injection testing", RequiresEnrichment: []string{"crawl"}, AIReview: "smart"},
			{Technique: "leak_check", Tools: []string{"nuclei", "gf"}, Description: "Token/secret exposure checks", AIReview: "smart"},
			{Technique: "param_mining", Tools: []string{"arjun", "paramspider"}, Description: "Hidden parameter discovery"},
		},
		"endpoint": {
			{Technique: "vuln_scan", Tools: []string{"nuclei"}, Description: "Vulnerability scanning", AIReview: "cheap"},
			{Technique: "fuzz", Tools: []string{"ffuf", "gobuster"}, Description: "Directory/file fuzzing", AIReview: "smart"},
			{Technique: "xss_test", Tools: []string{"dalfox"}, Description: "XSS testing on endpoints with parameters", AIReview: "smart"},
			{Technique: "sqli_test", Tools: []string{"sqlmap", "gf"}, Description: "SQL injection testing (requires auth context)", AIReview: "smart"},
			{Technique: "ssrf_test", Tools: []string{"proxyhawk"}, Description: "SSRF detection via proxy validation", AIReview: "smart"},
		},
		"parameter": {
			{Technique: "reflection_check", Tools: []string{"kxss"}, Description: "Check if parameter value is reflected in response"},
			{Technique: "type_fuzz", Tools: []string{"dalfox", "qsreplace"}, Description: "Fuzz with type-specific payloads", AIReview: "smart"},
		},
		"service": {
			{Technique: "version_check", Tools: []string{"nuclei", "nmap"}, Description: "Check service version against CVE databases", AIReview: "cheap"},
			{Technique: "default_creds", Tools: []string{"nuclei"}, Description: "Test for default credentials", AIReview: "cheap"},
			{Technique: "dast", Tools: []string{"dastardly", "zap"}, Description: "Full DAST scan for web services", AIReview: "smart"},
			{Technique: "auth_test", Tools: []string{"authz0"}, Description: "Authorization testing (requires credential setup)", AIReview: "smart"},
		},
		"secret": {
			{Technique: "validate", Tools: []string{"manual", "trufflehog"}, Description: "Verify the secret is live/usable", AIReview: "smart"},
			{Technique: "impact_assess", Tools: []string{"manual"}, Description: "Determine access scope of the credential", AIReview: "smart"},
		},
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
