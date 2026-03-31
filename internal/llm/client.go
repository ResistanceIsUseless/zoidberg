// Package llm provides a multi-provider LLM client with tier-based
// routing, cost tracking, and structured output handling.
package llm

import (
	"context"
	"fmt"
	"sync"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
)

// LLMClient is the interface every provider adapter must implement.
type LLMClient interface {
	// Complete sends a completion request and returns the response.
	Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error)
	// SupportsToolUse reports whether the provider supports function calling.
	SupportsToolUse() bool
	// Name returns the provider name (e.g. "openai", "anthropic").
	Name() string
}

// CompletionRequest is the provider-agnostic request format.
type CompletionRequest struct {
	Model       string    `json:"model"`
	Messages    []Message `json:"messages"`
	MaxTokens   int       `json:"max_tokens"`
	Temperature float64   `json:"temperature"`
	Tools       []ToolDef `json:"tools,omitempty"`
	JSONSchema  *Schema   `json:"json_schema,omitempty"`
}

// CompletionResponse is the provider-agnostic response format.
type CompletionResponse struct {
	Content      string     `json:"content"`
	ToolCalls    []ToolCall `json:"tool_calls,omitempty"`
	Usage        Usage      `json:"usage"`
	Model        string     `json:"model"`
	FinishReason string     `json:"finish_reason"`
}

// Message represents a chat message.
type Message struct {
	Role       string     `json:"role"` // system, user, assistant, tool
	Content    string     `json:"content"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

// ToolDef describes a tool/function available to the LLM.
type ToolDef struct {
	Type     string      `json:"type"` // "function"
	Function FunctionDef `json:"function"`
}

// FunctionDef describes a callable function.
type FunctionDef struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Parameters  Schema `json:"parameters"`
}

// ToolCall represents the LLM's request to invoke a tool.
type ToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"` // "function"
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"` // JSON string
	} `json:"function"`
}

// Schema is a JSON Schema object used for structured output.
type Schema struct {
	Type                 string            `json:"type"`
	Properties           map[string]Schema `json:"properties,omitempty"`
	Required             []string          `json:"required,omitempty"`
	Items                *Schema           `json:"items,omitempty"`
	Description          string            `json:"description,omitempty"`
	Enum                 []string          `json:"enum,omitempty"`
	AdditionalProperties interface{}       `json:"additionalProperties,omitempty"`
}

// Usage tracks token consumption for a single call.
type Usage struct {
	PromptTokens     int     `json:"prompt_tokens"`
	CompletionTokens int     `json:"completion_tokens"`
	TotalTokens      int     `json:"total_tokens"`
	EstimatedCost    float64 `json:"estimated_cost"`
}

// LLMCallRecord captures metadata for a single LLM API call.
// Used by the call hook to persist calls to the database.
type LLMCallRecord struct {
	Tier             string
	Provider         string
	Model            string
	PromptTokens     int
	CompletionTokens int
	Cost             float64
	Purpose          string // e.g. "tool_select", "done_eval", "signal_analysis"
}

// LLMCallHook is a callback invoked after every LLM API call.
// Implementations should be non-blocking (fire-and-forget or async).
type LLMCallHook func(record LLMCallRecord)

// Router manages provider clients and tier-based routing.
type Router struct {
	clients   map[string]LLMClient // provider name -> client
	tiers     map[string]config.TierConfig
	fallbacks map[string]string // provider -> fallback provider
	cfg       *config.Config

	mu       sync.Mutex
	session  CostSession
	callHook LLMCallHook // optional: called after every API call
}

// SetCallHook registers a callback that fires after every LLM API call.
// Used by the agent to persist call records to the database.
func (r *Router) SetCallHook(hook LLMCallHook) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.callHook = hook
}

// CostSession accumulates per-session cost data.
type CostSession struct {
	TotalCost   float64
	TotalTokens int
	CallCount   int
	CostByTier  map[string]float64
}

// NewRouter creates a Router from the loaded config. It initializes
// provider clients lazily — they are created on first use.
func NewRouter(cfg *config.Config) (*Router, error) {
	r := &Router{
		clients:   make(map[string]LLMClient),
		tiers:     cfg.LLM.Tiers,
		fallbacks: make(map[string]string),
		cfg:       cfg,
		session: CostSession{
			CostByTier: make(map[string]float64),
		},
	}

	// Build fallback map.
	for _, fb := range cfg.LLM.Fallbacks {
		r.fallbacks[fb.From] = fb.To
	}

	// Pre-initialize configured providers.
	for name := range cfg.LLM.Providers {
		if _, err := r.getOrCreateClient(name); err != nil {
			return nil, fmt.Errorf("init provider %s: %w", name, err)
		}
	}

	return r, nil
}

// getOrCreateClient returns an existing client or creates one.
// Thread-safe: acquires r.mu before reading/writing the clients map.
func (r *Router) getOrCreateClient(providerName string) (LLMClient, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if c, ok := r.clients[providerName]; ok {
		return c, nil
	}

	provCfg, err := r.cfg.GetProvider(providerName)
	if err != nil {
		return nil, err
	}

	var client LLMClient
	switch providerName {
	case "anthropic":
		client = NewAnthropicClient(provCfg)
	case "claude":
		// Claude Code OAuth — reads credentials from ~/.claude/.credentials.json
		// or macOS Keychain. No API key required in config.
		client = NewClaudeAuthClient(provCfg)
	default:
		// openai, ollama, openrouter, groq, deepseek, lm studio — all OpenAI-compatible
		client = NewOpenAIClient(providerName, provCfg)
	}

	r.clients[providerName] = client
	return client, nil
}

// ClientForTier returns the LLMClient and model for a given tier name.
func (r *Router) ClientForTier(tier string) (LLMClient, string, error) {
	tc, ok := r.tiers[tier]
	if !ok {
		return nil, "", fmt.Errorf("tier %q not configured", tier)
	}

	client, err := r.getOrCreateClient(tc.Provider)
	if err != nil {
		// Try fallback.
		fbProvider := r.fallbacks[tc.Provider]
		if fbProvider == "" {
			return nil, "", fmt.Errorf("provider %q unavailable and no fallback: %w", tc.Provider, err)
		}
		client, err = r.getOrCreateClient(fbProvider)
		if err != nil {
			return nil, "", fmt.Errorf("fallback provider %q also unavailable: %w", fbProvider, err)
		}
	}

	return client, tc.Model, nil
}

// Complete sends a request via the specified tier with full routing and cost tracking.
func (r *Router) Complete(ctx context.Context, tier string, messages []Message) (*CompletionResponse, error) {
	client, model, err := r.ClientForTier(tier)
	if err != nil {
		return nil, err
	}

	tc := r.tiers[tier]
	req := CompletionRequest{
		Model:       model,
		Messages:    messages,
		MaxTokens:   tc.MaxTokens,
		Temperature: tc.Temperature,
	}

	resp, err := client.Complete(ctx, req)
	if err != nil {
		// Try fallback provider if primary fails.
		fbProvider := r.fallbacks[tc.Provider]
		if fbProvider == "" {
			return nil, err
		}
		fbClient, fbErr := r.getOrCreateClient(fbProvider)
		if fbErr != nil {
			return nil, err // return original error
		}
		// Look up the correct model for the fallback provider.
		// Find a tier that uses this fallback provider to get its model name.
		fbModel := r.findModelForProvider(fbProvider)
		if fbModel == "" {
			// Last resort: send the same model name (may work for compatible APIs).
			fbModel = model
		}
		req.Model = fbModel
		resp, err = fbClient.Complete(ctx, req)
		if err != nil {
			return nil, err
		}
	}

	// Track cost and fire call hook.
	r.trackCost(ctx, tier, resp.Model, resp.Usage)

	return resp, nil
}

// Cheap sends a completion via the "cheap" tier.
func (r *Router) Cheap(ctx context.Context, messages []Message) (*CompletionResponse, error) {
	return r.Complete(ctx, "cheap", messages)
}

// Smart sends a completion via the "smart" tier.
func (r *Router) Smart(ctx context.Context, messages []Message) (*CompletionResponse, error) {
	return r.Complete(ctx, "smart", messages)
}

// Parse sends a completion via the "parse" tier.
func (r *Router) Parse(ctx context.Context, messages []Message) (*CompletionResponse, error) {
	return r.Complete(ctx, "parse", messages)
}

// purposeKey is the context key for LLM call purpose tracking.
type purposeKey struct{}

// WithPurpose returns a context with the LLM call purpose set.
// The purpose is propagated to LLMCallRecord when the call completes.
func WithPurpose(ctx context.Context, purpose string) context.Context {
	return context.WithValue(ctx, purposeKey{}, purpose)
}

// purposeFromCtx extracts the purpose from a context, or "" if not set.
func purposeFromCtx(ctx context.Context) string {
	if v, ok := ctx.Value(purposeKey{}).(string); ok {
		return v
	}
	return ""
}

// trackCost accumulates usage data and fires the call hook if registered.
func (r *Router) trackCost(ctx context.Context, tier string, model string, usage Usage) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.session.TotalCost += usage.EstimatedCost
	r.session.TotalTokens += usage.TotalTokens
	r.session.CallCount++
	r.session.CostByTier[tier] += usage.EstimatedCost

	if r.callHook != nil {
		// Resolve provider name from tier config.
		provider := ""
		if tc, ok := r.tiers[tier]; ok {
			provider = tc.Provider
		}

		record := LLMCallRecord{
			Tier:             tier,
			Provider:         provider,
			Model:            model,
			PromptTokens:     usage.PromptTokens,
			CompletionTokens: usage.CompletionTokens,
			Cost:             usage.EstimatedCost,
			Purpose:          purposeFromCtx(ctx),
		}
		r.callHook(record)
	}
}

// GetCostSession returns a snapshot of the accumulated cost data.
func (r *Router) GetCostSession() CostSession {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Return a copy.
	cs := r.session
	cs.CostByTier = make(map[string]float64)
	for k, v := range r.session.CostByTier {
		cs.CostByTier[k] = v
	}
	return cs
}

// findModelForProvider searches configured tiers for one that uses the
// given provider and returns its model name. Returns "" if not found.
func (r *Router) findModelForProvider(provider string) string {
	for _, tc := range r.tiers {
		if tc.Provider == provider {
			return tc.Model
		}
	}
	return ""
}

// estimateCost returns a rough cost estimate based on model name and token counts.
// Rates are approximate and hardcoded for common models. For unknown models,
// returns 0 to avoid misleading cost data — callers should use provider-reported
// costs when available.
func estimateCost(model string, promptTokens, completionTokens int) float64 {
	type rate struct {
		input  float64 // per 1M tokens
		output float64
	}

	rates := map[string]rate{
		// OpenAI
		"gpt-4o-mini": {0.15, 0.60},
		"gpt-4o":      {2.50, 10.0},
		"gpt-4-turbo": {10.0, 30.0},
		// Anthropic — aliases and full IDs
		"claude-opus-4-6":            {5.0, 25.0},
		"claude-sonnet-4-6":          {3.0, 15.0},
		"claude-sonnet-4-5":          {3.0, 15.0},
		"claude-sonnet-4-5-20250929": {3.0, 15.0},
		"claude-haiku-4-5":           {1.0, 5.0},
		"claude-haiku-4-5-20251001":  {1.0, 5.0},
		"claude-sonnet-4-20250514":   {3.0, 15.0},
		"claude-sonnet-4-0":          {3.0, 15.0},
		"claude-opus-4-5":            {5.0, 25.0},
		"claude-opus-4-1":            {15.0, 75.0},
		"claude-opus-4-0":            {15.0, 75.0},
		"claude-3-5-haiku-20241022":  {0.80, 4.0},
		"claude-3-opus-20240229":     {15.0, 75.0},
		// GLM / Z.AI (approximate; GLM-5 is ~3x the others)
		"glm-5":       {3.0, 12.0},
		"glm-4.7":     {1.0, 4.0},
		"glm-4.6":     {1.0, 4.0},
		"glm-4.5":     {1.0, 4.0},
		"glm-4.5-air": {0.30, 1.0},
		// Groq (free tier — approximate usage-based rates)
		"llama-3.3-70b-versatile": {0.59, 0.79},
		"llama-3.1-8b-instant":    {0.05, 0.08},
		"mixtral-8x7b-32768":      {0.24, 0.24},
		"gemma2-9b-it":            {0.20, 0.20},
		// NVIDIA NIM (free tier — rate limit based, costs approximate)
		"meta/llama-3.1-405b-instruct": {0.0, 0.0},
		"meta/llama-3.1-70b-instruct":  {0.0, 0.0},
		// DeepSeek
		"deepseek-chat":     {0.14, 0.28},
		"deepseek-reasoner": {0.55, 2.19},
		// Google Gemini
		"gemini-2.5-flash": {0.15, 0.60},
		"gemini-2.5-pro":   {1.25, 10.0},
		"gemini-2.0-flash": {0.10, 0.40},
		"gemini-1.5-flash": {0.075, 0.30},
		"gemini-1.5-pro":   {1.25, 5.0},
		// Mistral
		"mistral-large-latest":  {2.0, 6.0},
		"mistral-small-latest":  {0.10, 0.30},
		"codestral-latest":      {0.30, 0.90},
		"mistral-medium-latest": {2.7, 8.1},
	}

	r, ok := rates[model]
	if !ok {
		// Unknown model — return 0 to avoid misleading cost data.
		return 0
	}

	return (float64(promptTokens)*r.input + float64(completionTokens)*r.output) / 1_000_000
}

// TierInfo describes a configured tier for display purposes.
type TierInfo struct {
	Tier     string
	Provider string
	Model    string
}

// GetTierInfo returns the provider and model for each configured tier.
// Used by the CLI startup banner to show which models are in use.
func (r *Router) GetTierInfo() []TierInfo {
	var info []TierInfo
	for name, tc := range r.tiers {
		info = append(info, TierInfo{
			Tier:     name,
			Provider: tc.Provider,
			Model:    tc.Model,
		})
	}
	return info
}
