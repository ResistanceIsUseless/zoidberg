// Package llm provides a multi-provider LLM client with tier-based
// routing, cost tracking, and structured output handling.
package llm

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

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
	LatencyMs        int64  // wall-clock latency of the API call
	FallbackProvider string // non-empty if a fallback provider was used
	PromptHash       string // SHA-256 hash of the concatenated prompt messages
	ResponseText     string // first 2000 chars of response for debugging
}

// LLMCallHook is a callback invoked after every LLM API call.
// Implementations should be non-blocking (fire-and-forget or async).
type LLMCallHook func(record LLMCallRecord)

// Router manages provider clients and tier-based routing.
type Router struct {
	clients   map[string]LLMClient // provider name -> client
	tiers     map[string]config.TierConfig
	fallbacks map[string][]config.FallbackEntry // provider -> ordered fallback chain
	cfg       *config.Config

	mu                sync.Mutex
	session           CostSession
	callHook          LLMCallHook          // optional: called after every API call
	disabledProviders map[string]time.Time // provider -> time disabled (auth failures)
	authWarned        map[string]bool      // provider -> already warned user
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
		clients:           make(map[string]LLMClient),
		tiers:             cfg.LLM.Tiers,
		fallbacks:         make(map[string][]config.FallbackEntry),
		cfg:               cfg,
		disabledProviders: make(map[string]time.Time),
		authWarned:        make(map[string]bool),
		session: CostSession{
			CostByTier: make(map[string]float64),
		},
	}

	// Build fallback chains — multiple entries for the same From are ordered.
	for _, fb := range cfg.LLM.Fallbacks {
		r.fallbacks[fb.From] = append(r.fallbacks[fb.From], config.FallbackEntry{
			Provider: fb.To,
			Model:    fb.Model,
		})
	}

	// Pre-initialize configured providers.
	for name := range cfg.LLM.Providers {
		if _, err := r.getOrCreateClient(name); err != nil {
			return nil, fmt.Errorf("init provider %s: %w", name, err)
		}
	}

	return r, nil
}

// isAuthError returns true if the error indicates an authentication/authorization
// failure that won't resolve by retrying (expired token, invalid key, etc.).
func isAuthError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "status 401") ||
		strings.Contains(msg, "authentication_error") ||
		strings.Contains(msg, "token has expired") ||
		strings.Contains(msg, "invalid_api_key") ||
		strings.Contains(msg, "Unauthorized")
}

// isProviderDisabled checks if a provider has been temporarily disabled due to
// auth errors. Providers auto-re-enable after 5 minutes so the user can refresh
// credentials without restarting.
func (r *Router) isProviderDisabled(provider string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	disabledAt, ok := r.disabledProviders[provider]
	if !ok {
		return false
	}

	// Re-enable after 5 minutes — gives the user time to refresh.
	if time.Since(disabledAt) > 5*time.Minute {
		delete(r.disabledProviders, provider)
		delete(r.authWarned, provider)
		log.Printf("[llm] Re-enabling provider %q (5-minute cooldown expired, will retry)", provider)
		return false
	}

	return true
}

// disableProvider marks a provider as temporarily disabled due to auth failure.
// Logs a user-facing instruction once per disable cycle.
func (r *Router) disableProvider(provider string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.disabledProviders[provider] = time.Now()

	if !r.authWarned[provider] {
		r.authWarned[provider] = true
		if provider == "claude" {
			log.Printf("[llm] *** Provider %q disabled — OAuth token expired. Run `claude /login` in another terminal to refresh, then wait ~5 minutes for auto-retry. Falling back to other providers. ***", provider)
		} else {
			log.Printf("[llm] *** Provider %q disabled — authentication failed: %v. Check your API key in .env and restart. Falling back to other providers. ***", provider, err)
		}
	}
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
// Tries the primary provider first, then walks the fallback chain.
// Skips providers that are temporarily disabled due to auth failures.
func (r *Router) ClientForTier(tier string) (LLMClient, string, error) {
	tc, ok := r.tiers[tier]
	if !ok {
		return nil, "", fmt.Errorf("tier %q not configured", tier)
	}

	// Skip primary if disabled (auth failure).
	if !r.isProviderDisabled(tc.Provider) {
		client, err := r.getOrCreateClient(tc.Provider)
		if err == nil {
			return client, tc.Model, nil
		}
	}

	// Primary unavailable or disabled — walk fallback chain.
	chain := r.fallbacks[tc.Provider]
	if len(chain) == 0 {
		return nil, "", fmt.Errorf("provider %q unavailable and no fallback", tc.Provider)
	}

	for _, fb := range chain {
		fbClient, fbErr := r.getOrCreateClient(fb.Provider)
		if fbErr != nil {
			continue // try next in chain
		}
		fbModel := fb.Model
		if fbModel == "" {
			fbModel = r.findModelForProvider(fb.Provider)
		}
		if fbModel == "" {
			fbModel = tc.Model // last resort: same model name
		}
		return fbClient, fbModel, nil
	}

	return nil, "", fmt.Errorf("provider %q and all %d fallbacks unavailable", tc.Provider, len(chain))
}

// Complete sends a request via the specified tier with full routing and cost tracking.
// On API failure, walks the provider's fallback chain until one succeeds or all fail.
// Auth errors (expired tokens, invalid keys) disable the provider for 5 minutes to
// avoid repeated failures — the user is instructed to refresh credentials.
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

	promptHash := hashMessages(messages)
	start := time.Now()
	resp, err := client.Complete(ctx, req)
	latency := time.Since(start).Milliseconds()
	if err == nil {
		r.trackCost(ctx, tier, trackInfo{
			Usage:        resp.Usage,
			Model:        resp.Model,
			LatencyMs:    latency,
			ResponseText: truncateResponse(resp.Content),
			PromptHash:   promptHash,
		})
		return resp, nil
	}

	// Primary failed — check if it's an auth error.
	primaryErr := err
	providerName := client.Name()
	if isAuthError(primaryErr) {
		r.disableProvider(providerName, primaryErr)
	}

	chain := r.fallbacks[tc.Provider]
	if len(chain) == 0 {
		return nil, primaryErr
	}

	log.Printf("[llm] Primary provider %q failed for tier %q: %v — trying %d fallbacks", tc.Provider, tier, primaryErr, len(chain))

	for i, fb := range chain {
		if r.isProviderDisabled(fb.Provider) {
			continue // skip disabled fallback providers
		}
		fbClient, fbErr := r.getOrCreateClient(fb.Provider)
		if fbErr != nil {
			log.Printf("[llm] Fallback %d/%d (%s) init failed: %v", i+1, len(chain), fb.Provider, fbErr)
			continue // can't init this provider, try next
		}
		fbModel := fb.Model
		if fbModel == "" {
			fbModel = r.findModelForProvider(fb.Provider)
		}
		if fbModel == "" {
			fbModel = model // last resort
		}
		log.Printf("[llm] Trying fallback %d/%d: %s (model: %s)", i+1, len(chain), fb.Provider, fbModel)
		req.Model = fbModel
		start = time.Now()
		resp, err = fbClient.Complete(ctx, req)
		latency = time.Since(start).Milliseconds()
		if err == nil {
			log.Printf("[llm] Fallback succeeded: %s/%s", fb.Provider, fbModel)
			r.trackCost(ctx, tier, trackInfo{
				Usage:            resp.Usage,
				Model:            resp.Model,
				LatencyMs:        latency,
				FallbackProvider: fb.Provider,
				ResponseText:     truncateResponse(resp.Content),
				PromptHash:       promptHash,
			})
			return resp, nil
		}
		if isAuthError(err) {
			r.disableProvider(fb.Provider, err)
		}
		log.Printf("[llm] Fallback %d/%d (%s) failed: %v", i+1, len(chain), fb.Provider, err)
		// This fallback also failed, continue to next.
	}

	// All fallbacks exhausted.
	return nil, fmt.Errorf("all providers failed for tier %q (primary: %w)", tier, primaryErr)
}

// CompleteRaw sends a pre-built CompletionRequest via the specified tier,
// walking the fallback chain on failure. Unlike Complete(), the caller
// controls the full request (including Tools, JSONSchema, etc.).
// Returns the response and the LLMClient that succeeded (for caller introspection).
func (r *Router) CompleteRaw(ctx context.Context, tier string, req CompletionRequest) (*CompletionResponse, LLMClient, error) {
	client, model, err := r.ClientForTier(tier)
	if err != nil {
		return nil, nil, err
	}

	tc := r.tiers[tier]
	req.Model = model

	promptHash := hashRequest(req)
	start := time.Now()
	resp, err := client.Complete(ctx, req)
	latency := time.Since(start).Milliseconds()
	if err == nil {
		r.trackCost(ctx, tier, trackInfo{
			Usage:        resp.Usage,
			Model:        resp.Model,
			LatencyMs:    latency,
			ResponseText: truncateResponse(resp.Content),
			PromptHash:   promptHash,
		})
		return resp, client, nil
	}

	// Primary failed — check for auth error and disable.
	primaryErr := err
	providerName := client.Name()
	if isAuthError(primaryErr) {
		r.disableProvider(providerName, primaryErr)
	}

	chain := r.fallbacks[tc.Provider]
	if len(chain) > 0 {
		log.Printf("[llm] Primary provider %q failed for tier %q (raw): %v — trying %d fallbacks", tc.Provider, tier, primaryErr, len(chain))
	}
	for i, fb := range chain {
		if r.isProviderDisabled(fb.Provider) {
			continue
		}
		fbClient, fbErr := r.getOrCreateClient(fb.Provider)
		if fbErr != nil {
			log.Printf("[llm] Fallback %d/%d (%s) init failed: %v", i+1, len(chain), fb.Provider, fbErr)
			continue
		}
		fbModel := fb.Model
		if fbModel == "" {
			fbModel = r.findModelForProvider(fb.Provider)
		}
		if fbModel == "" {
			fbModel = model
		}
		log.Printf("[llm] Trying fallback %d/%d: %s (model: %s)", i+1, len(chain), fb.Provider, fbModel)
		req.Model = fbModel
		start = time.Now()
		resp, err = fbClient.Complete(ctx, req)
		latency = time.Since(start).Milliseconds()
		if err == nil {
			log.Printf("[llm] Fallback succeeded: %s/%s", fb.Provider, fbModel)
			r.trackCost(ctx, tier, trackInfo{
				Usage:            resp.Usage,
				Model:            resp.Model,
				LatencyMs:        latency,
				FallbackProvider: fb.Provider,
				ResponseText:     truncateResponse(resp.Content),
				PromptHash:       promptHash,
			})
			return resp, fbClient, nil
		}
		if isAuthError(err) {
			r.disableProvider(fb.Provider, err)
		}
		log.Printf("[llm] Fallback %d/%d (%s) failed: %v", i+1, len(chain), fb.Provider, err)
	}

	return nil, nil, fmt.Errorf("all providers failed for tier %q (primary: %w)", tier, primaryErr)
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

// trackInfo carries metadata about a completed LLM call for cost tracking.
type trackInfo struct {
	Usage            Usage
	Model            string
	LatencyMs        int64
	FallbackProvider string // non-empty if fallback was used
	ResponseText     string // truncated response text
	PromptHash       string // hash of prompt messages
}

// trackCost accumulates usage data and fires the call hook if registered.
func (r *Router) trackCost(ctx context.Context, tier string, info trackInfo) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.session.TotalCost += info.Usage.EstimatedCost
	r.session.TotalTokens += info.Usage.TotalTokens
	r.session.CallCount++
	r.session.CostByTier[tier] += info.Usage.EstimatedCost

	if r.callHook != nil {
		// Resolve provider name from tier config.
		provider := ""
		if tc, ok := r.tiers[tier]; ok {
			provider = tc.Provider
		}

		record := LLMCallRecord{
			Tier:             tier,
			Provider:         provider,
			Model:            info.Model,
			PromptTokens:     info.Usage.PromptTokens,
			CompletionTokens: info.Usage.CompletionTokens,
			Cost:             info.Usage.EstimatedCost,
			Purpose:          purposeFromCtx(ctx),
			LatencyMs:        info.LatencyMs,
			FallbackProvider: info.FallbackProvider,
			PromptHash:       info.PromptHash,
			ResponseText:     info.ResponseText,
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

// hashMessages computes a SHA-256 hash of concatenated message contents.
// Used for prompt deduplication and lookup in llm_calls table.
func hashMessages(messages []Message) string {
	h := sha256.New()
	for _, m := range messages {
		h.Write([]byte(m.Role))
		h.Write([]byte(":"))
		h.Write([]byte(m.Content))
		h.Write([]byte("\n"))
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// hashRequest computes a SHA-256 hash from a CompletionRequest's messages.
func hashRequest(req CompletionRequest) string {
	return hashMessages(req.Messages)
}

// truncateResponse returns the first 2000 characters of a response string.
// Used for storing a preview of LLM responses for debugging.
func truncateResponse(content string) string {
	if len(content) <= 2000 {
		return content
	}
	// Find a clean rune boundary near 2000 bytes.
	truncated := content[:2000]
	// Trim any trailing partial UTF-8 sequence.
	return strings.TrimRight(truncated, "\xef\xbf\xbd")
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
