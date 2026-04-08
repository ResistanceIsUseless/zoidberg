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
	Model            string // actual model that served the request (from API response)
	RequestedModel   string // model that was requested (from tier config)
	PromptTokens     int
	CompletionTokens int
	Cost             float64
	Purpose          string // e.g. "tool_select", "done_eval", "signal_analysis"
	LatencyMs        int64  // wall-clock latency of the API call
	FallbackProvider string // non-empty if a fallback provider was used
	PromptHash       string // SHA-256 hash of the concatenated prompt messages
	ResponseText     string // first N chars of response for debugging
	ErrorText        string // non-empty if the call failed (error message)
	IsError          bool   // true if this record represents a failed call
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
	callHook          LLMCallHook                     // optional: called after every API call
	health            map[string]*providerHealth      // provider -> health state
	promotedProviders map[string]config.FallbackEntry // tier -> promoted fallback provider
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
		health:            make(map[string]*providerHealth),
		promotedProviders: make(map[string]config.FallbackEntry),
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

	// Build set of providers required by tiers (primaries). Providers that
	// only appear in fallback chains are optional — init failures are
	// non-fatal so the agent can still start on machines missing AWS
	// credentials, Claude OAuth, etc.
	requiredProviders := make(map[string]bool)
	for _, tier := range cfg.LLM.Tiers {
		requiredProviders[tier.Provider] = true
	}

	// Pre-initialize configured providers.
	var removedProviders []string
	for name := range cfg.LLM.Providers {
		if _, err := r.getOrCreateClient(name); err != nil {
			if requiredProviders[name] {
				return nil, fmt.Errorf("init provider %s: %w", name, err)
			}
			// Fallback-only — warn and skip.
			log.Printf("[llm] Provider %q init failed (fallback-only, non-fatal): %v", name, err)
			removedProviders = append(removedProviders, name)
		}
	}

	// Prune fallback entries that reference failed providers.
	if len(removedProviders) > 0 {
		removed := make(map[string]bool, len(removedProviders))
		for _, name := range removedProviders {
			removed[name] = true
			delete(r.clients, name)
		}
		for from, chain := range r.fallbacks {
			if removed[from] {
				delete(r.fallbacks, from)
				continue
			}
			var pruned []config.FallbackEntry
			for _, fb := range chain {
				if removed[fb.Provider] {
					log.Printf("[llm] Removing fallback %s → %s (provider init failed)", from, fb.Provider)
					continue
				}
				pruned = append(pruned, fb)
			}
			r.fallbacks[from] = pruned
		}
	}

	return r, nil
}

// FailureKind classifies why a provider failed. Different kinds get
// different cooldown durations and recovery strategies.
type FailureKind int

const (
	FailureNone      FailureKind = iota
	FailureAuth                  // 401, invalid key, expired token — won't self-heal
	FailureRateLimit             // 429, rate_limit_error — clears after short wait
	FailureSchema                // 400 tool/schema mismatch — permanent for session
	FailureTransient             // 5xx, timeouts — may self-heal quickly
)

func (k FailureKind) String() string {
	switch k {
	case FailureAuth:
		return "auth"
	case FailureRateLimit:
		return "rate_limit"
	case FailureSchema:
		return "schema"
	case FailureTransient:
		return "transient"
	default:
		return "none"
	}
}

// cooldownFor returns the disable duration for a given failure kind.
func cooldownFor(kind FailureKind) time.Duration {
	switch kind {
	case FailureAuth:
		return 5 * time.Minute // user needs to fix credentials
	case FailureRateLimit:
		return 45 * time.Second // rate limits clear quickly
	case FailureSchema:
		return 24 * time.Hour // schema mismatches won't self-heal (effectively permanent)
	case FailureTransient:
		return 30 * time.Second
	default:
		return 0
	}
}

// providerHealth tracks the health state of a single provider.
type providerHealth struct {
	DisabledAt   time.Time     // when the provider was disabled
	Kind         FailureKind   // why it was disabled
	Cooldown     time.Duration // how long to wait before re-enabling
	FailureCount int           // consecutive failures (for escalating cooldowns)
	LastError    string        // last error message (for logging)
	Warned       bool          // whether we already logged a user-facing warning
}

// classifyError determines what kind of failure an error represents.
// Returns FailureNone if the error doesn't warrant disabling the provider.
func classifyError(err error) FailureKind {
	if err == nil {
		return FailureNone
	}
	msg := err.Error()

	// Auth errors — credentials are wrong, won't self-heal.
	if strings.Contains(msg, "status 401") ||
		strings.Contains(msg, "status 403") ||
		strings.Contains(msg, "authentication_error") ||
		strings.Contains(msg, "token has expired") ||
		strings.Contains(msg, "invalid_api_key") ||
		strings.Contains(msg, "Unauthorized") ||
		strings.Contains(msg, "Forbidden") {
		return FailureAuth
	}

	// Rate limit errors — 429 or explicit rate_limit_error.
	if strings.Contains(msg, "status 429") ||
		strings.Contains(msg, "rate_limit_error") ||
		strings.Contains(msg, "Rate limit") ||
		strings.Contains(msg, "rate limit") ||
		strings.Contains(msg, "Too Many Requests") {
		return FailureRateLimit
	}

	// Schema/compatibility errors — provider can't handle the request structure.
	// Groq returns 400 with "tool call validation failed" or "did not match schema".
	if strings.Contains(msg, "status 400") &&
		(strings.Contains(msg, "tool") || strings.Contains(msg, "schema") ||
			strings.Contains(msg, "parameter") || strings.Contains(msg, "validation")) {
		return FailureSchema
	}
	// Explicit tool_use_failed from Anthropic-compatible APIs.
	if strings.Contains(msg, "tool_use_failed") {
		return FailureSchema
	}

	// 5xx or network errors — transient, may self-heal.
	if strings.Contains(msg, "status 5") ||
		strings.Contains(msg, "context deadline exceeded") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "no such host") ||
		strings.Contains(msg, "TLS handshake") ||
		strings.Contains(msg, "EOF") {
		return FailureTransient
	}

	// Any other HTTP 4xx error (except 400/401/403/429 handled above) — treat as transient
	// so the provider gets a cooldown instead of silently retrying forever.
	// Matches 402, 408, 409, 422, etc.
	if strings.Contains(msg, "status 4") &&
		!strings.Contains(msg, "status 400") &&
		!strings.Contains(msg, "status 401") &&
		!strings.Contains(msg, "status 403") &&
		!strings.Contains(msg, "status 429") {
		return FailureTransient
	}

	return FailureNone
}

// isAuthError returns true if the error indicates an authentication/authorization
// failure that won't resolve by retrying (expired token, invalid key, etc.).
// Kept for backward compatibility — delegates to classifyError.
func isAuthError(err error) bool {
	return classifyError(err) == FailureAuth
}

// isProviderDisabled checks if a provider is currently disabled.
// Providers auto-re-enable after their cooldown expires so the system
// can retry them (except schema errors which are session-permanent).
func (r *Router) isProviderDisabled(provider string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	h, ok := r.health[provider]
	if !ok || h.Kind == FailureNone {
		return false
	}

	// Check if cooldown has expired.
	if time.Since(h.DisabledAt) > h.Cooldown {
		kind := h.Kind
		delete(r.health, provider)
		log.Printf("[llm] Re-enabling provider %q (%s cooldown expired, will retry)", provider, kind)
		return false
	}

	return true
}

// markProviderFailed records a provider failure with appropriate cooldown.
// Logs a user-facing message once per disable cycle. Consecutive failures
// of the same kind escalate the cooldown (up to 2x base).
func (r *Router) markProviderFailed(provider string, err error, kind FailureKind) {
	if kind == FailureNone {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	h, exists := r.health[provider]
	if !exists {
		h = &providerHealth{}
		r.health[provider] = h
	}

	h.DisabledAt = time.Now()
	h.Kind = kind
	h.LastError = err.Error()
	h.FailureCount++

	// Escalate cooldown on repeated failures (cap at 2x base).
	base := cooldownFor(kind)
	if h.FailureCount > 2 {
		base = base * 2
	}
	h.Cooldown = base

	// Log once per disable cycle.
	if !h.Warned {
		h.Warned = true
		switch kind {
		case FailureAuth:
			if provider == "claude" {
				log.Printf("[llm] Provider %q disabled (auth) — OAuth token expired. Run `claude /login` to refresh. Will retry in %s.", provider, base)
			} else {
				log.Printf("[llm] Provider %q disabled (auth) — %v. Check API key in .env. Will retry in %s.", provider, err, base)
			}
		case FailureRateLimit:
			log.Printf("[llm] Provider %q disabled (rate limit) — will retry in %s.", provider, base)
		case FailureSchema:
			log.Printf("[llm] Provider %q disabled (schema mismatch) — this provider can't handle the current request format. Disabled for session.", provider)
		case FailureTransient:
			log.Printf("[llm] Provider %q disabled (transient error) — will retry in %s.", provider, base)
		}
	}
}

// markProviderHealthy resets a provider's health state after a successful call.
// This clears any previous failure tracking so the provider starts fresh.
func (r *Router) markProviderHealthy(provider string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.health, provider)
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
	case "bedrock":
		// Amazon Bedrock — uses AWS SDK credential chain (SSO, env vars, instance metadata).
		bc, err := NewBedrockClient(provCfg)
		if err != nil {
			return nil, fmt.Errorf("init bedrock: %w", err)
		}
		client = bc
	case "copilot":
		// GitHub Copilot — reads token from GITHUB_TOKEN or `gh auth token`.
		cc, err := NewCopilotClient(provCfg)
		if err != nil {
			return nil, fmt.Errorf("init copilot: %w", err)
		}
		client = cc
	default:
		// openai, ollama, openrouter, groq, deepseek, lm studio, azure_openai — all OpenAI-compatible
		client = NewOpenAIClient(providerName, provCfg)
	}

	r.clients[providerName] = client
	return client, nil
}

// ClientForTier returns the LLMClient and model for a given tier name.
// Checks promoted providers first (from successful fallback), then the
// configured primary, then walks the fallback chain. Skips disabled providers.
func (r *Router) ClientForTier(tier string) (LLMClient, string, error) {
	tc, ok := r.tiers[tier]
	if !ok {
		return nil, "", fmt.Errorf("tier %q not configured", tier)
	}

	// Check if a fallback has been promoted to primary for this tier.
	r.mu.Lock()
	promoted, hasPromotion := r.promotedProviders[tier]
	r.mu.Unlock()

	if hasPromotion && !r.isProviderDisabled(promoted.Provider) {
		client, err := r.getOrCreateClient(promoted.Provider)
		if err == nil {
			model := promoted.Model
			if model == "" {
				model = r.findModelForProvider(promoted.Provider)
			}
			return client, model, nil
		}
	}

	// Skip primary if disabled.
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
		if r.isProviderDisabled(fb.Provider) {
			continue
		}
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

// promoteProvider records that a fallback succeeded for a tier, so future
// calls go directly to the working provider instead of re-walking the chain.
func (r *Router) promoteProvider(tier string, fb config.FallbackEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, already := r.promotedProviders[tier]; !already {
		log.Printf("[llm] Promoting %q to primary for tier %q (original primary unavailable)", fb.Provider, tier)
	}
	r.promotedProviders[tier] = fb
}

// demoteProvider removes a promoted provider for a tier, forcing the system
// to re-evaluate from the configured primary on next call.
func (r *Router) demoteProvider(tier string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.promotedProviders, tier)
}

// handleProviderError classifies an error and marks the provider appropriately.
// Returns the FailureKind for caller introspection.
func (r *Router) handleProviderError(provider string, err error) FailureKind {
	kind := classifyError(err)
	if kind != FailureNone {
		r.markProviderFailed(provider, err, kind)
	}
	return kind
}

// Complete sends a request via the specified tier with full routing and cost tracking.
// On API failure, walks the provider's fallback chain until one succeeds or all fail.
// Classifies errors (auth, rate limit, schema, transient) and applies adaptive
// cooldowns. Successful fallbacks are promoted to primary for subsequent calls.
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
		r.markProviderHealthy(client.Name())
		r.trackCost(ctx, tier, trackInfo{
			Usage:          resp.Usage,
			Model:          resp.Model,
			RequestedModel: model,
			LatencyMs:      latency,
			ResponseText:   truncateResponse(resp.Content),
			PromptHash:     promptHash,
		})
		return resp, nil
	}

	// Primary failed — classify and disable if warranted.
	primaryErr := err
	providerName := client.Name()
	r.handleProviderError(providerName, primaryErr)

	// If the promoted provider failed, demote it so we re-walk the chain.
	r.mu.Lock()
	if promo, ok := r.promotedProviders[tier]; ok && promo.Provider == providerName {
		delete(r.promotedProviders, tier)
	}
	r.mu.Unlock()

	chain := r.fallbacks[tc.Provider]
	if len(chain) == 0 {
		return nil, primaryErr
	}

	log.Printf("[llm] Provider %q failed for tier %q: %v — trying fallbacks", providerName, tier, primaryErr)

	for _, fb := range chain {
		if r.isProviderDisabled(fb.Provider) {
			continue
		}
		fbClient, fbErr := r.getOrCreateClient(fb.Provider)
		if fbErr != nil {
			continue
		}
		fbModel := fb.Model
		if fbModel == "" {
			fbModel = r.findModelForProvider(fb.Provider)
		}
		if fbModel == "" {
			fbModel = model
		}
		req.Model = fbModel
		start = time.Now()
		resp, err = fbClient.Complete(ctx, req)
		latency = time.Since(start).Milliseconds()
		if err == nil {
			r.markProviderHealthy(fb.Provider)
			r.promoteProvider(tier, config.FallbackEntry{Provider: fb.Provider, Model: fbModel})
			r.trackCost(ctx, tier, trackInfo{
				Usage:            resp.Usage,
				Model:            resp.Model,
				RequestedModel:   model,
				LatencyMs:        latency,
				FallbackProvider: fb.Provider,
				ResponseText:     truncateResponse(resp.Content),
				PromptHash:       promptHash,
			})
			return resp, nil
		}
		r.handleProviderError(fb.Provider, err)
	}

	// All fallbacks exhausted — record the failure for observability.
	finalErr := fmt.Errorf("all providers failed for tier %q (primary: %w)", tier, primaryErr)
	r.trackError(ctx, tier, trackInfo{
		RequestedModel: model,
		LatencyMs:      latency,
		PromptHash:     promptHash,
	}, finalErr)
	return nil, finalErr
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
		r.markProviderHealthy(client.Name())
		r.trackCost(ctx, tier, trackInfo{
			Usage:          resp.Usage,
			Model:          resp.Model,
			RequestedModel: model,
			LatencyMs:      latency,
			ResponseText:   truncateResponse(resp.Content),
			PromptHash:     promptHash,
		})
		return resp, client, nil
	}

	// Primary failed — classify and disable.
	primaryErr := err
	providerName := client.Name()
	r.handleProviderError(providerName, primaryErr)

	// If promoted provider failed, demote it.
	r.mu.Lock()
	if promo, ok := r.promotedProviders[tier]; ok && promo.Provider == providerName {
		delete(r.promotedProviders, tier)
	}
	r.mu.Unlock()

	chain := r.fallbacks[tc.Provider]
	if len(chain) > 0 {
		log.Printf("[llm] Provider %q failed for tier %q (raw): %v — trying fallbacks", providerName, tier, primaryErr)
	}
	for _, fb := range chain {
		if r.isProviderDisabled(fb.Provider) {
			continue
		}
		fbClient, fbErr := r.getOrCreateClient(fb.Provider)
		if fbErr != nil {
			continue
		}
		fbModel := fb.Model
		if fbModel == "" {
			fbModel = r.findModelForProvider(fb.Provider)
		}
		if fbModel == "" {
			fbModel = model
		}
		req.Model = fbModel
		start = time.Now()
		resp, err = fbClient.Complete(ctx, req)
		latency = time.Since(start).Milliseconds()
		if err == nil {
			r.markProviderHealthy(fb.Provider)
			r.promoteProvider(tier, config.FallbackEntry{Provider: fb.Provider, Model: fbModel})
			r.trackCost(ctx, tier, trackInfo{
				Usage:            resp.Usage,
				Model:            resp.Model,
				RequestedModel:   model,
				LatencyMs:        latency,
				FallbackProvider: fb.Provider,
				ResponseText:     truncateResponse(resp.Content),
				PromptHash:       promptHash,
			})
			return resp, fbClient, nil
		}
		r.handleProviderError(fb.Provider, err)
	}

	finalErr := fmt.Errorf("all providers failed for tier %q (primary: %w)", tier, primaryErr)
	r.trackError(ctx, tier, trackInfo{
		RequestedModel: model,
		LatencyMs:      latency,
		PromptHash:     promptHash,
	}, finalErr)
	return nil, nil, finalErr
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
	Model            string // actual model that served the request (from API response)
	RequestedModel   string // model that was requested (from tier config)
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
			RequestedModel:   info.RequestedModel,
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

// trackError records a failed LLM call via the hook. Unlike trackCost, this
// does NOT accumulate cost/token data — it only persists the error for debugging.
func (r *Router) trackError(ctx context.Context, tier string, info trackInfo, callErr error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.callHook != nil {
		provider := ""
		if tc, ok := r.tiers[tier]; ok {
			provider = tc.Provider
		}

		record := LLMCallRecord{
			Tier:             tier,
			Provider:         provider,
			Model:            info.Model,
			RequestedModel:   info.RequestedModel,
			PromptTokens:     0,
			CompletionTokens: 0,
			Cost:             0,
			Purpose:          purposeFromCtx(ctx),
			LatencyMs:        info.LatencyMs,
			FallbackProvider: info.FallbackProvider,
			PromptHash:       info.PromptHash,
			ResponseText:     info.ResponseText,
			ErrorText:        callErr.Error(),
			IsError:          true,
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

// truncateResponse returns the first 8000 characters of a response string.
// Used for storing a preview of LLM responses for debugging. The larger limit
// (vs. the original 2000) preserves enough structured JSON for post-hoc analysis.
func truncateResponse(content string) string {
	if len(content) <= 8000 {
		return content
	}
	// Find a clean rune boundary near 8000 bytes.
	truncated := content[:8000]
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
		// Amazon Bedrock — Anthropic models (same pricing as direct Anthropic)
		"us.anthropic.claude-sonnet-4-20250514-v1:0":   {3.0, 15.0},
		"us.anthropic.claude-3-5-haiku-20241022-v1:0":  {0.80, 4.0},
		"us.anthropic.claude-3-5-sonnet-20241022-v2:0": {3.0, 15.0},
		"us.anthropic.claude-3-opus-20240229-v1:0":     {15.0, 75.0},
		"anthropic.claude-sonnet-4-20250514-v1:0":      {3.0, 15.0},
		"anthropic.claude-3-5-haiku-20241022-v1:0":     {0.80, 4.0},
		"anthropic.claude-3-5-sonnet-20241022-v2:0":    {3.0, 15.0},
		"anthropic.claude-3-opus-20240229-v1:0":        {15.0, 75.0},
		// GitHub Copilot — models accessed via Copilot have zero marginal cost
		// (included in Copilot subscription) but we estimate for tracking.
		"claude-sonnet-4":   {3.0, 15.0},
		"claude-3.5-sonnet": {3.0, 15.0},
		// Azure OpenAI Model Router — returns versioned model names.
		// Covers all models supported by model-router 2025-11-18.
		// GPT series
		"gpt-4.1-2025-04-14":      {2.0, 8.0},
		"gpt-4.1-mini-2025-04-14": {0.40, 1.60},
		"gpt-4.1-nano-2025-04-14": {0.10, 0.40},
		"o4-mini-2025-04-16":      {1.10, 4.40},
		"gpt-5-nano-2025-08-07":   {0.10, 0.40},
		"gpt-5-mini-2025-08-07":   {0.15, 0.60},
		"gpt-5-2025-08-07":        {2.0, 8.0},
		"gpt-5-chat-2025-08-07":   {2.0, 8.0},
		"gpt-5.2-2025-12-11":      {2.0, 8.0},
		"gpt-5.2-chat-2025-12-11": {2.0, 8.0},
		// DeepSeek (preview)
		"Deepseek-v3.1": {0.30, 0.90},
		"Deepseek-v3.2": {0.30, 0.90},
		// Open-source / Llama (preview)
		"gpt-oss-120b":             {0.0, 0.0}, // Azure-hosted, pricing TBD
		"llama4-maverick-instruct": {0.0, 0.0}, // Azure-hosted, pricing TBD
		// Grok (preview)
		"grok-4":      {2.0, 10.0},
		"grok-4-fast": {5.0, 25.0},
		// Claude via Azure Model Router (requires manual deployment)
		"claude-haiku-4-5-2025-09-29":  {1.0, 5.0},
		"claude-sonnet-4-5-2025-09-29": {3.0, 15.0},
		"claude-opus-4-1-2025-08-05":   {15.0, 75.0},
		"claude-opus-4-6-2025-08-05":   {5.0, 25.0},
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
	Fallback bool // true if this is a fallback provider (primary was unavailable)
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

// ProbeResult reports the outcome of probing a single provider.
type ProbeResult struct {
	Provider string
	Model    string // model used for the probe
	OK       bool
	Error    error
	Latency  time.Duration
}

// ProbeProviders sends a minimal completion request to each unique provider
// referenced by tiers and fallback chains. Probes run in parallel with a
// short timeout. Failures are recorded via markProviderFailed() so that
// subsequent ClientForTier() calls skip dead providers and use fallbacks.
//
// Call this once at startup before displaying model info.
func (r *Router) ProbeProviders() []ProbeResult {
	// Collect unique providers and the model to probe with.
	type providerModel struct {
		provider string
		model    string
	}
	seen := make(map[string]bool)
	var targets []providerModel

	for _, tc := range r.tiers {
		if !seen[tc.Provider] {
			seen[tc.Provider] = true
			targets = append(targets, providerModel{tc.Provider, tc.Model})
		}
	}
	for _, chain := range r.fallbacks {
		for _, fb := range chain {
			if !seen[fb.Provider] {
				seen[fb.Provider] = true
				model := fb.Model
				if model == "" {
					model = r.findModelForProvider(fb.Provider)
				}
				targets = append(targets, providerModel{fb.Provider, model})
			}
		}
	}

	// Probe all providers in parallel.
	results := make([]ProbeResult, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(idx int, pm providerModel) {
			defer wg.Done()
			start := time.Now()

			client, err := r.getOrCreateClient(pm.provider)
			if err != nil {
				results[idx] = ProbeResult{
					Provider: pm.provider,
					Model:    pm.model,
					Error:    err,
					Latency:  time.Since(start),
				}
				r.markProviderFailed(pm.provider, err, FailureTransient)
				return
			}

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			_, err = client.Complete(ctx, CompletionRequest{
				Model:       pm.model,
				Messages:    []Message{{Role: "user", Content: "Respond with exactly: OK"}},
				MaxTokens:   4,
				Temperature: 0,
			})
			latency := time.Since(start)

			if err != nil {
				kind := classifyError(err)
				if kind == FailureNone {
					kind = FailureTransient
				}
				results[idx] = ProbeResult{
					Provider: pm.provider,
					Model:    pm.model,
					Error:    err,
					Latency:  latency,
				}
				r.markProviderFailed(pm.provider, err, kind)
				log.Printf("[llm] Probe %s/%s: FAILED (%s, %v)", pm.provider, pm.model, kind, err)
			} else {
				results[idx] = ProbeResult{
					Provider: pm.provider,
					Model:    pm.model,
					OK:       true,
					Latency:  latency,
				}
				r.markProviderHealthy(pm.provider)
				log.Printf("[llm] Probe %s/%s: OK (%s)", pm.provider, pm.model, latency.Round(time.Millisecond))
			}
		}(i, t)
	}
	wg.Wait()
	return results
}

// GetEffectiveTierInfo resolves the actual provider+model that would be used
// for each tier, accounting for health state and fallback promotions.
// Call after ProbeProviders() to get post-probe effective assignments.
func (r *Router) GetEffectiveTierInfo() []TierInfo {
	var info []TierInfo
	for name := range r.tiers {
		_, model, err := r.ClientForTier(name)
		if err != nil {
			// All providers for this tier are down.
			info = append(info, TierInfo{
				Tier:     name,
				Provider: "none",
				Model:    "all providers failed",
				Fallback: true,
			})
			continue
		}

		// Determine which provider ClientForTier actually resolved to.
		// Check promoted first, then primary, then fallback chain.
		tc := r.tiers[name]
		r.mu.Lock()
		promoted, hasPromotion := r.promotedProviders[name]
		r.mu.Unlock()

		provider := tc.Provider
		isFallback := false
		if hasPromotion && !r.isProviderDisabled(promoted.Provider) {
			provider = promoted.Provider
			isFallback = true
		} else if r.isProviderDisabled(tc.Provider) {
			// Primary is disabled, ClientForTier walked the fallback chain.
			// Find which fallback was used by matching the model.
			chain := r.fallbacks[tc.Provider]
			for _, fb := range chain {
				if r.isProviderDisabled(fb.Provider) {
					continue
				}
				fbModel := fb.Model
				if fbModel == "" {
					fbModel = r.findModelForProvider(fb.Provider)
				}
				if fbModel == model {
					provider = fb.Provider
					isFallback = true
					break
				}
			}
		}

		info = append(info, TierInfo{
			Tier:     name,
			Provider: provider,
			Model:    model,
			Fallback: isFallback,
		})
	}
	return info
}
