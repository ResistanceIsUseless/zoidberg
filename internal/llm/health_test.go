package llm

import (
	"fmt"
	"testing"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
)

func TestClassifyError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want FailureKind
	}{
		{"nil error", nil, FailureNone},
		{"generic error", fmt.Errorf("something went wrong"), FailureNone},

		// Auth errors
		{"401 status", fmt.Errorf("API error (status 401): Unauthorized"), FailureAuth},
		{"authentication_error", fmt.Errorf("authentication_error: invalid token"), FailureAuth},
		{"token expired", fmt.Errorf("token has expired"), FailureAuth},
		{"invalid key", fmt.Errorf("invalid_api_key"), FailureAuth},
		{"Unauthorized", fmt.Errorf("Unauthorized"), FailureAuth},

		// Rate limit errors
		{"429 status", fmt.Errorf("API error (status 429): rate limit exceeded"), FailureRateLimit},
		{"rate_limit_error", fmt.Errorf("rate_limit_error: too many requests"), FailureRateLimit},
		{"Rate limit text", fmt.Errorf("Rate limit reached for model"), FailureRateLimit},
		{"Too Many Requests", fmt.Errorf("Too Many Requests"), FailureRateLimit},

		// Schema errors (like Groq 400s)
		{"400 tool validation", fmt.Errorf("API error (status 400): parameters for tool respond did not match schema"), FailureSchema},
		{"400 tool call", fmt.Errorf("API error (status 400): tool call validation failed"), FailureSchema},
		{"tool_use_failed", fmt.Errorf("tool_use_failed: invalid parameters"), FailureSchema},
		{"400 schema mismatch", fmt.Errorf("API error (status 400): schema validation error"), FailureSchema},
		// 400 without tool/schema keywords should NOT be classified as schema
		{"400 generic", fmt.Errorf("API error (status 400): bad request"), FailureNone},

		// Transient errors
		{"500 status", fmt.Errorf("API error (status 500): internal server error"), FailureTransient},
		{"502 status", fmt.Errorf("API error (status 502): bad gateway"), FailureTransient},
		{"deadline exceeded", fmt.Errorf("context deadline exceeded"), FailureTransient},
		{"connection refused", fmt.Errorf("connection refused"), FailureTransient},
		{"no such host", fmt.Errorf("no such host"), FailureTransient},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyError(tt.err)
			if got != tt.want {
				t.Errorf("classifyError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestCooldownDurations(t *testing.T) {
	if d := cooldownFor(FailureAuth); d != 5*time.Minute {
		t.Errorf("auth cooldown = %v, want 5m", d)
	}
	if d := cooldownFor(FailureRateLimit); d != 45*time.Second {
		t.Errorf("rate limit cooldown = %v, want 45s", d)
	}
	if d := cooldownFor(FailureSchema); d < 1*time.Hour {
		t.Errorf("schema cooldown = %v, want >= 1h (session-permanent)", d)
	}
	if d := cooldownFor(FailureTransient); d != 30*time.Second {
		t.Errorf("transient cooldown = %v, want 30s", d)
	}
	if d := cooldownFor(FailureNone); d != 0 {
		t.Errorf("none cooldown = %v, want 0", d)
	}
}

func TestFailureKindString(t *testing.T) {
	tests := []struct {
		kind FailureKind
		want string
	}{
		{FailureNone, "none"},
		{FailureAuth, "auth"},
		{FailureRateLimit, "rate_limit"},
		{FailureSchema, "schema"},
		{FailureTransient, "transient"},
	}
	for _, tt := range tests {
		if got := tt.kind.String(); got != tt.want {
			t.Errorf("%d.String() = %q, want %q", tt.kind, got, tt.want)
		}
	}
}

// newTestRouter creates a minimal Router for health/promotion testing.
func newTestRouter() *Router {
	return &Router{
		clients:           make(map[string]LLMClient),
		tiers:             make(map[string]config.TierConfig),
		fallbacks:         make(map[string][]config.FallbackEntry),
		health:            make(map[string]*providerHealth),
		promotedProviders: make(map[string]config.FallbackEntry),
		session: CostSession{
			CostByTier: make(map[string]float64),
		},
	}
}

func TestMarkProviderFailed_AdaptiveCooldown(t *testing.T) {
	r := newTestRouter()

	// First failure — base cooldown.
	r.markProviderFailed("groq", fmt.Errorf("status 400 tool schema error"), FailureSchema)

	r.mu.Lock()
	h := r.health["groq"]
	r.mu.Unlock()

	if h == nil {
		t.Fatal("expected health entry for groq")
	}
	if h.Kind != FailureSchema {
		t.Errorf("kind = %v, want FailureSchema", h.Kind)
	}
	if h.FailureCount != 1 {
		t.Errorf("failure_count = %d, want 1", h.FailureCount)
	}
	if !h.Warned {
		t.Error("expected Warned to be true after first failure")
	}

	// Second failure — still base cooldown (need >2 for escalation).
	r.markProviderFailed("groq", fmt.Errorf("status 400 tool schema error"), FailureSchema)

	r.mu.Lock()
	h = r.health["groq"]
	r.mu.Unlock()

	if h.FailureCount != 2 {
		t.Errorf("failure_count = %d, want 2", h.FailureCount)
	}
	baseCooldown := cooldownFor(FailureSchema)
	if h.Cooldown != baseCooldown {
		t.Errorf("cooldown = %v, want %v (base)", h.Cooldown, baseCooldown)
	}

	// Third failure — escalated to 2x base.
	r.markProviderFailed("groq", fmt.Errorf("status 400 tool schema error"), FailureSchema)

	r.mu.Lock()
	h = r.health["groq"]
	r.mu.Unlock()

	if h.FailureCount != 3 {
		t.Errorf("failure_count = %d, want 3", h.FailureCount)
	}
	if h.Cooldown != baseCooldown*2 {
		t.Errorf("cooldown = %v, want %v (2x base)", h.Cooldown, baseCooldown*2)
	}
}

func TestIsProviderDisabled_CooldownExpiry(t *testing.T) {
	r := newTestRouter()

	// Manually set a rate-limit failure with an already-expired cooldown.
	r.mu.Lock()
	r.health["claude"] = &providerHealth{
		DisabledAt: time.Now().Add(-2 * time.Minute), // 2 min ago
		Kind:       FailureRateLimit,
		Cooldown:   45 * time.Second, // 45s cooldown, expired
		Warned:     true,
	}
	r.mu.Unlock()

	if r.isProviderDisabled("claude") {
		t.Error("expected claude to be re-enabled (cooldown expired)")
	}

	// Health entry should be cleaned up.
	r.mu.Lock()
	_, exists := r.health["claude"]
	r.mu.Unlock()
	if exists {
		t.Error("expected health entry to be removed after cooldown expiry")
	}
}

func TestIsProviderDisabled_StillCoolingDown(t *testing.T) {
	r := newTestRouter()

	r.mu.Lock()
	r.health["claude"] = &providerHealth{
		DisabledAt: time.Now(),
		Kind:       FailureAuth,
		Cooldown:   5 * time.Minute,
		Warned:     true,
	}
	r.mu.Unlock()

	if !r.isProviderDisabled("claude") {
		t.Error("expected claude to still be disabled (auth cooldown active)")
	}
}

func TestMarkProviderHealthy_ClearsState(t *testing.T) {
	r := newTestRouter()

	r.markProviderFailed("groq", fmt.Errorf("rate limit"), FailureRateLimit)
	if !r.isProviderDisabled("groq") {
		t.Error("groq should be disabled after rate limit")
	}

	r.markProviderHealthy("groq")
	if r.isProviderDisabled("groq") {
		t.Error("groq should be enabled after markProviderHealthy")
	}
}

func TestProviderPromotion(t *testing.T) {
	r := newTestRouter()

	entry := config.FallbackEntry{Provider: "gemini", Model: "gemini-2.5-flash"}
	r.promoteProvider("smart", entry)

	r.mu.Lock()
	promo, ok := r.promotedProviders["smart"]
	r.mu.Unlock()

	if !ok {
		t.Fatal("expected promoted provider for 'smart' tier")
	}
	if promo.Provider != "gemini" {
		t.Errorf("promoted provider = %q, want 'gemini'", promo.Provider)
	}
	if promo.Model != "gemini-2.5-flash" {
		t.Errorf("promoted model = %q, want 'gemini-2.5-flash'", promo.Model)
	}

	// Demote and verify cleanup.
	r.demoteProvider("smart")

	r.mu.Lock()
	_, ok = r.promotedProviders["smart"]
	r.mu.Unlock()

	if ok {
		t.Error("expected promoted provider to be removed after demotion")
	}
}

func TestHandleProviderError_FailureNone(t *testing.T) {
	r := newTestRouter()

	// Generic errors that don't match any pattern should NOT disable the provider.
	kind := r.handleProviderError("openai", fmt.Errorf("unknown error xyz"))
	if kind != FailureNone {
		t.Errorf("expected FailureNone, got %v", kind)
	}
	if r.isProviderDisabled("openai") {
		t.Error("openai should not be disabled for unclassified errors")
	}
}

func TestIsAuthError_BackwardCompat(t *testing.T) {
	// Verify the backward-compat wrapper still works.
	if !isAuthError(fmt.Errorf("status 401")) {
		t.Error("expected isAuthError to detect status 401")
	}
	if isAuthError(fmt.Errorf("status 429")) {
		t.Error("isAuthError should not match rate limits")
	}
	if isAuthError(nil) {
		t.Error("isAuthError(nil) should return false")
	}
}
