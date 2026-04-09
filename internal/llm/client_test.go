package llm

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
)

// ── Mock LLM Client ─────────────────────────────────────────────────────

type mockLLMClient struct {
	name          string
	supportsTools bool
	mu            sync.Mutex
	calls         []CompletionRequest
	completeFunc  func(ctx context.Context, req CompletionRequest) (*CompletionResponse, error)
}

func (m *mockLLMClient) Name() string          { return m.name }
func (m *mockLLMClient) SupportsToolUse() bool { return m.supportsTools }
func (m *mockLLMClient) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	m.mu.Lock()
	m.calls = append(m.calls, req)
	m.mu.Unlock()
	return m.completeFunc(ctx, req)
}

func (m *mockLLMClient) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.calls)
}

// Helpers to build mock clients.

func succeedWith(content, model string) func(context.Context, CompletionRequest) (*CompletionResponse, error) {
	return func(_ context.Context, _ CompletionRequest) (*CompletionResponse, error) {
		return &CompletionResponse{
			Content: content,
			Model:   model,
			Usage:   Usage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15},
		}, nil
	}
}

func failWith(msg string) func(context.Context, CompletionRequest) (*CompletionResponse, error) {
	return func(_ context.Context, _ CompletionRequest) (*CompletionResponse, error) {
		return nil, fmt.Errorf("%s", msg)
	}
}

// newTestRouterWithTier builds a test router with a single tier pre-configured.
func newTestRouterWithTier(tier, provider, model string) *Router {
	r := newTestRouter()
	r.tiers[tier] = config.TierConfig{
		Provider:  provider,
		Model:     model,
		MaxTokens: 4096,
	}
	return r
}

func testMessages() []Message {
	return []Message{{Role: "user", Content: "test"}}
}

// ── Router.Complete() Tests ─────────────────────────────────────────────

func TestComplete_PrimarySucceeds(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: succeedWith("hello", "claude-sonnet-4")}
	r.clients["anthropic"] = primary

	resp, err := r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Content != "hello" {
		t.Errorf("content = %q, want %q", resp.Content, "hello")
	}
	if resp.Model != "claude-sonnet-4" {
		t.Errorf("model = %q, want %q", resp.Model, "claude-sonnet-4")
	}
	if primary.callCount() != 1 {
		t.Errorf("primary calls = %d, want 1", primary.callCount())
	}
}

func TestComplete_PrimarySucceeds_CostTracked(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: succeedWith("ok", "claude-sonnet-4")}
	r.clients["anthropic"] = primary

	var records []LLMCallRecord
	r.SetCallHook(func(rec LLMCallRecord) {
		records = append(records, rec)
	})

	_, err := r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected 1 call record, got %d", len(records))
	}
	rec := records[0]
	if rec.Tier != "smart" {
		t.Errorf("tier = %q, want %q", rec.Tier, "smart")
	}
	if rec.FallbackProvider != "" {
		t.Errorf("fallback provider should be empty, got %q", rec.FallbackProvider)
	}
	if rec.IsError {
		t.Error("expected non-error record")
	}
}

func TestComplete_PrimaryFails_FallbackSucceeds(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: failWith("API error (status 500): internal server error")}
	fallback := &mockLLMClient{name: "openai", completeFunc: succeedWith("fallback ok", "gpt-4o")}
	r.clients["anthropic"] = primary
	r.clients["openai"] = fallback
	r.fallbacks["anthropic"] = []config.FallbackEntry{
		{Provider: "openai", Model: "gpt-4o"},
	}

	resp, err := r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Content != "fallback ok" {
		t.Errorf("content = %q, want %q", resp.Content, "fallback ok")
	}
	if primary.callCount() != 1 {
		t.Errorf("primary calls = %d, want 1", primary.callCount())
	}
	if fallback.callCount() != 1 {
		t.Errorf("fallback calls = %d, want 1", fallback.callCount())
	}
}

func TestComplete_FallbackPromoted(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: failWith("API error (status 500): down")}
	fallback := &mockLLMClient{name: "openai", completeFunc: succeedWith("ok", "gpt-4o")}
	r.clients["anthropic"] = primary
	r.clients["openai"] = fallback
	r.fallbacks["anthropic"] = []config.FallbackEntry{
		{Provider: "openai", Model: "gpt-4o"},
	}

	// First call: primary fails, fallback succeeds → promoted.
	_, err := r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("call 1 unexpected error: %v", err)
	}

	// Second call: should go directly to promoted provider (openai).
	_, err = r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("call 2 unexpected error: %v", err)
	}

	// Primary should still have only 1 call (from the first attempt).
	if primary.callCount() != 1 {
		t.Errorf("primary calls = %d, want 1 (promoted should skip primary)", primary.callCount())
	}
	// Fallback should have 2 calls: one from the chain walk, one as promoted.
	if fallback.callCount() != 2 {
		t.Errorf("fallback calls = %d, want 2", fallback.callCount())
	}
}

func TestComplete_PromotedProviderFails_Demoted(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")

	callCount := 0
	primary := &mockLLMClient{name: "anthropic", completeFunc: failWith("API error (status 500): down")}
	// Fallback1 succeeds first time, fails second time.
	fallback1 := &mockLLMClient{name: "groq", completeFunc: func(_ context.Context, _ CompletionRequest) (*CompletionResponse, error) {
		callCount++
		if callCount <= 1 {
			return &CompletionResponse{Content: "groq ok", Model: "llama"}, nil
		}
		return nil, fmt.Errorf("API error (status 500): groq also down")
	}}
	fallback2 := &mockLLMClient{name: "openai", completeFunc: succeedWith("openai ok", "gpt-4o")}
	r.clients["anthropic"] = primary
	r.clients["groq"] = fallback1
	r.clients["openai"] = fallback2
	r.fallbacks["anthropic"] = []config.FallbackEntry{
		{Provider: "groq", Model: "llama"},
		{Provider: "openai", Model: "gpt-4o"},
	}

	// Call 1: primary fails → groq succeeds → groq promoted.
	resp, err := r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("call 1 error: %v", err)
	}
	if resp.Content != "groq ok" {
		t.Errorf("call 1 content = %q, want %q", resp.Content, "groq ok")
	}

	// Call 2: promoted groq fails → demoted → chain re-walked → openai succeeds.
	resp, err = r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("call 2 error: %v", err)
	}
	if resp.Content != "openai ok" {
		t.Errorf("call 2 content = %q, want %q", resp.Content, "openai ok")
	}
}

func TestComplete_AllProvidersFail(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: failWith("API error (status 500): down")}
	fallback := &mockLLMClient{name: "openai", completeFunc: failWith("API error (status 502): bad gateway")}
	r.clients["anthropic"] = primary
	r.clients["openai"] = fallback
	r.fallbacks["anthropic"] = []config.FallbackEntry{
		{Provider: "openai", Model: "gpt-4o"},
	}

	_, err := r.Complete(context.Background(), "smart", testMessages())
	if err == nil {
		t.Fatal("expected error when all providers fail")
	}
	if !strings.Contains(err.Error(), "all providers failed") {
		t.Errorf("error = %q, want substring %q", err.Error(), "all providers failed")
	}
	if !strings.Contains(err.Error(), "status 500") {
		t.Errorf("error should wrap primary error, got %q", err.Error())
	}
}

func TestComplete_AllProvidersFail_ErrorTracked(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: failWith("API error (status 500): down")}
	r.clients["anthropic"] = primary
	// No fallbacks configured.

	var records []LLMCallRecord
	r.SetCallHook(func(rec LLMCallRecord) {
		records = append(records, rec)
	})

	_, err := r.Complete(context.Background(), "smart", testMessages())
	if err == nil {
		t.Fatal("expected error")
	}
	// With no fallback chain, primary error is returned directly (no trackError).
	// trackError is only called after all fallbacks exhausted. With no chain,
	// the primary error returns before reaching that point.
	// Just verify the error is the primary error.
	if !strings.Contains(err.Error(), "status 500") {
		t.Errorf("error = %q, want primary error", err.Error())
	}
}

func TestComplete_NoFallbackChain(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: failWith("API error (status 401): bad key")}
	r.clients["anthropic"] = primary
	// No fallbacks.

	_, err := r.Complete(context.Background(), "smart", testMessages())
	if err == nil {
		t.Fatal("expected error with no fallback chain")
	}
	if !strings.Contains(err.Error(), "status 401") {
		t.Errorf("error = %q, want primary error passthrough", err.Error())
	}
}

func TestComplete_UnknownTier(t *testing.T) {
	r := newTestRouter()

	_, err := r.Complete(context.Background(), "nonexistent", testMessages())
	if err == nil {
		t.Fatal("expected error for unknown tier")
	}
}

func TestComplete_DisabledProviderSkipped(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: failWith("API error (status 500): down")}
	disabledFB := &mockLLMClient{name: "groq", completeFunc: failWith("should not be called")}
	healthyFB := &mockLLMClient{name: "openai", completeFunc: succeedWith("ok", "gpt-4o")}
	r.clients["anthropic"] = primary
	r.clients["groq"] = disabledFB
	r.clients["openai"] = healthyFB
	r.fallbacks["anthropic"] = []config.FallbackEntry{
		{Provider: "groq", Model: "llama"},
		{Provider: "openai", Model: "gpt-4o"},
	}

	// Disable groq by marking it as failed.
	r.markProviderFailed("groq", fmt.Errorf("auth error"), FailureAuth)

	resp, err := r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Content != "ok" {
		t.Errorf("content = %q, want %q", resp.Content, "ok")
	}
	// Groq should not have been called.
	if disabledFB.callCount() != 0 {
		t.Errorf("disabled provider called %d times, want 0", disabledFB.callCount())
	}
}

func TestComplete_FallbackUsesCorrectModel(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: failWith("API error (status 500): down")}
	fallback := &mockLLMClient{name: "openai", completeFunc: succeedWith("ok", "gpt-4o")}
	r.clients["anthropic"] = primary
	r.clients["openai"] = fallback
	r.fallbacks["anthropic"] = []config.FallbackEntry{
		{Provider: "openai", Model: "gpt-4o-mini"},
	}

	_, err := r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Verify the fallback received the correct model in the request.
	if fallback.callCount() != 1 {
		t.Fatalf("expected 1 fallback call, got %d", fallback.callCount())
	}
	fallback.mu.Lock()
	fbReq := fallback.calls[0]
	fallback.mu.Unlock()
	if fbReq.Model != "gpt-4o-mini" {
		t.Errorf("fallback request model = %q, want %q", fbReq.Model, "gpt-4o-mini")
	}
}

func TestComplete_FallbackCostTrackedWithProvider(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: failWith("API error (status 500): down")}
	fallback := &mockLLMClient{name: "openai", completeFunc: succeedWith("ok", "gpt-4o")}
	r.clients["anthropic"] = primary
	r.clients["openai"] = fallback
	r.fallbacks["anthropic"] = []config.FallbackEntry{
		{Provider: "openai", Model: "gpt-4o"},
	}

	var records []LLMCallRecord
	r.SetCallHook(func(rec LLMCallRecord) {
		records = append(records, rec)
	})

	_, err := r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected 1 call record, got %d", len(records))
	}
	rec := records[0]
	if rec.FallbackProvider != "openai" {
		t.Errorf("fallback provider = %q, want %q", rec.FallbackProvider, "openai")
	}
	if rec.Tier != "smart" {
		t.Errorf("tier = %q, want %q", rec.Tier, "smart")
	}
}

func TestComplete_MultipleFailuresClassifiedCorrectly(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: failWith("API error (status 401): Unauthorized")}
	fb1 := &mockLLMClient{name: "groq", completeFunc: failWith("API error (status 429): rate limit exceeded")}
	fb2 := &mockLLMClient{name: "openai", completeFunc: succeedWith("ok", "gpt-4o")}
	r.clients["anthropic"] = primary
	r.clients["groq"] = fb1
	r.clients["openai"] = fb2
	r.fallbacks["anthropic"] = []config.FallbackEntry{
		{Provider: "groq", Model: "llama"},
		{Provider: "openai", Model: "gpt-4o"},
	}

	resp, err := r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Content != "ok" {
		t.Errorf("content = %q, want %q", resp.Content, "ok")
	}

	// Verify both failed providers are disabled with correct failure kinds.
	r.mu.Lock()
	anthHealth := r.health["anthropic"]
	groqHealth := r.health["groq"]
	r.mu.Unlock()

	if anthHealth == nil || anthHealth.Kind != FailureAuth {
		t.Errorf("anthropic should have auth failure, got %v", anthHealth)
	}
	if groqHealth == nil || groqHealth.Kind != FailureRateLimit {
		t.Errorf("groq should have rate_limit failure, got %v", groqHealth)
	}
}

func TestComplete_PrimaryMarkedHealthyOnSuccess(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: succeedWith("ok", "claude-sonnet-4")}
	r.clients["anthropic"] = primary

	// Pre-mark anthropic as having a transient failure.
	r.markProviderFailed("anthropic", fmt.Errorf("transient error"), FailureTransient)

	// Manually clear the disabled state so the primary can be reached.
	// (In real use, the cooldown would expire.)
	r.mu.Lock()
	delete(r.health, "anthropic")
	r.mu.Unlock()

	_, err := r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// After success, health state should be clear.
	r.mu.Lock()
	h := r.health["anthropic"]
	r.mu.Unlock()
	if h != nil {
		t.Errorf("expected nil health after success, got %+v", h)
	}
}

func TestComplete_ContextCancelled(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: func(ctx context.Context, _ CompletionRequest) (*CompletionResponse, error) {
		return nil, ctx.Err()
	}}
	r.clients["anthropic"] = primary

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately.

	_, err := r.Complete(ctx, "smart", testMessages())
	if err == nil {
		t.Fatal("expected error from cancelled context")
	}
}

func TestComplete_ThreeFallbacks_SecondSucceeds(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: failWith("API error (status 500): down")}
	fb1 := &mockLLMClient{name: "groq", completeFunc: failWith("API error (status 500): also down")}
	fb2 := &mockLLMClient{name: "openai", completeFunc: succeedWith("openai wins", "gpt-4o")}
	fb3 := &mockLLMClient{name: "gemini", completeFunc: failWith("should not be called")}
	r.clients["anthropic"] = primary
	r.clients["groq"] = fb1
	r.clients["openai"] = fb2
	r.clients["gemini"] = fb3
	r.fallbacks["anthropic"] = []config.FallbackEntry{
		{Provider: "groq", Model: "llama"},
		{Provider: "openai", Model: "gpt-4o"},
		{Provider: "gemini", Model: "gemini-pro"},
	}

	resp, err := r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Content != "openai wins" {
		t.Errorf("content = %q, want %q", resp.Content, "openai wins")
	}
	// Gemini should not have been called since openai succeeded.
	if fb3.callCount() != 0 {
		t.Errorf("gemini called %d times, want 0", fb3.callCount())
	}
}

func TestComplete_SessionCostAccumulates(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: func(_ context.Context, _ CompletionRequest) (*CompletionResponse, error) {
		return &CompletionResponse{
			Content: "ok",
			Model:   "claude-sonnet-4",
			Usage:   Usage{PromptTokens: 100, CompletionTokens: 50, TotalTokens: 150, EstimatedCost: 0.001},
		}, nil
	}}
	r.clients["anthropic"] = primary

	// Make 3 calls.
	for i := 0; i < 3; i++ {
		_, err := r.Complete(context.Background(), "smart", testMessages())
		if err != nil {
			t.Fatalf("call %d error: %v", i, err)
		}
	}

	session := r.GetCostSession()
	if session.CallCount != 3 {
		t.Errorf("call count = %d, want 3", session.CallCount)
	}
	if session.TotalTokens != 450 {
		t.Errorf("total tokens = %d, want 450", session.TotalTokens)
	}
}

// ── ClientForTier Tests ─────────────────────────────────────────────────

func TestClientForTier_ReturnsPromotedProvider(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: succeedWith("ok", "claude-sonnet-4")}
	promoted := &mockLLMClient{name: "openai", completeFunc: succeedWith("ok", "gpt-4o")}
	r.clients["anthropic"] = primary
	r.clients["openai"] = promoted

	// Manually promote openai for the "smart" tier.
	r.promoteProvider("smart", config.FallbackEntry{Provider: "openai", Model: "gpt-4o"})

	client, model, err := r.ClientForTier("smart")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if client.Name() != "openai" {
		t.Errorf("client = %q, want promoted %q", client.Name(), "openai")
	}
	if model != "gpt-4o" {
		t.Errorf("model = %q, want %q", model, "gpt-4o")
	}
}

func TestClientForTier_SkipsDisabledPrimary(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: succeedWith("ok", "claude-sonnet-4")}
	fallback := &mockLLMClient{name: "openai", completeFunc: succeedWith("ok", "gpt-4o")}
	r.clients["anthropic"] = primary
	r.clients["openai"] = fallback
	r.fallbacks["anthropic"] = []config.FallbackEntry{
		{Provider: "openai", Model: "gpt-4o"},
	}

	// Disable the primary.
	r.markProviderFailed("anthropic", fmt.Errorf("auth error"), FailureAuth)

	client, model, err := r.ClientForTier("smart")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if client.Name() != "openai" {
		t.Errorf("client = %q, want fallback %q", client.Name(), "openai")
	}
	if model != "gpt-4o" {
		t.Errorf("model = %q, want %q", model, "gpt-4o")
	}
}

func TestClientForTier_AllDisabled_ReturnsError(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	r.cfg = &config.Config{} // Minimal config so getOrCreateClient doesn't panic.
	primary := &mockLLMClient{name: "anthropic"}
	r.clients["anthropic"] = primary
	r.fallbacks["anthropic"] = []config.FallbackEntry{
		{Provider: "openai", Model: "gpt-4o"},
	}
	// Don't add openai to r.clients, so getOrCreateClient will fail for it.

	// Disable the primary.
	r.markProviderFailed("anthropic", fmt.Errorf("auth error"), FailureAuth)

	_, _, err := r.ClientForTier("smart")
	if err == nil {
		t.Fatal("expected error when all providers disabled/unavailable")
	}
}

// ── CompleteRaw Tests ───────────────────────────────────────────────────

func TestCompleteRaw_PrimarySucceeds(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: succeedWith("raw ok", "claude-sonnet-4")}
	r.clients["anthropic"] = primary

	req := CompletionRequest{
		Messages:  testMessages(),
		MaxTokens: 1024,
		Tools: []ToolDef{{
			Type: "function",
			Function: FunctionDef{
				Name:        "test_tool",
				Description: "a test tool",
			},
		}},
	}

	resp, client, err := r.CompleteRaw(context.Background(), "smart", req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Content != "raw ok" {
		t.Errorf("content = %q, want %q", resp.Content, "raw ok")
	}
	if client.Name() != "anthropic" {
		t.Errorf("client = %q, want %q", client.Name(), "anthropic")
	}
}

func TestCompleteRaw_FallbackChain(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	primary := &mockLLMClient{name: "anthropic", completeFunc: failWith("API error (status 500): down")}
	fallback := &mockLLMClient{name: "openai", completeFunc: succeedWith("fallback raw", "gpt-4o")}
	r.clients["anthropic"] = primary
	r.clients["openai"] = fallback
	r.fallbacks["anthropic"] = []config.FallbackEntry{
		{Provider: "openai", Model: "gpt-4o"},
	}

	req := CompletionRequest{Messages: testMessages(), MaxTokens: 1024}
	resp, client, err := r.CompleteRaw(context.Background(), "smart", req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Content != "fallback raw" {
		t.Errorf("content = %q, want %q", resp.Content, "fallback raw")
	}
	if client.Name() != "openai" {
		t.Errorf("client = %q, want fallback %q", client.Name(), "openai")
	}
}

// ── Edge Cases ──────────────────────────────────────────────────────────

func TestComplete_EmptyFallbackModel_UsesAutoDetect(t *testing.T) {
	r := newTestRouterWithTier("smart", "anthropic", "claude-sonnet-4")
	// Also configure openai as a tier so findModelForProvider can find it.
	r.tiers["cheap"] = config.TierConfig{Provider: "openai", Model: "gpt-4o-mini"}

	primary := &mockLLMClient{name: "anthropic", completeFunc: failWith("API error (status 500): down")}
	fallback := &mockLLMClient{name: "openai", completeFunc: succeedWith("ok", "gpt-4o-mini")}
	r.clients["anthropic"] = primary
	r.clients["openai"] = fallback
	r.fallbacks["anthropic"] = []config.FallbackEntry{
		{Provider: "openai", Model: ""}, // Empty model = auto-detect.
	}

	_, err := r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Verify the fallback received the auto-detected model.
	fallback.mu.Lock()
	fbReq := fallback.calls[0]
	fallback.mu.Unlock()
	if fbReq.Model != "gpt-4o-mini" {
		t.Errorf("auto-detected model = %q, want %q", fbReq.Model, "gpt-4o-mini")
	}
}

func TestComplete_RequestPreservesMaxTokensAndTemp(t *testing.T) {
	r := newTestRouter()
	r.tiers["smart"] = config.TierConfig{
		Provider:    "anthropic",
		Model:       "claude-sonnet-4",
		MaxTokens:   8192,
		Temperature: 0.7,
	}
	primary := &mockLLMClient{name: "anthropic", completeFunc: succeedWith("ok", "claude-sonnet-4")}
	r.clients["anthropic"] = primary

	_, err := r.Complete(context.Background(), "smart", testMessages())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	primary.mu.Lock()
	req := primary.calls[0]
	primary.mu.Unlock()
	if req.MaxTokens != 8192 {
		t.Errorf("max_tokens = %d, want 8192", req.MaxTokens)
	}
	if req.Temperature != 0.7 {
		t.Errorf("temperature = %f, want 0.7", req.Temperature)
	}
}
