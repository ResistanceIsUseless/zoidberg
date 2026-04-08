package llm

// ClaudeAuthProvider reads OAuth tokens from Claude Code's credential store
// so users can run Zoidberg against Anthropic models without a separate API key.
//
// Credential resolution order:
//  1. macOS Keychain — looks for "Claude Code-credentials" entries
//  2. ~/.claude/.credentials.json — cross-platform fallback
//
// The resolved OAuth access_token is injected as a Bearer token into requests
// sent via the existing OpenAI-compatible client to the Anthropic API endpoint.
//
// To use this provider, set in config.yaml:
//
//	llm:
//	  providers:
//	    claude:
//	      base_url: "https://api.anthropic.com/v1"
//	      # no api_key needed — reads from Claude Code credentials
//	  tiers:
//	    smart:
//	      provider: claude
//	      model: "claude-opus-4-5"

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
)

// claudeCredentials mirrors the structure of ~/.claude/.credentials.json
// The key name varies by Claude Code version:
//   - Newer versions use "claudeAiOAuth" (capital O)
//   - Older / Keychain versions use "claudeAiOauth" (lowercase o)
//
// We handle both by trying both fields after JSON unmarshal.
type claudeCredentials struct {
	ClaudeAiOAuth *claudeOAuthToken `json:"claudeAiOAuth"` // newer
	ClaudeAiOauth *claudeOAuthToken `json:"claudeAiOauth"` // older / Keychain
}

// oauthToken returns whichever OAuth token field is populated.
func (c *claudeCredentials) oauthToken() *claudeOAuthToken {
	if c.ClaudeAiOAuth != nil {
		return c.ClaudeAiOAuth
	}
	return c.ClaudeAiOauth
}

type claudeOAuthToken struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	ExpiresAt    int64  `json:"expiresAt"` // Unix ms
	TokenType    string `json:"tokenType"`
}

// cachedToken holds a resolved token with an expiry.
type cachedToken struct {
	token     string
	expiresAt time.Time
}

// ClaudeAuthClient wraps AnthropicClient but injects Claude Code OAuth tokens
// via Authorization: Bearer instead of the x-api-key header.
type ClaudeAuthClient struct {
	inner    *AnthropicClient
	mu       sync.Mutex
	cached   *cachedToken
	credPath string
}

// NewClaudeAuthClient creates a client that uses Claude Code OAuth credentials.
func NewClaudeAuthClient(cfg config.ProviderConfig) *ClaudeAuthClient {
	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = "https://api.anthropic.com/v1"
	}

	// Build Anthropic client with placeholder key; token is injected per-request.
	inner := &AnthropicClient{
		apiKey:  "__claude_oauth__", // sentinel — replaced before each call
		baseURL: baseURL,
		http: &http.Client{
			Timeout: 120 * time.Second,
		},
	}

	return &ClaudeAuthClient{
		inner:    inner,
		credPath: claudeCredPath(),
	}
}

func (c *ClaudeAuthClient) Name() string          { return "claude" }
func (c *ClaudeAuthClient) SupportsToolUse() bool { return true }

// Complete sends a completion request using Claude Code OAuth credentials.
// It sets the apiKey field to the resolved OAuth token before delegating
// to the inner AnthropicClient.  AnthropicClient uses x-api-key, but since
// the Anthropic API also accepts Bearer tokens on the same header, we patch
// the header at send time by setting the inner apiKey field.
//
// Note: Anthropic's messages API accepts the OAuth token as a Bearer token
// via the Authorization header. We achieve this by using a custom transport
// that swaps x-api-key for Authorization: Bearer.
func (c *ClaudeAuthClient) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	token, err := c.resolveToken()
	if err != nil {
		return nil, fmt.Errorf("claude-auth: resolve token: %w", err)
	}

	// Set the OAuth token as the apiKey — the wrapped AnthropicClient sends
	// this as x-api-key, but Anthropic also accepts it via Bearer auth.
	// Swap the http.Client transport to inject the correct header.
	//
	// SAFETY: We hold the lock through the entire inner.Complete() call to
	// prevent a race where two goroutines interleave: goroutine A sets token A
	// then unlocks, goroutine B sets token B then unlocks, goroutine A calls
	// Complete() but inner now has token B. Serialization is acceptable here
	// because token resolution is cached and the HTTP call is the real bottleneck.
	c.mu.Lock()
	c.inner.apiKey = token
	c.inner.http = &http.Client{
		Timeout:   120 * time.Second,
		Transport: &bearerTransport{token: token},
	}
	resp, err := c.inner.Complete(ctx, req)
	c.mu.Unlock()

	return resp, err
}

// bearerTransport is an http.RoundTripper that replaces x-api-key with
// Authorization: Bearer, and injects the required Anthropic OAuth beta headers.
type bearerTransport struct {
	token string
}

func (t *bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Clone the request so we don't mutate the original.
	r := req.Clone(req.Context())
	r.Header.Del("x-api-key")
	r.Header.Set("Authorization", "Bearer "+t.token)
	r.Header.Set("anthropic-beta", "claude-code-20250219,oauth-2025-04-20")
	return http.DefaultTransport.RoundTrip(r)
}

// resolveToken returns a fresh OAuth access token, using cache when valid.
func (c *ClaudeAuthClient) resolveToken() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Return cached token if still valid with 60s buffer.
	if c.cached != nil && time.Now().Add(60*time.Second).Before(c.cached.expiresAt) {
		return c.cached.token, nil
	}

	// Attempt macOS Keychain first.
	if runtime.GOOS == "darwin" {
		if token, exp, err := readKeychainCredential(); err == nil {
			c.cached = &cachedToken{token: token, expiresAt: exp}
			log.Printf("[claude-auth] using token from macOS Keychain (expires %s)", exp.Format(time.RFC3339))
			return token, nil
		}
	}

	// Fall back to credentials file.
	creds, err := readCredentialsFile(c.credPath)
	if err != nil {
		return "", fmt.Errorf("claude-auth: no credentials found (run 'claude' to authenticate): %w", err)
	}

	if creds.oauthToken() == nil {
		return "", fmt.Errorf("claude-auth: credentials file exists but contains no OAuth token")
	}

	oauth := creds.oauthToken()
	expiresAt := time.UnixMilli(oauth.ExpiresAt)

	// Refresh if expired or within 60s.
	if time.Now().Add(60 * time.Second).After(expiresAt) {
		log.Printf("[claude-auth] token near expiry, attempting refresh via 'claude' CLI")
		if err := refreshWithCLI(); err != nil {
			log.Printf("[claude-auth] refresh failed: %v — proceeding with existing token", err)
		} else {
			// Re-read after refresh.
			if newCreds, newErr := readCredentialsFile(c.credPath); newErr == nil && newCreds.oauthToken() != nil {
				oauth = newCreds.oauthToken()
				expiresAt = time.UnixMilli(oauth.ExpiresAt)
			}
		}
	}

	c.cached = &cachedToken{token: oauth.AccessToken, expiresAt: expiresAt}
	log.Printf("[claude-auth] using token from credentials file (expires %s)", expiresAt.Format(time.RFC3339))
	return oauth.AccessToken, nil
}

// claudeCredPath returns the platform-specific path to .credentials.json.
func claudeCredPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".claude", ".credentials.json")
}

// readCredentialsFile parses ~/.claude/.credentials.json.
func readCredentialsFile(path string) (*claudeCredentials, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var creds claudeCredentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &creds, nil
}

// readKeychainCredential reads the Claude Code OAuth token from macOS Keychain.
// Returns the access token, its expiry time, and any error.
func readKeychainCredential() (string, time.Time, error) {
	out, err := exec.Command("security", "find-generic-password",
		"-s", "Claude Code-credentials",
		"-w",
	).Output()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("keychain lookup failed: %w", err)
	}

	raw := strings.TrimSpace(string(out))
	if raw == "" {
		return "", time.Time{}, fmt.Errorf("empty keychain entry")
	}

	var creds claudeCredentials
	if err := json.Unmarshal([]byte(raw), &creds); err != nil {
		return "", time.Time{}, fmt.Errorf("parse keychain entry: %w", err)
	}

	if creds.oauthToken() == nil {
		return "", time.Time{}, fmt.Errorf("no OAuth token in keychain entry")
	}

	return creds.oauthToken().AccessToken,
		time.UnixMilli(creds.oauthToken().ExpiresAt),
		nil
}

// refreshWithCLI runs the Claude CLI briefly to trigger a credential refresh.
func refreshWithCLI() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// `claude --version` is the least disruptive way to trigger a token refresh.
	cmd := exec.CommandContext(ctx, "claude", "--version")
	return cmd.Run()
}

// CheckClaudeAuthAvailable returns nil if Claude Code credentials are found
// and usable. Used during setup/eval to detect available auth methods.
func CheckClaudeAuthAvailable() error {
	// Try macOS Keychain.
	if runtime.GOOS == "darwin" {
		if _, _, err := readKeychainCredential(); err == nil {
			return nil
		}
	}

	// Try credentials file.
	path := claudeCredPath()
	creds, err := readCredentialsFile(path)
	if err != nil {
		return fmt.Errorf("credentials not found at %s: %w", path, err)
	}
	if creds.oauthToken() == nil {
		return fmt.Errorf("credentials file exists but has no OAuth token")
	}
	return nil
}

// openAIRequestWithBearer is a minimal chat completions request body
// that we send to Anthropic's OpenAI-compatible endpoint.
// Used for a lightweight liveness probe in eval mode.
type probeRequest struct {
	Model     string         `json:"model"`
	Messages  []probeMessage `json:"messages"`
	MaxTokens int            `json:"max_tokens"`
}
type probeMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ProbeClaudeAuth performs a minimal API call to verify the OAuth token works.
func ProbeClaudeAuth(model string) error {
	token, _, err := func() (string, time.Time, error) {
		if runtime.GOOS == "darwin" {
			if t, exp, err := readKeychainCredential(); err == nil {
				return t, exp, nil
			}
		}
		path := claudeCredPath()
		creds, err := readCredentialsFile(path)
		if err != nil {
			return "", time.Time{}, err
		}
		if creds.oauthToken() == nil {
			return "", time.Time{}, fmt.Errorf("no OAuth token")
		}
		return creds.oauthToken().AccessToken,
			time.UnixMilli(creds.oauthToken().ExpiresAt), nil
	}()
	if err != nil {
		return fmt.Errorf("no claude credentials: %w", err)
	}

	body, _ := json.Marshal(probeRequest{
		Model:     model,
		Messages:  []probeMessage{{Role: "user", Content: "hi"}},
		MaxTokens: 5,
	})

	req, _ := http.NewRequest("POST", "https://api.anthropic.com/v1/chat/completions", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("anthropic-beta", "claude-code-20250219,oauth-2025-04-20")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("probe request failed: %w", err)
	}
	defer resp.Body.Close()
	body2, _ := io.ReadAll(resp.Body)

	if resp.StatusCode >= 400 {
		return fmt.Errorf("probe returned %d: %s", resp.StatusCode, string(body2))
	}
	return nil
}
