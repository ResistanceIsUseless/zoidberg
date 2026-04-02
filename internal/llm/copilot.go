package llm

// CopilotClient implements LLMClient for GitHub Copilot's chat completions API.
//
// Authentication resolves a GitHub token from:
//  1. GITHUB_TOKEN env var (if set)
//  2. `gh auth token` command output (GitHub CLI)
//
// The token is exchanged for a short-lived Copilot session token via
// https://api.github.com/copilot_internal/v2/token, which is then used
// as Bearer auth for chat completions requests.
//
// Config example:
//
//	llm:
//	  providers:
//	    copilot:
//	      # no api_key needed — reads from gh CLI
//	  tiers:
//	    smart:
//	      provider: copilot
//	      model: "claude-sonnet-4"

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
	"strings"
	"sync"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
)

const (
	copilotTokenURL       = "https://api.github.com/copilot_internal/v2/token"
	copilotCompletionsURL = "https://api.githubcopilot.com/chat/completions"
)

// copilotSessionToken is a short-lived token for Copilot API access.
type copilotSessionToken struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"` // Unix seconds
}

// CopilotClient talks to GitHub Copilot's OpenAI-compatible chat completions API.
type CopilotClient struct {
	ghToken    string // GitHub PAT or OAuth token from gh CLI
	mu         sync.Mutex
	sessionTok *copilotSessionToken
	http       *http.Client
	baseURL    string // override for testing; default: copilotCompletionsURL
}

// NewCopilotClient creates a GitHub Copilot provider client.
// Resolves GitHub token from config api_key, GITHUB_TOKEN env, or `gh auth token`.
func NewCopilotClient(cfg config.ProviderConfig) (*CopilotClient, error) {
	token := cfg.APIKey
	if token == "" {
		token = os.Getenv("GITHUB_TOKEN")
	}
	if token == "" {
		// Try gh CLI.
		out, err := exec.Command("gh", "auth", "token").Output()
		if err != nil {
			return nil, fmt.Errorf("copilot: no GitHub token found (set GITHUB_TOKEN or run 'gh auth login'): %w", err)
		}
		token = strings.TrimSpace(string(out))
	}
	if token == "" {
		return nil, fmt.Errorf("copilot: empty GitHub token")
	}

	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = copilotCompletionsURL
	}

	log.Printf("[copilot] initialized (token: %s...)", token[:min(8, len(token))])

	return &CopilotClient{
		ghToken: token,
		baseURL: baseURL,
		http: &http.Client{
			Timeout: 120 * time.Second,
		},
	}, nil
}

func (c *CopilotClient) Name() string          { return "copilot" }
func (c *CopilotClient) SupportsToolUse() bool { return true }

// getSessionToken returns a valid Copilot session token, refreshing if needed.
func (c *CopilotClient) getSessionToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Return cached if still valid (with 60s buffer).
	if c.sessionTok != nil && time.Now().Unix()+60 < c.sessionTok.ExpiresAt {
		return c.sessionTok.Token, nil
	}

	// Exchange GitHub token for Copilot session token.
	req, err := http.NewRequestWithContext(ctx, "GET", copilotTokenURL, nil)
	if err != nil {
		return "", fmt.Errorf("create token request: %w", err)
	}
	req.Header.Set("Authorization", "token "+c.ghToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Editor-Version", "zoidberg/1.0")
	req.Header.Set("Editor-Plugin-Version", "zoidberg/1.0")

	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("token exchange request: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	if resp.StatusCode != 200 {
		return "", fmt.Errorf("token exchange failed (status %d): %s", resp.StatusCode, string(body))
	}

	var tok copilotSessionToken
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", fmt.Errorf("parse token response: %w", err)
	}

	if tok.Token == "" {
		return "", fmt.Errorf("empty session token in response")
	}

	c.sessionTok = &tok
	log.Printf("[copilot] session token acquired (expires %s)",
		time.Unix(tok.ExpiresAt, 0).Format(time.RFC3339))

	return tok.Token, nil
}

// Complete sends a chat completion request to the Copilot API.
// Uses OpenAI-compatible format with Copilot session token auth.
func (c *CopilotClient) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	sessionToken, err := c.getSessionToken(ctx)
	if err != nil {
		return nil, fmt.Errorf("copilot: %w", err)
	}

	// Build OpenAI-compatible request body.
	msgs := make([]openAIMessage, len(req.Messages))
	for i, m := range req.Messages {
		msgs[i] = openAIMessage{
			Role:       m.Role,
			Content:    m.Content,
			ToolCalls:  m.ToolCalls,
			ToolCallID: m.ToolCallID,
		}
	}

	body := openAIRequest{
		Model:       req.Model,
		Messages:    msgs,
		MaxTokens:   req.MaxTokens,
		Temperature: req.Temperature,
		Tools:       req.Tools,
	}

	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<(attempt-1)) * time.Second
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
		}

		httpReq, err := http.NewRequestWithContext(ctx, "POST", c.baseURL, bytes.NewReader(jsonBody))
		if err != nil {
			return nil, fmt.Errorf("create request: %w", err)
		}

		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Authorization", "Bearer "+sessionToken)
		httpReq.Header.Set("Editor-Version", "zoidberg/1.0")
		httpReq.Header.Set("Editor-Plugin-Version", "zoidberg/1.0")
		httpReq.Header.Set("Copilot-Integration-Id", "vscode-chat")
		httpReq.Header.Set("Openai-Intent", "conversation-panel")

		httpResp, err := c.http.Do(httpReq)
		if err != nil {
			lastErr = fmt.Errorf("http request: %w", err)
			continue
		}

		respBody, err := io.ReadAll(io.LimitReader(httpResp.Body, maxResponseBytes))
		httpResp.Body.Close()
		if err != nil {
			lastErr = fmt.Errorf("read response: %w", err)
			continue
		}

		// On 401, try refreshing session token.
		if httpResp.StatusCode == 401 && attempt == 0 {
			c.mu.Lock()
			c.sessionTok = nil // force refresh
			c.mu.Unlock()
			newToken, tokenErr := c.getSessionToken(ctx)
			if tokenErr == nil {
				sessionToken = newToken
			}
			lastErr = fmt.Errorf("API error (status 401): %s", string(respBody))
			continue
		}

		// Retry on transient errors.
		if httpResp.StatusCode == 429 || httpResp.StatusCode >= 500 {
			lastErr = fmt.Errorf("API error (status %d): %s", httpResp.StatusCode, string(respBody))
			continue
		}

		if httpResp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("API error (status %d): %s", httpResp.StatusCode, string(respBody))
		}

		var oaiResp openAIResponse
		if err := json.Unmarshal(respBody, &oaiResp); err != nil {
			return nil, fmt.Errorf("unmarshal response: %w", err)
		}

		if oaiResp.Error != nil {
			return nil, fmt.Errorf("API error: %s (%s)", oaiResp.Error.Message, oaiResp.Error.Type)
		}

		if len(oaiResp.Choices) == 0 {
			return nil, fmt.Errorf("no choices in response")
		}

		choice := oaiResp.Choices[0]
		cost := estimateCost(req.Model, oaiResp.Usage.PromptTokens, oaiResp.Usage.CompletionTokens)

		return &CompletionResponse{
			Content:      choice.Message.Content,
			ToolCalls:    choice.Message.ToolCalls,
			Model:        oaiResp.Model,
			FinishReason: choice.FinishReason,
			Usage: Usage{
				PromptTokens:     oaiResp.Usage.PromptTokens,
				CompletionTokens: oaiResp.Usage.CompletionTokens,
				TotalTokens:      oaiResp.Usage.TotalTokens,
				EstimatedCost:    cost,
			},
		}, nil
	}

	return nil, fmt.Errorf("copilot request failed after %d retries: %w", maxRetries, lastErr)
}
