package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
)

const (
	// maxResponseBytes limits API response body reads to 10MB.
	maxResponseBytes = 10 * 1024 * 1024
	// maxRetries is the number of retry attempts for transient failures.
	maxRetries = 3
)

// OpenAIClient implements LLMClient for OpenAI-compatible APIs.
// Covers: OpenAI, OpenRouter, Ollama, LM Studio, Groq, DeepSeek, Azure OpenAI.
type OpenAIClient struct {
	name            string
	apiKey          string
	baseURL         string
	apiVersion      string // non-empty triggers Azure mode: api-key header + ?api-version= query param
	http            *http.Client
	supportsToolUse bool
}

// NewOpenAIClient creates an OpenAI-compatible provider client.
func NewOpenAIClient(name string, cfg config.ProviderConfig) *OpenAIClient {
	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = "https://api.openai.com/v1"
	}

	// Default to true, but allow override via config
	supportsToolUse := true
	if cfg.SupportsToolUse != nil {
		supportsToolUse = *cfg.SupportsToolUse
	}

	return &OpenAIClient{
		name:            name,
		apiKey:          cfg.APIKey,
		baseURL:         baseURL,
		apiVersion:      cfg.APIVersion,
		supportsToolUse: supportsToolUse,
		http: &http.Client{
			Timeout: 120 * time.Second,
		},
	}
}

func (c *OpenAIClient) Name() string          { return c.name }
func (c *OpenAIClient) SupportsToolUse() bool { return c.supportsToolUse }

// openAIRequest is the request body for /v1/chat/completions.
type openAIRequest struct {
	Model       string          `json:"model"`
	Messages    []openAIMessage `json:"messages"`
	MaxTokens   int             `json:"max_tokens,omitempty"`
	Temperature float64         `json:"temperature"`
	Tools       []ToolDef       `json:"tools,omitempty"`
}

type openAIMessage struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

// openAIResponse is the response from /v1/chat/completions.
type openAIResponse struct {
	ID      string `json:"id"`
	Choices []struct {
		Index        int           `json:"index"`
		Message      openAIMessage `json:"message"`
		FinishReason string        `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
	Model string `json:"model"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error,omitempty"`
}

// Complete sends a chat completion request to the OpenAI-compatible API.
// Retries up to maxRetries times on transient errors (429, 5xx) with exponential backoff.
func (c *OpenAIClient) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	// Convert messages to OpenAI format.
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

	url := c.baseURL + "/chat/completions"
	if c.apiVersion != "" {
		url += "?api-version=" + c.apiVersion
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			// Exponential backoff: 1s, 2s, 4s.
			backoff := time.Duration(1<<(attempt-1)) * time.Second
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
		}

		httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(jsonBody))
		if err != nil {
			return nil, fmt.Errorf("create request: %w", err)
		}

		httpReq.Header.Set("Content-Type", "application/json")
		if c.apiKey != "" {
			if c.apiVersion != "" {
				// Azure OpenAI uses api-key header instead of Bearer token.
				httpReq.Header.Set("api-key", c.apiKey)
			} else {
				httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
			}
		}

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

		// Retry on transient errors (429 rate limit, 5xx server errors).
		// Azure model-router can return 404 transiently during scaling events.
		if httpResp.StatusCode == 429 || httpResp.StatusCode >= 500 ||
			(httpResp.StatusCode == 404 && c.apiVersion != "") {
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
		// Use response model for costing — the API may route to a different version.
		costModel := oaiResp.Model
		if costModel == "" {
			costModel = req.Model
		}
		cost := estimateCost(costModel, oaiResp.Usage.PromptTokens, oaiResp.Usage.CompletionTokens)

		// Log when the API returns a different model than requested (model routing).
		if oaiResp.Model != "" && oaiResp.Model != req.Model {
			log.Printf("[model-router] requested=%q actual=%q", req.Model, oaiResp.Model)
		}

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

	return nil, fmt.Errorf("request failed after %d retries: %w", maxRetries, lastErr)
}
