package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
)

// AnthropicClient implements LLMClient for the Anthropic Messages API.
type AnthropicClient struct {
	apiKey  string
	baseURL string
	http    *http.Client
}

// NewAnthropicClient creates an Anthropic provider client.
func NewAnthropicClient(cfg config.ProviderConfig) *AnthropicClient {
	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = "https://api.anthropic.com/v1"
	}
	return &AnthropicClient{
		apiKey:  cfg.APIKey,
		baseURL: baseURL,
		http: &http.Client{
			Timeout: 120 * time.Second,
		},
	}
}

func (c *AnthropicClient) Name() string          { return "anthropic" }
func (c *AnthropicClient) SupportsToolUse() bool { return true }

// Anthropic API types
type anthropicRequest struct {
	Model       string             `json:"model"`
	Messages    []anthropicMessage `json:"messages"`
	MaxTokens   int                `json:"max_tokens"`
	Temperature float64            `json:"temperature,omitempty"`
	System      string             `json:"system,omitempty"`
	Tools       []anthropicTool    `json:"tools,omitempty"`
}

type anthropicMessage struct {
	Role    string             `json:"role"`
	Content []anthropicContent `json:"content"`
}

type anthropicContent struct {
	Type      string          `json:"type"` // "text", "tool_use", "tool_result"
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`          // for tool_use
	Name      string          `json:"name,omitempty"`        // for tool_use
	Input     json.RawMessage `json:"input,omitempty"`       // for tool_use
	ToolUseID string          `json:"tool_use_id,omitempty"` // for tool_result
	Content   string          `json:"content,omitempty"`     // for tool_result (nested)
}

type anthropicTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputSchema Schema `json:"input_schema"`
}

type anthropicResponse struct {
	ID         string             `json:"id"`
	Type       string             `json:"type"`
	Role       string             `json:"role"`
	Content    []anthropicContent `json:"content"`
	Model      string             `json:"model"`
	StopReason string             `json:"stop_reason"`
	Usage      struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
	Error *struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// Complete sends a completion request to the Anthropic Messages API.
// Retries up to maxRetries times on transient errors (429, 5xx) with exponential backoff.
func (c *AnthropicClient) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	// Convert messages to Anthropic format.
	// Separate system message from the rest.
	var systemMsg string
	var msgs []anthropicMessage

	for _, m := range req.Messages {
		if m.Role == "system" {
			if systemMsg != "" {
				systemMsg += "\n\n" + m.Content
			} else {
				systemMsg = m.Content
			}
			continue
		}

		content := []anthropicContent{{Type: "text", Text: m.Content}}

		// Convert tool calls in assistant messages.
		if m.Role == "assistant" && len(m.ToolCalls) > 0 {
			content = nil
			if m.Content != "" {
				content = append(content, anthropicContent{Type: "text", Text: m.Content})
			}
			for _, tc := range m.ToolCalls {
				content = append(content, anthropicContent{
					Type:  "tool_use",
					ID:    tc.ID,
					Name:  tc.Function.Name,
					Input: json.RawMessage(tc.Function.Arguments),
				})
			}
		}

		// Convert tool result messages.
		if m.Role == "tool" {
			content = []anthropicContent{{
				Type:      "tool_result",
				ToolUseID: m.ToolCallID,
				Content:   m.Content,
			}}
			msgs = append(msgs, anthropicMessage{Role: "user", Content: content})
			continue
		}

		msgs = append(msgs, anthropicMessage{
			Role:    m.Role,
			Content: content,
		})
	}

	// Convert tools to Anthropic format.
	// Standard Anthropic Messages API uses {name, description, input_schema}
	// without a type field (type is only for server-provided tools like web_search).
	var tools []anthropicTool
	for _, t := range req.Tools {
		tools = append(tools, anthropicTool{
			Name:        t.Function.Name,
			Description: t.Function.Description,
			InputSchema: t.Function.Parameters,
		})
	}

	body := anthropicRequest{
		Model:       req.Model,
		Messages:    msgs,
		MaxTokens:   req.MaxTokens,
		Temperature: req.Temperature,
		System:      systemMsg,
		Tools:       tools,
	}

	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	url := c.baseURL + "/messages"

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
		httpReq.Header.Set("x-api-key", c.apiKey)
		httpReq.Header.Set("anthropic-version", "2023-06-01")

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
		if httpResp.StatusCode == 429 || httpResp.StatusCode >= 500 {
			lastErr = fmt.Errorf("API error (status %d): %s", httpResp.StatusCode, string(respBody))
			continue
		}

		if httpResp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("API error (status %d): %s", httpResp.StatusCode, string(respBody))
		}

		var antResp anthropicResponse
		if err := json.Unmarshal(respBody, &antResp); err != nil {
			return nil, fmt.Errorf("unmarshal response: %w", err)
		}

		if antResp.Error != nil {
			return nil, fmt.Errorf("API error: %s (%s)", antResp.Error.Message, antResp.Error.Type)
		}

		// Convert response back to our format.
		var contentText string
		var toolCalls []ToolCall

		for _, block := range antResp.Content {
			switch block.Type {
			case "text":
				contentText += block.Text
			case "tool_use":
				toolCalls = append(toolCalls, ToolCall{
					ID:   block.ID,
					Type: "function",
					Function: struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					}{
						Name:      block.Name,
						Arguments: string(block.Input),
					},
				})
			}
		}

		// Use response model (not request model) for costing — the API may route
		// to a different model version than requested.
		costModel := antResp.Model
		if costModel == "" {
			costModel = req.Model // fallback if response doesn't include model
		}
		cost := estimateCost(costModel, antResp.Usage.InputTokens, antResp.Usage.OutputTokens)

		return &CompletionResponse{
			Content:      contentText,
			ToolCalls:    toolCalls,
			Model:        antResp.Model,
			FinishReason: antResp.StopReason,
			Usage: Usage{
				PromptTokens:     antResp.Usage.InputTokens,
				CompletionTokens: antResp.Usage.OutputTokens,
				TotalTokens:      antResp.Usage.InputTokens + antResp.Usage.OutputTokens,
				EstimatedCost:    cost,
			},
		}, nil
	}

	return nil, fmt.Errorf("request failed after %d retries: %w", maxRetries, lastErr)
}
