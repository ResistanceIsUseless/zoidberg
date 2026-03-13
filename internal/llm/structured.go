package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
)

// CompleteStructured sends a completion request and unmarshals the
// response into the type T. It uses function calling when the provider
// supports it, otherwise falls back to JSON-in-prompt with schema
// injection and retry.
func CompleteStructured[T any](ctx context.Context, router *Router, tier string, messages []Message) (T, error) {
	var zero T

	client, model, err := router.ClientForTier(tier)
	if err != nil {
		return zero, err
	}

	tc := router.tiers[tier]

	if client.SupportsToolUse() {
		return completeViaFunctionCall[T](ctx, client, tc, model, messages)
	}
	return completeViaJSONFallback[T](ctx, client, tc, model, messages)
}

// completeViaFunctionCall uses the provider's tool/function calling
// to get structured output.
func completeViaFunctionCall[T any](ctx context.Context, client LLMClient, tc config.TierConfig, model string, messages []Message) (T, error) {
	var zero T

	// Generate a schema from the zero value of T.
	schema := schemaFor[T]()

	toolDef := ToolDef{
		Type: "function",
		Function: FunctionDef{
			Name:        "respond",
			Description: "Provide your structured response",
			Parameters:  schema,
		},
	}

	req := CompletionRequest{
		Model:       model,
		Messages:    messages,
		MaxTokens:   tc.MaxTokens,
		Temperature: tc.Temperature,
		Tools:       []ToolDef{toolDef},
	}

	resp, err := client.Complete(ctx, req)
	if err != nil {
		return zero, fmt.Errorf("function call: %w", err)
	}

	// Look for the tool call in the response.
	if len(resp.ToolCalls) == 0 {
		// Some models return the JSON in content instead.
		return parseJSONContent[T](resp.Content)
	}

	var result T
	if err := json.Unmarshal([]byte(resp.ToolCalls[0].Function.Arguments), &result); err != nil {
		return zero, fmt.Errorf("unmarshal tool call args: %w", err)
	}
	return result, nil
}

// completeViaJSONFallback injects a JSON schema into the system prompt
// and parses the response. Retries up to 3 times on parse failure.
func completeViaJSONFallback[T any](ctx context.Context, client LLMClient, tc config.TierConfig, model string, messages []Message) (T, error) {
	var zero T

	schema := schemaFor[T]()
	schemaJSON, _ := json.MarshalIndent(schema, "", "  ")

	// Prepend schema instruction to messages.
	schemaMsg := Message{
		Role: "system",
		Content: fmt.Sprintf(
			"You must respond with valid JSON matching this schema. No markdown, no explanation, just JSON.\n\nSchema:\n```json\n%s\n```",
			string(schemaJSON),
		),
	}

	augmented := append([]Message{schemaMsg}, messages...)

	req := CompletionRequest{
		Model:       model,
		Messages:    augmented,
		MaxTokens:   tc.MaxTokens,
		Temperature: tc.Temperature,
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		resp, err := client.Complete(ctx, req)
		if err != nil {
			return zero, fmt.Errorf("json fallback attempt %d: %w", attempt+1, err)
		}

		result, err := parseJSONContent[T](resp.Content)
		if err == nil {
			return result, nil
		}
		lastErr = err

		// Add retry context.
		req.Messages = append(req.Messages,
			Message{Role: "assistant", Content: resp.Content},
			Message{Role: "user", Content: fmt.Sprintf("Invalid JSON: %v. Please try again with valid JSON matching the schema.", err)},
		)
	}

	return zero, fmt.Errorf("json fallback failed after 3 attempts: %w", lastErr)
}

// parseJSONContent extracts JSON from a response that may contain markdown fences.
func parseJSONContent[T any](content string) (T, error) {
	var zero T

	// Strip markdown code fences if present.
	cleaned := content
	if idx := strings.Index(cleaned, "```json"); idx != -1 {
		cleaned = cleaned[idx+7:]
		if end := strings.Index(cleaned, "```"); end != -1 {
			cleaned = cleaned[:end]
		}
	} else if idx := strings.Index(cleaned, "```"); idx != -1 {
		cleaned = cleaned[idx+3:]
		if end := strings.Index(cleaned, "```"); end != -1 {
			cleaned = cleaned[:end]
		}
	}
	cleaned = strings.TrimSpace(cleaned)

	var result T
	if err := json.Unmarshal([]byte(cleaned), &result); err != nil {
		return zero, fmt.Errorf("parse JSON: %w (content: %.200s)", err, content)
	}
	return result, nil
}

// schemaFor generates a JSON Schema from the zero value of type T.
// This is a simplified generator — it handles struct fields with json
// tags and basic types. For production use, consider a schema generation
// library.
func schemaFor[T any]() Schema {
	var zero T
	return schemaFromValue(zero)
}

// schemaFromValue builds a Schema from a Go value using reflection-free
// JSON round-trip. We marshal the zero value and infer structure.
func schemaFromValue(v interface{}) Schema {
	data, err := json.Marshal(v)
	if err != nil {
		return Schema{Type: "object"}
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		// Not an object — probably a primitive.
		return inferType(v)
	}

	props := make(map[string]Schema)
	var required []string
	for key, val := range raw {
		props[key] = inferType(val)
		required = append(required, key)
	}

	return Schema{
		Type:       "object",
		Properties: props,
		Required:   required,
	}
}

func inferType(v interface{}) Schema {
	switch v.(type) {
	case float64:
		return Schema{Type: "number"}
	case bool:
		return Schema{Type: "boolean"}
	case string:
		return Schema{Type: "string"}
	case []interface{}:
		return Schema{Type: "array", Items: &Schema{Type: "string"}}
	case map[string]interface{}:
		return schemaFromValue(v)
	case nil:
		return Schema{Type: "string"}
	default:
		return Schema{Type: "string"}
	}
}
