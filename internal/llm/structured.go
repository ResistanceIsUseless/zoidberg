package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"reflect"
	"strconv"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
)

// CompleteStructured sends a completion request and unmarshals the
// response into the type T. It uses function calling when the provider
// supports it, otherwise falls back to JSON-in-prompt with schema
// injection and retry. All calls route through the Router for cost tracking
// and fallback chain support.
//
// Optional validators run after successful JSON parse. On validation failure
// the error is fed back to the LLM and the request is retried (up to the
// existing retry budget).
func CompleteStructured[T any](ctx context.Context, router *Router, tier string, messages []Message, validators ...func(T) error) (T, error) {
	var zero T

	client, _, err := router.ClientForTier(tier)
	if err != nil {
		return zero, err
	}

	tc := router.tiers[tier]

	if client.SupportsToolUse() {
		return completeViaFunctionCall[T](ctx, router, tc, tier, messages, validators...)
	}
	return completeViaJSONFallback[T](ctx, router, tc, tier, messages, validators...)
}

// completeViaFunctionCall uses the provider's tool/function calling
// to get structured output. Routes through Router.CompleteRaw() for
// fallback chain support.
func completeViaFunctionCall[T any](ctx context.Context, router *Router, tc config.TierConfig, tier string, messages []Message, validators ...func(T) error) (T, error) {
	var zero T

	// Generate a schema from the type T using reflection.
	schema := schemaFor[T]()

	// Anthropic (and most providers) require function parameters to be an
	// object schema at the top level. If the generated schema is an array
	// (e.g. T = []SomeStruct), wrap it in an object with a single "items" field.
	topSchema := schema
	isWrapped := false
	if schema.Type == "array" {
		topSchema = Schema{
			Type: "object",
			Properties: map[string]Schema{
				"items": schema,
			},
			Required: []string{"items"},
		}
		isWrapped = true
	}

	toolDef := ToolDef{
		Type: "function",
		Function: FunctionDef{
			Name:        "respond",
			Description: "Provide your structured response",
			Parameters:  topSchema,
		},
	}
	_ = isWrapped // used below when parsing

	req := CompletionRequest{
		Messages:    messages,
		MaxTokens:   tc.MaxTokens,
		Temperature: tc.Temperature,
		Tools:       []ToolDef{toolDef},
	}

	// Route through Router.CompleteRaw() for fallback chain support.
	resp, _, err := router.CompleteRaw(ctx, tier, req)
	if err != nil {
		// Don't retry if context is cancelled/timed out — no point making more calls.
		if ctx.Err() != nil {
			return zero, fmt.Errorf("structured output cancelled: %w", ctx.Err())
		}
		// If function calling fails entirely (e.g., all providers down),
		// fall back to JSON-in-prompt approach which doesn't send tool definitions.
		return completeViaJSONFallback[T](ctx, router, tc, tier, messages, validators...)
	}

	// Look for the tool call in the response.
	if len(resp.ToolCalls) == 0 {
		// Some models return the JSON in content instead of a tool call.
		result, parseErr := parseJSONContent[T](resp.Content)
		if parseErr != nil {
			// Content isn't valid JSON either (e.g., prose). Fall back to
			// the JSON-in-prompt approach for a clean retry.
			return completeViaJSONFallback[T](ctx, router, tc, tier, messages, validators...)
		}
		// Run validators on parsed content result.
		if valErr := runValidators(result, validators); valErr != nil {
			log.Printf("[llm] structured validation failed (function-call content path): %v", valErr)
			return completeViaJSONFallback[T](ctx, router, tc, tier,
				appendValidationFeedback(messages, resp.Content, valErr), validators...)
		}
		return result, nil
	}

	argsJSON := resp.ToolCalls[0].Function.Arguments

	// If we wrapped an array schema in an object, unwrap before parsing.
	if isWrapped {
		var wrapper struct {
			Items json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal([]byte(argsJSON), &wrapper); err == nil && len(wrapper.Items) > 0 {
			argsJSON = string(wrapper.Items)
		}
	}

	var result T
	coerced := coerceJSONTypes[T](argsJSON)
	if err := json.Unmarshal([]byte(coerced), &result); err != nil {
		// If T is a slice and the LLM returned a single object instead of an array,
		// wrap it in an array before giving up.
		t := reflect.TypeOf(result)
		if t != nil && t.Kind() == reflect.Slice && len(argsJSON) > 0 && argsJSON[0] == '{' {
			wrapped := "[" + argsJSON + "]"
			if err2 := json.Unmarshal([]byte(wrapped), &result); err2 == nil {
				if valErr := runValidators(result, validators); valErr != nil {
					log.Printf("[llm] structured validation failed (function-call wrapped): %v", valErr)
					return completeViaJSONFallback[T](ctx, router, tc, tier,
						appendValidationFeedback(messages, argsJSON, valErr), validators...)
				}
				return result, nil
			}
		}
		// Fall back to treating the whole args as the result.
		if err2 := json.Unmarshal([]byte(resp.ToolCalls[0].Function.Arguments), &result); err2 != nil {
			return zero, fmt.Errorf("unmarshal tool call args: %w", err)
		}
	}

	// Run validators on the successfully parsed result.
	if valErr := runValidators(result, validators); valErr != nil {
		log.Printf("[llm] structured validation failed (function-call): %v", valErr)
		return completeViaJSONFallback[T](ctx, router, tc, tier,
			appendValidationFeedback(messages, argsJSON, valErr), validators...)
	}
	return result, nil
}

// completeViaJSONFallback injects a JSON schema into the system prompt
// and parses the response. Retries up to 3 times on parse failure.
// Routes through Router.CompleteRaw() for fallback chain support.
// Failed attempts (empty content, parse errors, validation errors) are
// recorded via trackError for observability.
func completeViaJSONFallback[T any](ctx context.Context, router *Router, tc config.TierConfig, tier string, messages []Message, validators ...func(T) error) (T, error) {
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

	// Build a working copy of messages to avoid mutating the caller's slice.
	augmented := make([]Message, 0, len(messages)+4)
	augmented = append(augmented, schemaMsg)
	augmented = append(augmented, messages...)

	req := CompletionRequest{
		MaxTokens:   tc.MaxTokens,
		Temperature: tc.Temperature,
	}

	purpose := purposeFromCtx(ctx)
	promptHash := hashMessages(messages)

	var lastErr error
	emptyCount := 0
	for attempt := 0; attempt < 3; attempt++ {
		// Copy augmented into request so each retry doesn't alias.
		req.Messages = make([]Message, len(augmented))
		copy(req.Messages, augmented)

		// Route through CompleteRaw for fallback chain support.
		// Cost tracking is handled inside CompleteRaw.
		resp, _, err := router.CompleteRaw(ctx, tier, req)
		if err != nil {
			return zero, fmt.Errorf("json fallback attempt %d: %w", attempt+1, err)
		}

		// Bail early if the model keeps returning empty content — don't waste retries.
		if strings.TrimSpace(resp.Content) == "" {
			emptyCount++
			emptyErr := fmt.Errorf("structured json-fallback: empty response (attempt %d/%d, empty %d/3, purpose=%s)",
				attempt+1, 3, emptyCount, purpose)
			log.Printf("[llm] %v", emptyErr)
			router.trackError(ctx, tier, trackInfo{
				Model:          resp.Model,
				RequestedModel: tc.Model,
				PromptHash:     promptHash,
			}, emptyErr)
			if emptyCount >= 3 {
				return zero, fmt.Errorf("json fallback failed: model returned empty content %d times (purpose=%s)", emptyCount, purpose)
			}
			lastErr = emptyErr
			continue
		}

		result, err := parseJSONContent[T](resp.Content)
		if err == nil {
			// Run validators on the successfully parsed result.
			if valErr := runValidators(result, validators); valErr != nil {
				log.Printf("[llm] structured validation failed (json-fallback attempt %d): %v", attempt+1, valErr)
				router.trackError(ctx, tier, trackInfo{
					Model:          resp.Model,
					RequestedModel: tc.Model,
					PromptHash:     promptHash,
					ResponseText:   truncateResponse(resp.Content),
				}, fmt.Errorf("structured validation failed (attempt %d, purpose=%s): %w", attempt+1, purpose, valErr))
				lastErr = valErr
				augmented = append(augmented,
					Message{Role: "assistant", Content: resp.Content},
					Message{Role: "user", Content: fmt.Sprintf("Your previous response was invalid: %s. Try again.", valErr)},
				)
				continue
			}
			return result, nil
		}
		lastErr = err

		// Record parse failure.
		router.trackError(ctx, tier, trackInfo{
			Model:          resp.Model,
			RequestedModel: tc.Model,
			PromptHash:     promptHash,
			ResponseText:   truncateResponse(resp.Content),
		}, fmt.Errorf("structured json parse failed (attempt %d, purpose=%s): %w", attempt+1, purpose, err))

		// Add retry context to the working copy.
		augmented = append(augmented,
			Message{Role: "assistant", Content: resp.Content},
			Message{Role: "user", Content: fmt.Sprintf("Invalid JSON: %v. Please try again with valid JSON matching the schema.", err)},
		)
	}

	return zero, fmt.Errorf("json fallback failed after 3 attempts: %w", lastErr)
}

// runValidators runs all provided validators against a result.
// Returns the first error encountered, or nil if all pass.
func runValidators[T any](result T, validators []func(T) error) error {
	for _, validate := range validators {
		if err := validate(result); err != nil {
			return err
		}
	}
	return nil
}

// appendValidationFeedback creates a copy of messages with the LLM's response
// and a correction hint appended. Used to retry after validation failure.
func appendValidationFeedback(messages []Message, response string, valErr error) []Message {
	out := make([]Message, len(messages), len(messages)+2)
	copy(out, messages)
	return append(out,
		Message{Role: "assistant", Content: response},
		Message{Role: "user", Content: fmt.Sprintf("Your previous response was invalid: %s. Try again.", valErr)},
	)
}

// parseJSONContent extracts JSON from a response that may contain markdown fences.
// It also handles the common LLM mistake of returning a single object when an
// array is expected (e.g., {} instead of [{}]) — detects via reflect and wraps.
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

	// Handle wrapped responses: some LLMs return {"findings": [...]} or
	// {"results": [...]} when we just want the array. Try to unwrap if T is a slice.
	cleaned = unwrapIfNeeded[T](cleaned)

	// Coerce string-typed numbers/booleans to match the Go struct.
	cleaned = coerceJSONTypes[T](cleaned)

	var result T
	if err := json.Unmarshal([]byte(cleaned), &result); err != nil {
		// If T is a slice and the JSON is a single object, wrap it in an array.
		t := reflect.TypeOf(zero)
		if t != nil && t.Kind() == reflect.Slice && len(cleaned) > 0 && cleaned[0] == '{' {
			wrapped := "[" + cleaned + "]"
			if err2 := json.Unmarshal([]byte(wrapped), &result); err2 == nil {
				return result, nil
			}
		}
		return zero, fmt.Errorf("parse JSON: %w (content: %.200s)", err, content)
	}
	return result, nil
}

// unwrapIfNeeded checks if T is a slice type and the JSON is a wrapper object
// containing a single array field (e.g., {"findings": [...]}). If so, it extracts
// the array. This handles LLMs that wrap their response in a named container.
func unwrapIfNeeded[T any](cleaned string) string {
	var zero T
	t := reflect.TypeOf(zero)
	if t == nil || t.Kind() != reflect.Slice {
		return cleaned
	}

	// Only attempt unwrap if the JSON looks like an object, not an array.
	if len(cleaned) == 0 || cleaned[0] != '{' {
		return cleaned
	}

	// Try to parse as a generic object.
	var wrapper map[string]json.RawMessage
	if err := json.Unmarshal([]byte(cleaned), &wrapper); err != nil {
		return cleaned
	}

	// If the object has exactly one key and its value is an array, unwrap it.
	if len(wrapper) == 1 {
		for _, v := range wrapper {
			trimmed := strings.TrimSpace(string(v))
			if len(trimmed) > 0 && trimmed[0] == '[' {
				return trimmed
			}
		}
	}

	return cleaned
}

// schemaFor generates a JSON Schema from the type T using reflection.
// This correctly handles omitempty fields, pointer types, slices, and
// nested structs — unlike the old zero-value approach which lost fields.
func schemaFor[T any]() Schema {
	var zero T
	t := reflect.TypeOf(zero)
	// If T is a pointer, dereference to the underlying type.
	if t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	return schemaFromType(t)
}

// schemaFromType builds a Schema by walking a reflect.Type.
func schemaFromType(t reflect.Type) Schema {
	// Dereference pointers.
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}

	switch t.Kind() {
	case reflect.Struct:
		return schemaFromStruct(t)
	case reflect.Slice, reflect.Array:
		items := schemaFromType(t.Elem())
		return Schema{Type: "array", Items: &items}
	case reflect.Map:
		valSchema := schemaFromType(t.Elem())
		return Schema{Type: "object", AdditionalProperties: &valSchema}
	case reflect.String:
		return Schema{Type: "string"}
	case reflect.Bool:
		return Schema{Type: "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return Schema{Type: "integer"}
	case reflect.Float32, reflect.Float64:
		return Schema{Type: "number"}
	case reflect.Interface:
		// interface{} / any — can be anything
		return Schema{Type: "object"}
	default:
		return Schema{Type: "string"}
	}
}

// schemaFromStruct builds a Schema from a struct type, respecting json tags.
func schemaFromStruct(t reflect.Type) Schema {
	props := make(map[string]Schema)
	var required []string

	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if !field.IsExported() {
			continue
		}

		// Handle embedded structs.
		if field.Anonymous {
			embedded := schemaFromType(field.Type)
			if embedded.Type == "object" && embedded.Properties != nil {
				for k, v := range embedded.Properties {
					props[k] = v
				}
				required = append(required, embedded.Required...)
			}
			continue
		}

		tag := field.Tag.Get("json")
		if tag == "-" {
			continue
		}

		name, opts := parseJSONTag(tag)
		if name == "" {
			name = field.Name
		}

		fieldSchema := schemaFromType(field.Type)

		// Add description from a "description" struct tag if present.
		if desc := field.Tag.Get("description"); desc != "" {
			fieldSchema.Description = desc
		}

		// Add enum constraint from an "enum" struct tag if present.
		// Format: enum:"value1,value2,value3"
		if enumTag := field.Tag.Get("enum"); enumTag != "" {
			fieldSchema.Enum = strings.Split(enumTag, ",")
		}

		props[name] = fieldSchema

		// Field is required unless it has omitempty or is a pointer type.
		isOmitempty := strings.Contains(opts, "omitempty")
		isPointer := field.Type.Kind() == reflect.Ptr
		if !isOmitempty && !isPointer {
			required = append(required, name)
		}
	}

	return Schema{
		Type:       "object",
		Properties: props,
		Required:   required,
	}
}

// parseJSONTag splits a json struct tag into the field name and remaining options.
func parseJSONTag(tag string) (string, string) {
	if idx := strings.Index(tag, ","); idx != -1 {
		return tag[:idx], tag[idx+1:]
	}
	return tag, ""
}

// coerceJSONTypes fixes common LLM JSON type mismatches by walking the raw
// JSON and coercing values to match the target Go type T. Handles:
//   - string → number: "0.7" → 0.7 (when target field is float64/int)
//   - string → bool: "true" → true (when target field is bool)
//   - number → string: 42 → "42" (when target field is string)
//
// Returns the original JSON unchanged if coercion isn't needed or fails.
func coerceJSONTypes[T any](raw string) string {
	var zero T
	t := reflect.TypeOf(zero)
	if t == nil {
		return raw
	}
	// Only coerce object-shaped JSON against struct types.
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return raw
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return raw
	}

	changed := false
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if !field.IsExported() {
			continue
		}
		tag := field.Tag.Get("json")
		name, _ := parseJSONTag(tag)
		if name == "" || name == "-" {
			if name == "-" {
				continue
			}
			name = field.Name
		}

		rawVal, ok := obj[name]
		if !ok || len(rawVal) == 0 {
			continue
		}

		valStr := strings.TrimSpace(string(rawVal))
		fieldKind := field.Type.Kind()
		for fieldKind == reflect.Ptr {
			fieldKind = field.Type.Elem().Kind()
		}

		switch fieldKind {
		case reflect.Float32, reflect.Float64:
			// LLM returned "0.7" as a string — unquote it.
			if len(valStr) >= 2 && valStr[0] == '"' && valStr[len(valStr)-1] == '"' {
				inner := valStr[1 : len(valStr)-1]
				if _, err := strconv.ParseFloat(inner, 64); err == nil {
					obj[name] = json.RawMessage(inner)
					changed = true
				}
			}
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			if len(valStr) >= 2 && valStr[0] == '"' && valStr[len(valStr)-1] == '"' {
				inner := valStr[1 : len(valStr)-1]
				if _, err := strconv.ParseInt(inner, 10, 64); err == nil {
					obj[name] = json.RawMessage(inner)
					changed = true
				}
			}
		case reflect.Bool:
			if len(valStr) >= 2 && valStr[0] == '"' && valStr[len(valStr)-1] == '"' {
				inner := strings.ToLower(valStr[1 : len(valStr)-1])
				if inner == "true" || inner == "false" {
					obj[name] = json.RawMessage(inner)
					changed = true
				}
			}
		}
	}

	if !changed {
		return raw
	}
	fixed, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return string(fixed)
}
