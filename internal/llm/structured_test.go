package llm

import (
	"testing"
)

// TestFinding mimics the RawReviewFinding type from the agent package.
type TestFinding struct {
	EntityType string `json:"entity_type"`
	Value      string `json:"value"`
	Confidence string `json:"confidence"`
	Note       string `json:"note,omitempty"`
}

func TestParseJSONContent_Array(t *testing.T) {
	input := `[{"entity_type":"port","value":"443","confidence":"high"}]`
	result, err := parseJSONContent[[]TestFinding](input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result))
	}
	if result[0].Value != "443" {
		t.Errorf("value = %q, want '443'", result[0].Value)
	}
}

func TestParseJSONContent_SingleObjectWrappedAsArray(t *testing.T) {
	// Bug 7: LLM returns a single object instead of an array.
	input := `{"entity_type":"port","value":"443","confidence":"high","note":"open HTTPS"}`
	result, err := parseJSONContent[[]TestFinding](input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result))
	}
	if result[0].Value != "443" {
		t.Errorf("value = %q, want '443'", result[0].Value)
	}
	if result[0].Note != "open HTTPS" {
		t.Errorf("note = %q, want 'open HTTPS'", result[0].Note)
	}
}

func TestParseJSONContent_WrappedArray(t *testing.T) {
	// LLM wraps array in {"findings": [...]}
	input := `{"findings": [{"entity_type":"port","value":"80","confidence":"high"}]}`
	result, err := parseJSONContent[[]TestFinding](input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result))
	}
	if result[0].Value != "80" {
		t.Errorf("value = %q, want '80'", result[0].Value)
	}
}

func TestParseJSONContent_WrappedWithResults(t *testing.T) {
	// Another common LLM pattern: {"results": [...]}
	input := `{"results": [{"entity_type":"ip","value":"1.2.3.4","confidence":"high"}]}`
	result, err := parseJSONContent[[]TestFinding](input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result))
	}
	if result[0].Value != "1.2.3.4" {
		t.Errorf("value = %q, want '1.2.3.4'", result[0].Value)
	}
}

func TestParseJSONContent_MarkdownFences(t *testing.T) {
	input := "```json\n[{\"entity_type\":\"port\",\"value\":\"22\",\"confidence\":\"high\"}]\n```"
	result, err := parseJSONContent[[]TestFinding](input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result))
	}
	if result[0].Value != "22" {
		t.Errorf("value = %q, want '22'", result[0].Value)
	}
}

func TestParseJSONContent_SingleObject(t *testing.T) {
	// When T is a struct (not a slice), single objects should work normally.
	input := `{"entity_type":"port","value":"443","confidence":"high"}`
	result, err := parseJSONContent[TestFinding](input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Value != "443" {
		t.Errorf("value = %q, want '443'", result.Value)
	}
}

func TestParseJSONContent_EmptyArray(t *testing.T) {
	input := `[]`
	result, err := parseJSONContent[[]TestFinding](input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 0 {
		t.Errorf("expected empty array, got %d items", len(result))
	}
}

func TestParseJSONContent_WrappedMultiKey_NoUnwrap(t *testing.T) {
	// Object with multiple keys should NOT be unwrapped (ambiguous).
	input := `{"entity_type":"port","value":"443"}`
	_, err := parseJSONContent[[]TestFinding](input)
	// This should succeed by the single-object-to-array fallback.
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestUnwrapIfNeeded_NonSliceType(t *testing.T) {
	input := `{"entity_type":"port","value":"443"}`
	result := unwrapIfNeeded[TestFinding](input)
	if result != input {
		t.Errorf("should not modify non-slice input")
	}
}

func TestUnwrapIfNeeded_AlreadyArray(t *testing.T) {
	input := `[{"entity_type":"port"}]`
	result := unwrapIfNeeded[[]TestFinding](input)
	if result != input {
		t.Errorf("should not modify array input")
	}
}
