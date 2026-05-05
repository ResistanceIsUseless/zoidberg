package operator

import (
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
)

func TestToolDefs_HasExpectedTools(t *testing.T) {
	defs := ToolDefs()
	if len(defs) < 12 {
		t.Errorf("expected at least 12 tool definitions, got %d", len(defs))
	}

	names := make(map[string]bool)
	for _, td := range defs {
		names[td.Function.Name] = true
	}

	required := []string{
		"list_tools", "run_tool",
		"list_chains", "run_chain",
		"run_scan", "scan_status",
		"query_findings", "check_services",
		"list_sessions", "session_details",
		"list_skills", "show_config",
	}
	for _, name := range required {
		if !names[name] {
			t.Errorf("missing required tool definition: %s", name)
		}
	}
}

func TestOperator_NewAndReset(t *testing.T) {
	// Can't test full Chat without an LLM, but we can test construction and reset.
	op := New(nil, &Deps{})

	if op.MessageCount() != 1 {
		t.Errorf("expected 1 message (system prompt), got %d", op.MessageCount())
	}

	// Simulate adding messages.
	op.messages = append(op.messages, message("user", "hello"))
	op.messages = append(op.messages, message("assistant", "hi"))

	if op.MessageCount() != 3 {
		t.Errorf("expected 3 messages, got %d", op.MessageCount())
	}

	op.Reset()
	if op.MessageCount() != 1 {
		t.Errorf("after reset, expected 1 message, got %d", op.MessageCount())
	}
}

func TestOperator_CompactHistory(t *testing.T) {
	op := New(nil, &Deps{})

	// Add 20 messages.
	for i := 0; i < 20; i++ {
		op.messages = append(op.messages, message("user", "msg"))
		op.messages = append(op.messages, message("assistant", "reply"))
	}

	total := op.MessageCount()
	if total != 41 { // 1 system + 40
		t.Fatalf("expected 41 messages, got %d", total)
	}

	op.CompactHistory(10)

	// Should be: system + summary + 10 recent = 12
	if op.MessageCount() != 12 {
		t.Errorf("after compact, expected 12 messages, got %d", op.MessageCount())
	}

	// System prompt should be preserved.
	if op.messages[0].Role != "system" {
		t.Error("first message should be system prompt after compact")
	}
}

func TestDispatch_UnknownTool(t *testing.T) {
	result := Dispatch(nil, &Deps{}, "nonexistent_tool", "{}")
	if result != "Unknown tool: nonexistent_tool" {
		t.Errorf("unexpected result: %s", result)
	}
}

func TestDispatch_ListSessions_NoDB(t *testing.T) {
	// With nil store, should return an error message (not panic).
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("dispatchListSessions panicked: %v", r)
		}
	}()
	// This will fail because store is nil, but shouldn't panic.
	_ = Dispatch(nil, &Deps{}, "list_sessions", `{"limit":5}`)
}

func message(role, content string) llm.Message {
	return llm.Message{Role: role, Content: content}
}
