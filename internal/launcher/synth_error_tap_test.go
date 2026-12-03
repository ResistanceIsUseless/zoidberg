package launcher

import (
	"strings"
	"testing"
)

// authFailedLine is the exact stream-json line claude emits when
// ANTHROPIC_API_KEY is rejected (captured from a live repro on
// 2026-06-24). Model="<synthetic>" + top-level error=authentication_failed
// is the signature the tap keys on.
const authFailedLine = `{"type":"assistant","message":{"id":"e411e6d0-f0f2-4820-935b-0d32e1888a20","container":null,"model":"<synthetic>","role":"assistant","stop_reason":"stop_sequence","stop_sequence":"","type":"message","usage":{"input_tokens":0,"output_tokens":0},"content":[{"type":"text","text":"Invalid API key · Fix external API key"}]},"parent_tool_use_id":null,"session_id":"x","uuid":"y","error":"authentication_failed"}`

// resultIsErrorLine is the matching `result` event claude emits as the
// final stream entry on auth failure. The tap should fall back to this
// when no assistant turn has been seen first.
const resultIsErrorLine = `{"type":"result","subtype":"success","is_error":true,"duration_ms":177,"result":"Invalid API key · Fix external API key","session_id":"x","uuid":"y"}`

func TestSynthErrorTapCapturesAuthFailedAssistantTurn(t *testing.T) {
	tap := newSynthErrorTap()
	// Write in two chunks to exercise the line-buffering: claude doesn't
	// guarantee a single Write() per stream-json line.
	mid := len(authFailedLine) / 2
	if _, err := tap.Write([]byte(authFailedLine[:mid])); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	if _, err := tap.Write([]byte(authFailedLine[mid:] + "\n")); err != nil {
		t.Fatalf("write 2: %v", err)
	}

	got := tap.last()
	if !strings.Contains(got, "Invalid API key") {
		t.Errorf("tap.last(): want substring %q, got %q", "Invalid API key", got)
	}
	// Top-level error code should be prepended when distinct from text.
	if !strings.Contains(got, "authentication_failed") {
		t.Errorf("tap.last(): want substring %q, got %q", "authentication_failed", got)
	}
	if sfx := tap.suffix(); !strings.HasPrefix(sfx, " (claude: ") {
		t.Errorf("tap.suffix(): want ` (claude: …)` prefix, got %q", sfx)
	}
}

func TestSynthErrorTapFallsBackToResultIsError(t *testing.T) {
	tap := newSynthErrorTap()
	if _, err := tap.Write([]byte(resultIsErrorLine + "\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := tap.last(); !strings.Contains(got, "Invalid API key") {
		t.Errorf("tap.last(): want substring %q, got %q", "Invalid API key", got)
	}
}

func TestSynthErrorTapIgnoresNormalAssistantTurns(t *testing.T) {
	tap := newSynthErrorTap()
	normal := `{"type":"assistant","message":{"model":"claude-sonnet-4-6","role":"assistant","content":[{"type":"text","text":"pong"}]}}` + "\n"
	if _, err := tap.Write([]byte(normal)); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := tap.last(); got != "" {
		t.Errorf("tap.last(): want empty, got %q", got)
	}
	if sfx := tap.suffix(); sfx != "" {
		t.Errorf("tap.suffix(): want empty, got %q", sfx)
	}
}

func TestSynthErrorTapIgnoresNonJSONNoise(t *testing.T) {
	tap := newSynthErrorTap()
	// Lines that don't start with `{` (e.g. stderr-bleed, blank lines)
	// must not panic or corrupt state.
	for _, s := range []string{
		"",
		"\n",
		"some plaintext\n",
		"  whitespace prefix doesn't get parsed\n",
		authFailedLine + "\n", // valid one at the end
	} {
		if _, err := tap.Write([]byte(s)); err != nil {
			t.Fatalf("write %q: %v", s, err)
		}
	}
	if got := tap.last(); !strings.Contains(got, "Invalid API key") {
		t.Errorf("tap.last(): want %q, got %q", "Invalid API key", got)
	}
}
