package channel

import (
	"strings"
	"testing"
)

// TestSplitMarkdown_ShortPassThrough: text under maxLen should be returned
// as a single chunk untouched.
func TestSplitMarkdown_ShortPassThrough(t *testing.T) {
	in := "hello **world** — short message"
	got := splitMarkdown(in, 2000)
	if len(got) != 1 {
		t.Fatalf("expected 1 chunk, got %d", len(got))
	}
	if got[0] != in {
		t.Errorf("chunk mutated: %q", got[0])
	}
}

// TestSplitMarkdown_PrefersParagraphBreak: when a \n\n is available within
// the look-back window, the splitter should use it rather than a hard cut.
func TestSplitMarkdown_PrefersParagraphBreak(t *testing.T) {
	// 100-char paragraph, then \n\n, then 100-char paragraph.
	p1 := strings.Repeat("a", 100)
	p2 := strings.Repeat("b", 100)
	in := p1 + "\n\n" + p2

	got := splitMarkdown(in, 150)
	if len(got) != 2 {
		t.Fatalf("expected 2 chunks, got %d", len(got))
	}
	if !strings.HasSuffix(got[0], "\n\n") {
		t.Errorf("first chunk should end with \\n\\n; got tail %q", got[0][len(got[0])-4:])
	}
	if got[1] != p2 {
		t.Errorf("second chunk wrong: %q", got[1])
	}
}

// TestSplitMarkdown_LineBreakFallback: with no paragraph break, the
// splitter should fall back to a single \n.
func TestSplitMarkdown_LineBreakFallback(t *testing.T) {
	in := strings.Repeat("a", 100) + "\n" + strings.Repeat("b", 100)
	got := splitMarkdown(in, 150)
	if len(got) != 2 {
		t.Fatalf("expected 2 chunks, got %d", len(got))
	}
	if !strings.HasSuffix(got[0], "\n") {
		t.Errorf("first chunk should end with newline")
	}
}

// TestSplitMarkdown_ClosesAndReopensCodeFence: a code block that spans
// the boundary should be closed in the first chunk and reopened with
// the same language tag in the second.
func TestSplitMarkdown_ClosesAndReopensCodeFence(t *testing.T) {
	body := strings.Repeat("x\n", 100) // 200 bytes inside fence
	in := "intro line\n\n```go\n" + body + "```\nafter"

	got := splitMarkdown(in, 120)
	if len(got) < 2 {
		t.Fatalf("expected >= 2 chunks, got %d: %v", len(got), got)
	}
	// First chunk should end with a closing fence since we entered a fence
	// and didn't exit before split.
	if !strings.HasSuffix(strings.TrimRight(got[0], "\n"), "```") {
		t.Errorf("first chunk should close fence; tail=%q", tail(got[0], 20))
	}
	// Second chunk should reopen with ```go.
	if !strings.HasPrefix(got[1], "```go\n") {
		t.Errorf("second chunk should reopen fence with lang; head=%q", head(got[1], 20))
	}
}

// TestSplitMarkdown_RespectsMaxLen: no chunk should exceed maxLen, and
// when fences are reopened the budget can be slightly exceeded only by
// the reopen marker. We allow a small slack.
func TestSplitMarkdown_RespectsMaxLen(t *testing.T) {
	in := strings.Repeat("word ", 800) // 4000 bytes
	got := splitMarkdown(in, 2000)
	if len(got) < 2 {
		t.Fatalf("expected splitting, got %d chunks", len(got))
	}
	for i, c := range got {
		// Allow a reopen-fence overhang of <= 16 bytes (```lang\n).
		if len(c) > 2000+16 {
			t.Errorf("chunk %d too long: %d bytes", i, len(c))
		}
	}
}

// TestSplitMarkdown_HardCutWhenNoBoundary: pathological input with no
// breakable characters should still fit into maxLen-sized chunks.
func TestSplitMarkdown_HardCutWhenNoBoundary(t *testing.T) {
	in := strings.Repeat("a", 5000) // no spaces, no newlines
	got := splitMarkdown(in, 2000)
	if len(got) != 3 {
		t.Fatalf("expected 3 chunks, got %d", len(got))
	}
	if len(got[0]) != 2000 || len(got[1]) != 2000 || len(got[2]) != 1000 {
		t.Errorf("hard-cut sizes wrong: %d/%d/%d", len(got[0]), len(got[1]), len(got[2]))
	}
}

// TestSplitMarkdown_RoundTripContent: concatenating chunks (after stripping
// any fence-reopen artifacts) should reproduce the original content.
func TestSplitMarkdown_RoundTripContent(t *testing.T) {
	in := "para one\n\n" + strings.Repeat("body line\n", 50) + "\npara two"
	got := splitMarkdown(in, 150)
	joined := strings.Join(got, "")
	if joined != in {
		t.Errorf("non-fenced round-trip should be lossless\n got: %q\nwant: %q", joined, in)
	}
}

// helpers
func head(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
