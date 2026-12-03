package channel

import (
	"strings"
	"testing"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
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

// TestFormatDoneSummary_SeparatesFindingsFromSurface locks in the
// post-incident contract: recon entity counts (subdomains, URLs, IPs)
// must NEVER be rendered under a "Security findings" header. The old
// implementation labeled the recon inventory as "Findings:" which the
// operator (correctly) flagged as misleading. This test fails fast
// if anyone reverts that.
func TestFormatDoneSummary_SeparatesFindingsFromSurface(t *testing.T) {
	session := &store.Session{
		ID: "abc12345", Target: "example.com", Mode: "pentest", TotalCost: 0.42,
	}
	findings := []store.Finding{
		{EntityType: "vulnerability", Value: "SQLi at /search", Severity: "high", SourceTool: "nuclei", Confidence: "0.9"},
		{EntityType: "secret", Value: "AWS_SECRET_ACCESS_KEY=AKIA…", Severity: "critical", SourceTool: "trufflehog", Confidence: "1.0"},
	}
	counts := []store.EntityCount{
		{EntityType: "subdomain", Count: 145},
		{EntityType: "url", Count: 478},
		{EntityType: "ip", Count: 12},
	}
	out := FormatDoneSummary(session, findings, counts, 5*time.Minute, config.Neo4jConfig{})

	// Security section must announce real finding count.
	if !strings.Contains(out, "Security findings: 2") {
		t.Errorf("expected 'Security findings: 2' header; got:\n%s", out)
	}
	// Severity breakdown must surface critical+high.
	if !strings.Contains(out, "critical 1") || !strings.Contains(out, "high 1") {
		t.Errorf("expected severity breakdown 'critical 1 · high 1'; got:\n%s", out)
	}
	// Recon entities must live under a separately-labelled surface
	// section, not under "Security findings".
	if !strings.Contains(out, "Attack surface:") {
		t.Errorf("expected 'Attack surface:' header for recon counts; got:\n%s", out)
	}
	if !strings.Contains(out, "145 subdomains") || !strings.Contains(out, "478 URLs") {
		t.Errorf("expected inventory line with subdomain/URL counts; got:\n%s", out)
	}
	// Regression guard: the literal phrase "Findings:\n  145 subdomain"
	// is the exact mislabel the operator complained about. Reject any
	// rendering where a recon-entity count line appears under a header
	// that just says "Findings".
	if idx := strings.Index(out, "Findings:\n"); idx >= 0 {
		// "Security findings:" is fine because it has the qualifier.
		before := out[:idx]
		if !strings.HasSuffix(before, "Security ") && !strings.HasSuffix(before, "**Security ") {
			t.Errorf("bare 'Findings:' header detected — recon counts must be under 'Attack surface'; got:\n%s", out)
		}
	}
	// Drill-down hint must be explicit and concrete.
	if !strings.Contains(out, "`findings`") {
		t.Errorf("expected drill-down hint mentioning `findings` command; got:\n%s", out)
	}
	if !strings.Contains(out, "`show <type>`") {
		t.Errorf("expected drill-down hint mentioning `show <type>`; got:\n%s", out)
	}
}

// TestFormatDoneSummary_NoFindings: when the scan produced zero
// security findings, the operator should still see a clear "0"
// statement (not silence, not absence-of-section). Surface section
// renders independently.
func TestFormatDoneSummary_NoFindings(t *testing.T) {
	session := &store.Session{ID: "x", Target: "example.com", Mode: "recon"}
	counts := []store.EntityCount{{EntityType: "subdomain", Count: 9}}
	out := FormatDoneSummary(session, nil, counts, time.Minute, config.Neo4jConfig{})

	if !strings.Contains(out, "Security findings: 0") {
		t.Errorf("expected explicit 'Security findings: 0'; got:\n%s", out)
	}
	if !strings.Contains(out, "Attack surface: 9") {
		t.Errorf("expected 'Attack surface: 9'; got:\n%s", out)
	}
}

// TestFormatDoneSummary_TruncationHint: when the finding list is
// longer than the inline cap, the operator must be told (a) how many
// were hidden and (b) the exact command to see them all.
func TestFormatDoneSummary_TruncationHint(t *testing.T) {
	session := &store.Session{ID: "x", Target: "example.com", Mode: "pentest"}
	var findings []store.Finding
	for i := 0; i < 20; i++ {
		findings = append(findings, store.Finding{
			EntityType: "vulnerability", Value: "vuln", Severity: "low",
		})
	}
	out := FormatDoneSummary(session, findings, nil, time.Minute, config.Neo4jConfig{})
	if !strings.Contains(out, "and 12 more") {
		t.Errorf("expected '…and 12 more' hint (20 total minus 8 shown); got:\n%s", out)
	}
	if !strings.Contains(out, "reply `findings`") {
		t.Errorf("expected drill-down command in truncation hint; got:\n%s", out)
	}
}
