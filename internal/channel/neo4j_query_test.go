package channel

import (
	"strings"
	"testing"

	"github.com/resistanceisuseless/autotron/graph"
)

// TestNormalizeHost covers the URL-to-bare-host normalization that
// keeps FindingsByFQDN's `ENDS WITH $domain` clause hitting. Without
// this, a Discord user typing `https://api.example.com/login` would
// silently get zero Neo4j results because the graph stores fqdn as
// `api.example.com` (no scheme, no path, no port).
func TestNormalizeHost(t *testing.T) {
	cases := []struct{ in, want string }{
		{"example.com", "example.com"},
		{"EXAMPLE.com", "example.com"},
		{"https://example.com", "example.com"},
		{"http://example.com", "example.com"},
		{"https://example.com/path", "example.com"},
		{"https://example.com/path?q=1", "example.com"},
		{"https://example.com:8443/x", "example.com"},
		{"example.com:443", "example.com"},
		{"  example.com  ", "example.com"},
		{"", ""},
	}
	for _, c := range cases {
		if got := normalizeHost(c.in); got != c.want {
			t.Errorf("normalizeHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestMapHostFindings validates the graph→store shape adapter. The
// chat formatter (formatFindingLine) only renders EntityType, Value,
// SourceTool, Severity, Confidence — losing any of these breaks the
// "show findings" output silently, so we pin the mapping here.
func TestMapHostFindings(t *testing.T) {
	hf := []graph.HostFinding{
		{
			FindingID:  "f1",
			Title:      "CORS Wildcard",
			Type:       "misconfig",
			Severity:   "MEDIUM",
			Confidence: "high",
			Tool:       "nuclei",
			ParentKey:  "get.cbord.com",
		},
		{
			FindingID:  "f2",
			Title:      "Already mentions get.cbord.com inline",
			Type:       "vuln",
			Severity:   "high",
			Confidence: "",
			Tool:       "",
			ParentKey:  "get.cbord.com",
		},
	}
	out := mapHostFindings(hf, "cbord.com", 25)
	if len(out) != 2 {
		t.Fatalf("expected 2 mapped findings, got %d", len(out))
	}
	// First: title gets " on get.cbord.com" suffix because ParentKey
	// isn't already in the title. Severity normalized to lowercase
	// (sortBySeverity expects lowercase keys).
	if !strings.Contains(out[0].Value, "CORS Wildcard") || !strings.Contains(out[0].Value, "get.cbord.com") {
		t.Errorf("first finding value missing components: %q", out[0].Value)
	}
	if out[0].Severity != "medium" {
		t.Errorf("first severity = %q, want medium", out[0].Severity)
	}
	if out[0].SourceTool != "nuclei" {
		t.Errorf("first tool = %q, want nuclei", out[0].SourceTool)
	}
	// Second: title already contains ParentKey, so we don't append
	// "on get.cbord.com" twice — readability matters here.
	if strings.Count(out[1].Value, "get.cbord.com") > 1 {
		t.Errorf("second value double-appends host: %q", out[1].Value)
	}
	// Empty tool falls back to "neo4j" so chat doesn't render a
	// blank parenthetical.
	if out[1].SourceTool != "neo4j" {
		t.Errorf("second tool = %q, want neo4j fallback", out[1].SourceTool)
	}
}

// TestMapHostFindings_RespectsLimit prevents an over-fetch from
// blowing up the chat message. Discord caps messages at ~2K chars;
// the caller passes limit=25 and we must honor it.
func TestMapHostFindings_RespectsLimit(t *testing.T) {
	hf := make([]graph.HostFinding, 50)
	for i := range hf {
		hf[i] = graph.HostFinding{Title: "t", Severity: "info"}
	}
	out := mapHostFindings(hf, "x", 5)
	if len(out) != 5 {
		t.Errorf("expected limit=5 to truncate, got %d", len(out))
	}
}

// TestMapFindingSummaries covers the unscoped TopFindings path. Same
// invariants as host-scoped: lowercase severity, fallback tool, asset
// suffix only when it's not already in the title.
func TestMapFindingSummaries(t *testing.T) {
	fs := []graph.FindingSummary{
		{
			ID:         "f1",
			Title:      "Open user registration",
			Type:       "misconfig",
			Severity:   "Medium",
			Confidence: "medium",
			Tools:      []string{"nuclei", "manual"},
			Assets:     []string{"liquidfiles.cbord.com"},
		},
		{
			Title:    "Bare finding with no assets",
			Severity: "low",
		},
	}
	out := mapFindingSummaries(fs, 25)
	if len(out) != 2 {
		t.Fatalf("expected 2, got %d", len(out))
	}
	if out[0].SourceTool != "nuclei" {
		t.Errorf("expected first tool = nuclei (first in list), got %q", out[0].SourceTool)
	}
	if !strings.Contains(out[0].Value, "liquidfiles.cbord.com") {
		t.Errorf("expected first value to include asset suffix, got %q", out[0].Value)
	}
	if out[1].SourceTool != "neo4j" {
		t.Errorf("expected empty tools to fall back to neo4j, got %q", out[1].SourceTool)
	}
	if out[1].Severity != "low" {
		t.Errorf("expected severity lowercase passthrough, got %q", out[1].Severity)
	}
}

// TestFirstNonEmpty is the tiny defensive helper the mappers use to
// avoid rendering "tool: " with a blank value. Worth a test because
// other parts of the codebase have similar helpers that disagree on
// whitespace-only handling.
func TestFirstNonEmpty(t *testing.T) {
	if got := firstNonEmpty("", "", "x"); got != "x" {
		t.Errorf("firstNonEmpty trailing = %q, want x", got)
	}
	if got := firstNonEmpty("  ", "y"); got != "y" {
		t.Errorf("firstNonEmpty whitespace-only first = %q, want y", got)
	}
	if got := firstNonEmpty(); got != "" {
		t.Errorf("firstNonEmpty empty varargs = %q, want \"\"", got)
	}
}
