package agent

import (
	"strings"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// --- FormatToolSelect ---

func TestFormatToolSelect_Basic(t *testing.T) {
	ctx := &AgentContext{
		Target:    "example.com",
		Mode:      "recon",
		Objective: "find vulnerabilities",
		EntityCounts: map[string]int{
			"domain": 5,
			"ip":     3,
		},
		ToolIndex: []ToolEntry{
			{Name: "nmap", Description: "Port scanner", AcceptsArgs: []string{"flags", "ports", "target"}},
		},
		LastToolRun: &LastToolSummary{
			Tool:        "subfinder",
			NewFindings: 5,
		},
	}

	gap := &GapAnalysis{
		GapType:   "port",
		Reason:    "have not discovered any port yet",
		Available: []string{"nmap"},
	}

	available := []tools.ToolSummary{
		{Name: "nmap", Description: "Port scanner", AcceptsArgs: []string{"flags", "ports", "target"}},
	}

	output := ctx.FormatToolSelect(gap, available)

	// Verify key sections present.
	checks := []string{
		"Target: example.com",
		"Mode: recon",
		"domain: 5",
		"ip: 3",
		"Suggested next gap: port",
		"nmap",
		"Port scanner",
		`"tool"`,
		"args: flags, ports, target", // check that accepted args are shown
	}
	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("FormatToolSelect missing %q", check)
		}
	}
}

func TestFormatToolSelect_EmptyFindings(t *testing.T) {
	ctx := &AgentContext{
		Target:       "test.com",
		Mode:         "bounty",
		Objective:    "obj",
		EntityCounts: map[string]int{},
	}

	output := ctx.FormatToolSelect(nil, nil)
	if !strings.Contains(output, "(none yet)") {
		t.Error("expected '(none yet)' for empty findings")
	}
}

// --- FormatAnalysis ---

func TestFormatAnalysis_DoneEval(t *testing.T) {
	ctx := &AgentContext{
		Target:    "example.com",
		Mode:      "recon",
		Objective: "find vulns",
		Iteration: 10,
		MaxIter:   30,
		EntityCounts: map[string]int{
			"domain":   15,
			"endpoint": 42,
		},
		NotableItems: map[string][]NotableItem{
			"domain": {
				{Value: "admin.example.com", Note: "admin.example.com (403)"},
			},
		},
		ToolsRun:      []string{"subfinder", "httpx"},
		Stagnation:    true,
		StagnationRun: 3,
	}

	output := ctx.FormatAnalysis(true)

	checks := []string{
		"Target: example.com",
		"Iteration: 10 of 30",
		"15 domain",
		"42 endpoint",
		"admin.example.com (403)",
		"subfinder, httpx",
		"Stagnation: last 3 tools",
		"Is the objective met",
	}
	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("FormatAnalysis missing %q", check)
		}
	}
}

func TestFormatAnalysis_NoMaxIter(t *testing.T) {
	ctx := &AgentContext{
		Target:       "test.com",
		Mode:         "recon",
		Objective:    "obj",
		Iteration:    5,
		MaxIter:      0,
		EntityCounts: map[string]int{},
	}

	output := ctx.FormatAnalysis(false)
	// Should show "Iteration: 5" without "of 0".
	if strings.Contains(output, "of 0") {
		t.Error("should not show 'of 0' when MaxIter is 0")
	}
	if !strings.Contains(output, "Iteration: 5") {
		t.Error("missing Iteration: 5")
	}
}

func TestFormatAnalysis_NotableItemsWithNotes(t *testing.T) {
	ctx := &AgentContext{
		Target:    "test.com",
		Mode:      "bounty",
		Objective: "obj",
		EntityCounts: map[string]int{
			"domain": 3,
		},
		NotableItems: map[string][]NotableItem{
			"domain": {
				{Value: "a.com", Note: ""},
				{Value: "b.com", Note: "b.com (wildcard)"},
			},
		},
	}

	output := ctx.FormatAnalysis(false)
	// Item without note should use Value directly.
	if !strings.Contains(output, "a.com") {
		t.Error("missing notable item a.com")
	}
	// Item with note should use Note.
	if !strings.Contains(output, "b.com (wildcard)") {
		t.Error("missing notable item note")
	}
}

// --- FormatRawReview ---

func TestFormatRawReview(t *testing.T) {
	output := FormatRawReview("nuclei", "Find security issues", "CRITICAL [CVE-2024-1234] example.com")

	checks := []string{
		"Tool: nuclei",
		"CRITICAL [CVE-2024-1234]",
		"Find security issues",
		"entity_type",
	}
	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("FormatRawReview missing %q", check)
		}
	}
}

// --- annotate ---

func TestAnnotate(t *testing.T) {
	tests := []struct {
		name     string
		metadata string
		value    string
		want     string
	}{
		{"empty metadata", "", "test.com", ""},
		{"short metadata", `{"status":403}`, "admin.example.com", `admin.example.com ({"status":403})`},
		{"long metadata (>100 chars)", strings.Repeat("x", 101), "test.com", "test.com (" + strings.Repeat("x", 97) + "...)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := findingForTest(tt.value, tt.metadata)
			got := annotate(f)
			if got != tt.want {
				t.Errorf("annotate = %q, want %q", got, tt.want)
			}
		})
	}
}

// --- sortedKeys ---

func TestSortedKeys(t *testing.T) {
	m := map[string]int{"c": 3, "a": 1, "b": 2}
	got := sortedKeys(m)
	want := []string{"a", "b", "c"}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d", len(got), len(want))
	}
	for i, k := range got {
		if k != want[i] {
			t.Errorf("sortedKeys[%d] = %q, want %q", i, k, want[i])
		}
	}
}

func TestSortedKeys_Empty(t *testing.T) {
	got := sortedKeys(map[string]int{})
	if len(got) != 0 {
		t.Errorf("expected empty, got %v", got)
	}
}

func findingForTest(value, metadata string) store.Finding {
	return store.Finding{Value: value, Metadata: metadata}
}

// ── isEarlyPipeline ────────────────────────────────────────────────────────

func TestIsEarlyPipeline_FreshSession(t *testing.T) {
	ctx := &AgentContext{
		Iteration:    1,
		Resuming:     false,
		EntityCounts: map[string]int{},
	}
	if !ctx.isEarlyPipeline() {
		t.Fatal("fresh session at iteration 1 should be early pipeline")
	}
}

func TestIsEarlyPipeline_Iteration2(t *testing.T) {
	ctx := &AgentContext{
		Iteration:    2,
		Resuming:     false,
		EntityCounts: map[string]int{},
	}
	if !ctx.isEarlyPipeline() {
		t.Fatal("iteration 2 with no entities should be early pipeline")
	}
}

func TestIsEarlyPipeline_Iteration3(t *testing.T) {
	ctx := &AgentContext{
		Iteration:    3,
		Resuming:     false,
		EntityCounts: map[string]int{},
	}
	if ctx.isEarlyPipeline() {
		t.Fatal("iteration 3 should NOT be early pipeline (threshold is <=2)")
	}
}

func TestIsEarlyPipeline_Resuming(t *testing.T) {
	ctx := &AgentContext{
		Iteration:    1,
		Resuming:     true,
		EntityCounts: map[string]int{},
	}
	if ctx.isEarlyPipeline() {
		t.Fatal("resumed session should NOT be early pipeline regardless of iteration")
	}
}

func TestIsEarlyPipeline_HasSubdomains(t *testing.T) {
	ctx := &AgentContext{
		Iteration:    1,
		Resuming:     false,
		EntityCounts: map[string]int{"subdomain": 5},
	}
	if ctx.isEarlyPipeline() {
		t.Fatal("should not be early pipeline when subdomains already discovered")
	}
}

func TestIsEarlyPipeline_HasPorts(t *testing.T) {
	ctx := &AgentContext{
		Iteration:    1,
		Resuming:     false,
		EntityCounts: map[string]int{"port": 3},
	}
	if ctx.isEarlyPipeline() {
		t.Fatal("should not be early pipeline when ports already discovered")
	}
}

func TestIsEarlyPipeline_HasEndpoints(t *testing.T) {
	ctx := &AgentContext{
		Iteration:    1,
		Resuming:     false,
		EntityCounts: map[string]int{"endpoint": 1},
	}
	if ctx.isEarlyPipeline() {
		t.Fatal("should not be early pipeline when endpoints already discovered")
	}
}

func TestIsEarlyPipeline_OtherEntitiesDoNotCount(t *testing.T) {
	// Having domains/IPs/technologies but no subdomains/ports/endpoints
	// should still be considered early pipeline.
	ctx := &AgentContext{
		Iteration: 1,
		Resuming:  false,
		EntityCounts: map[string]int{
			"domain":     5,
			"ip":         3,
			"technology": 2,
		},
	}
	if !ctx.isEarlyPipeline() {
		t.Fatal("having only domain/ip/technology should still be early pipeline")
	}
}

func TestIsEarlyPipeline_NilEntityCounts(t *testing.T) {
	ctx := &AgentContext{
		Iteration:    1,
		Resuming:     false,
		EntityCounts: nil,
	}
	if !ctx.isEarlyPipeline() {
		t.Fatal("nil EntityCounts should be early pipeline")
	}
}
