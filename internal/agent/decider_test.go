package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// --- DetectTargetType ---

func TestDetectTargetType(t *testing.T) {
	tests := []struct {
		target string
		want   TargetType
	}{
		// Domains.
		{"example.com", TargetDomain},
		{"sub.example.com", TargetDomain},
		{"my-site.org", TargetDomain},

		// IPs.
		{"192.168.1.1", TargetIP},
		{"10.0.0.0/8", TargetIP},
		{"172.16.0.0/12", TargetIP},
		{"8.8.8.8", TargetIP},

		// URLs.
		{"https://example.com", TargetURL},
		{"http://example.com/path", TargetURL},
		{"https://10.0.0.1:8080", TargetURL},

		// Repos.
		{"https://github.com/user/repo", TargetRepo},
		{"https://gitlab.com/user/repo", TargetRepo},
		{"github.com/user/repo", TargetRepo},
		{"https://bitbucket.org/user/repo", TargetRepo},
	}

	for _, tt := range tests {
		got := DetectTargetType(tt.target)
		if got != tt.want {
			t.Errorf("DetectTargetType(%q) = %q, want %q", tt.target, got, tt.want)
		}
	}
}

// --- IdentifyGap ---

// setupGapRegistry creates a temporary tools directory and registry for testing.
func setupGapRegistry(t *testing.T) *tools.Registry {
	t.Helper()
	dir := t.TempDir()

	// Write minimal tool manifests.
	manifests := map[string]string{
		"subfinder": `name: subfinder
description: Subdomain finder
produces: ["domain"]
requires: ["domain"]`,
		"nmap": `name: nmap
description: Port scanner
produces: ["port", "service"]
requires: ["ip"]`,
		"httpx": `name: httpx
description: HTTP probe
produces: ["technology", "endpoint"]
requires: ["domain"]`,
		"nuclei": `name: nuclei
description: Vulnerability scanner
produces: ["vulnerability"]
requires: ["endpoint"]`,
	}

	for name, content := range manifests {
		path := filepath.Join(dir, name+".yaml")
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	reg, err := tools.NewRegistry(dir)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg
}

func TestIdentifyGap_ZeroCountGap(t *testing.T) {
	reg := setupGapRegistry(t)
	ctx := &AgentContext{
		Target:       "example.com",
		EntityCounts: map[string]int{}, // nothing discovered yet
	}

	gap := IdentifyGap(ctx, reg)
	if gap == nil {
		t.Fatal("expected non-nil gap")
	}
	// For a domain target with no discoveries, "domain" is implicitly satisfied
	// by the target itself. "ip" has no producing tools in this registry, so the
	// gap should skip to "port" (produced by nmap).
	if gap.GapType != "port" {
		t.Errorf("GapType = %q, want %q (domain is implicit, ip has no tools)", gap.GapType, "port")
	}
	if len(gap.Available) == 0 {
		t.Error("expected available tools")
	}
}

func TestIdentifyGap_SkipsEntityTypesWithNoTools(t *testing.T) {
	reg := setupGapRegistry(t)
	ctx := &AgentContext{
		Target:       "192.168.1.1",
		EntityCounts: map[string]int{
			// IP target: chain is host, port, service, endpoint, technology, vulnerability
			// We have no tool that produces "host", so it should skip to "port".
		},
	}

	gap := IdentifyGap(ctx, reg)
	if gap == nil {
		t.Fatal("expected non-nil gap")
	}
	// "host" has no producing tool, so gap should skip to "port".
	if gap.GapType != "port" {
		t.Errorf("GapType = %q, want %q (should skip host with no tools)", gap.GapType, "port")
	}
}

func TestIdentifyGap_RatioGap(t *testing.T) {
	reg := setupGapRegistry(t)
	ctx := &AgentContext{
		Target: "example.com",
		EntityCounts: map[string]int{
			"domain": 50, // lots of domains
			"ip":     3,  // but very few IPs → ratio gap
			"port":   1,
		},
	}

	gap := IdentifyGap(ctx, reg)
	if gap == nil {
		t.Fatal("expected non-nil gap")
	}

	// The first ratio gap in the domain chain should be found.
	// domain:50, ip:3 → but no tool produces "ip" in our test registry...
	// domain:50, port:1 → 50:1 ratio → port is under-explored.
	// Actually: nmap produces port, so port should be identified.
	// The exact gap depends on which prior type triggers the 10:1 ratio.
	if gap.GapType == "unknown" {
		t.Errorf("expected a real gap type, got 'unknown'")
	}
}

func TestIdentifyGap_DeepeningFallback(t *testing.T) {
	reg := setupGapRegistry(t)
	ctx := &AgentContext{
		Target: "example.com",
		EntityCounts: map[string]int{
			"domain":        10,
			"ip":            5,
			"port":          5,
			"service":       5,
			"endpoint":      5,
			"technology":    5,
			"vulnerability": 2,
		},
	}

	gap := IdentifyGap(ctx, reg)
	if gap == nil {
		t.Fatal("expected non-nil gap")
	}
	// All entity types have counts, no zero-count gaps, no 10:1 ratios.
	// Should fall back to deepening the last entity type in the chain
	// that has available tools.
	if gap.GapType == "unknown" {
		t.Error("expected deepening fallback, not unknown")
	}
}

func TestIdentifyGap_EmptyRegistry(t *testing.T) {
	dir := t.TempDir()
	reg, _ := tools.NewRegistry(dir)

	ctx := &AgentContext{
		Target:       "example.com",
		EntityCounts: map[string]int{},
	}

	gap := IdentifyGap(ctx, reg)
	if gap == nil {
		t.Fatal("expected non-nil gap")
	}
	if gap.GapType != "unknown" {
		t.Errorf("GapType = %q, want 'unknown' with empty registry", gap.GapType)
	}
}

func TestIsSubdomainTarget(t *testing.T) {
	tests := []struct {
		target string
		want   bool
	}{
		{"example.com", false},
		{"co.uk", false},
		{"api.example.com", true},
		{"dev.api.example.com", true},
		{"example.com.", false}, // trailing dot, 2 labels after trim
		{"api.example.com.", true},
	}
	for _, tt := range tests {
		if got := isSubdomainTarget(tt.target); got != tt.want {
			t.Errorf("isSubdomainTarget(%q) = %v, want %v", tt.target, got, tt.want)
		}
	}
}

func TestIdentifyGap_SubdomainTarget_SkipsSubdomainEnumeration(t *testing.T) {
	// When the target IS a subdomain (e.g. api.example.com), the gap heuristic
	// should skip "subdomain" and move to the next entity type (ip/port).
	reg := setupGapRegistry(t)
	ctx := &AgentContext{
		Target:       "api.example.com",
		EntityCounts: map[string]int{}, // nothing discovered yet
	}

	gap := IdentifyGap(ctx, reg)
	if gap == nil {
		t.Fatal("expected non-nil gap")
	}
	// Both "domain" and "subdomain" should be implicitly satisfied.
	// The gap should NOT be "subdomain" or "domain".
	if gap.GapType == "subdomain" {
		t.Errorf("GapType = 'subdomain' — should skip subdomain enumeration when target IS a subdomain")
	}
	if gap.GapType == "domain" {
		t.Errorf("GapType = 'domain' — should skip domain when target IS a domain")
	}
}

// --- ShouldEvaluateDone ---

func TestShouldEvaluateDone(t *testing.T) {
	tests := []struct {
		name     string
		ctx      *AgentContext
		interval int
		want     bool
	}{
		{
			name:     "iteration 0 - too early",
			ctx:      &AgentContext{Iteration: 0},
			interval: 5,
			want:     false,
		},
		{
			name:     "iteration 1 - too early",
			ctx:      &AgentContext{Iteration: 1},
			interval: 5,
			want:     false,
		},
		{
			name:     "stagnation triggers",
			ctx:      &AgentContext{Iteration: 3, Stagnation: true},
			interval: 5,
			want:     true,
		},
		{
			name:     "periodic interval",
			ctx:      &AgentContext{Iteration: 10},
			interval: 5,
			want:     true,
		},
		{
			name:     "not on periodic",
			ctx:      &AgentContext{Iteration: 7},
			interval: 5,
			want:     false,
		},
		{
			name:     "max iteration reached",
			ctx:      &AgentContext{Iteration: 30, MaxIter: 30},
			interval: 5,
			want:     true,
		},
		{
			name:     "below max iteration",
			ctx:      &AgentContext{Iteration: 15, MaxIter: 30},
			interval: 7,
			want:     false,
		},
		{
			name:     "periodic 0 disabled",
			ctx:      &AgentContext{Iteration: 10},
			interval: 0,
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ShouldEvaluateDone(tt.ctx, tt.interval)
			if got != tt.want {
				t.Errorf("ShouldEvaluateDone = %v, want %v", got, tt.want)
			}
		})
	}
}

// --- Priority chains ---

func TestPriorityChainsExist(t *testing.T) {
	for _, tt := range []TargetType{TargetDomain, TargetIP, TargetURL, TargetRepo} {
		chain, ok := priorityChains[tt]
		if !ok {
			t.Errorf("missing priority chain for %q", tt)
		}
		if len(chain) == 0 {
			t.Errorf("empty priority chain for %q", tt)
		}
	}
}

// --- filterSubdomainEnumerators ---

func TestFilterSubdomainEnumerators(t *testing.T) {
	in := []tools.ToolSummary{
		{Name: "subfinder", Produces: []string{"subdomain"}},
		{Name: "subscope", Produces: []string{"subdomain", "domain", "ip"}},
		{Name: "httpx", Produces: []string{"endpoint", "technology"}},
		{Name: "dnsx", Produces: []string{"dns_record", "ip"}},
		{Name: "nuclei", Produces: []string{"vulnerability"}},
		{Name: "no_produces", Produces: nil},
	}
	kept, dropped := filterSubdomainEnumerators(in)

	wantDropped := map[string]bool{"subfinder": true, "subscope": true}
	if len(dropped) != len(wantDropped) {
		t.Errorf("dropped count: got %d, want %d", len(dropped), len(wantDropped))
	}
	for _, name := range dropped {
		if !wantDropped[name] {
			t.Errorf("unexpectedly dropped %q", name)
		}
	}

	wantKept := map[string]bool{"httpx": true, "dnsx": true, "nuclei": true, "no_produces": true}
	if len(kept) != len(wantKept) {
		t.Errorf("kept count: got %d, want %d", len(kept), len(wantKept))
	}
	for _, ts := range kept {
		if !wantKept[ts.Name] {
			t.Errorf("unexpected kept tool %q", ts.Name)
		}
	}
}