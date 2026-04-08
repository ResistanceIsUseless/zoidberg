package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/pipeline"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// testPipelineSpec creates a minimal pipeline spec YAML in a temp dir and
// loads it. The spec has 3 stages: seed → subdomain → web_recon.
func testPipelineSpec(t *testing.T) *pipeline.Spec {
	t.Helper()
	dir := t.TempDir()

	specYAML := `
config:
  max_iterations: 100
  dedup_strategy: hash
stages:
  - id: seed
    name: Seed Discovery
    inputs: [apex_domain]
    tools: [subfinder]
    outputs: [subdomain]
    feeds_into: [subdomain]
  - id: subdomain
    name: Subdomain Enumeration
    inputs: [subdomain]
    tools: [dnsx, subfinder]
    outputs: [ip_address]
    feeds_into: [web_recon]
  - id: web_recon
    name: Web Reconnaissance
    inputs: [ip_address, subdomain]
    tools: [httpx, katana]
    outputs: [url, technology]
    feeds_into: []
cycles: []
`
	specPath := filepath.Join(dir, "pipeline.yaml")
	if err := os.WriteFile(specPath, []byte(specYAML), 0644); err != nil {
		t.Fatalf("write spec: %v", err)
	}

	spec, err := pipeline.LoadSpec(specPath, "")
	if err != nil {
		t.Fatalf("LoadSpec: %v", err)
	}
	return spec
}

// testGapRegistry creates a registry with minimal manifests matching the
// test pipeline spec tools.
func testGapRegistry(t *testing.T) *tools.Registry {
	t.Helper()
	dir := t.TempDir()

	manifests := map[string]string{
		"subfinder": `name: subfinder
description: Subdomain finder
produces: ["domain"]
requires: ["domain"]`,
		"dnsx": `name: dnsx
description: DNS resolver
produces: ["ip"]
requires: ["domain"]`,
		"httpx": `name: httpx
description: HTTP probe
produces: ["technology", "endpoint"]
requires: ["domain"]`,
		"katana": `name: katana
description: Web crawler
produces: ["url"]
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

// ── NewGapHeuristic ───────────────────────────────────────────────────────

func TestNewGapHeuristic_NilSpec(t *testing.T) {
	gh := NewGapHeuristic(nil, nil, "scan-1")
	if gh != nil {
		t.Error("expected nil when spec is nil")
	}
}

func TestNewGapHeuristic_NilGraph(t *testing.T) {
	spec := testPipelineSpec(t)
	gh := NewGapHeuristic(spec, nil, "scan-1")
	if gh != nil {
		t.Error("expected nil when graph is nil")
	}
}

// ── NextCandidates (nil graph → nil coverage map) ─────────────────────────
// With a nil graph, StageCoverage returns nil map. Accessing a nil map
// returns 0.0 for any key, so all stages show 0% coverage. PendingAssets
// returns nil, nil. Candidates are emitted for every stage (0 pending
// assets, coverage < 1.0).

// We can't directly call NextCandidates without a real graph store since
// NewGapHeuristic returns nil for nil graph. Instead we test the public
// API indirectly through NextGapAnalysis by building a GapHeuristic via
// the internal constructor path using a test helper.

// ── NextGapAnalysis ───────────────────────────────────────────────────────

// testGapHeuristic creates a GapHeuristic with a nil-graph tracker for
// testing purposes. Since NewGapHeuristic requires non-nil graph, we
// construct it manually.
func testGapHeuristic(t *testing.T) *GapHeuristic {
	t.Helper()
	spec := testPipelineSpec(t)
	return &GapHeuristic{
		tracker: pipeline.NewStageTracker(nil, spec, "test-scan"),
		spec:    spec,
		graph:   nil,
	}
}

func TestNextCandidates_AllStagesReturnedWithNilGraph(t *testing.T) {
	gh := testGapHeuristic(t)
	ctx := context.Background()

	candidates, err := gh.NextCandidates(ctx)
	if err != nil {
		t.Fatalf("NextCandidates: %v", err)
	}

	// With nil graph, StageCoverage returns nil → all stages have 0% coverage.
	// But PendingAssets with nil graph also returns nil (0 assets).
	// The seed stage has no node mapping (stageNodeTypes("seed") returns
	// [{Apex, name}]), but with nil graph the tracker returns nil.
	// All 3 stages should appear as candidates with 0% coverage.
	if len(candidates) != 3 {
		t.Fatalf("expected 3 candidates (all stages), got %d", len(candidates))
	}

	// Verify order matches spec (seed, subdomain, web_recon).
	expectedStages := []string{"seed", "subdomain", "web_recon"}
	for i, c := range candidates {
		if c.StageID != expectedStages[i] {
			t.Errorf("candidate[%d].StageID = %q, want %q", i, c.StageID, expectedStages[i])
		}
		if c.Coverage != 0.0 {
			t.Errorf("candidate[%d].Coverage = %f, want 0.0", i, c.Coverage)
		}
	}
}

func TestNextCandidates_ToolsMatchSpec(t *testing.T) {
	gh := testGapHeuristic(t)
	ctx := context.Background()

	candidates, err := gh.NextCandidates(ctx)
	if err != nil {
		t.Fatalf("NextCandidates: %v", err)
	}

	if len(candidates) < 1 {
		t.Fatal("expected at least 1 candidate")
	}

	// First candidate (seed) should have tools from spec.
	if len(candidates[0].Tools) != 1 || candidates[0].Tools[0] != "subfinder" {
		t.Errorf("seed stage tools = %v, want [subfinder]", candidates[0].Tools)
	}

	// Second candidate (subdomain) should have [dnsx, subfinder].
	if len(candidates) >= 2 {
		tools := candidates[1].Tools
		if len(tools) != 2 {
			t.Errorf("subdomain stage tools = %v, want [dnsx, subfinder]", tools)
		}
	}
}

func TestNextGapAnalysis_ReturnsFirstCandidateWithAvailableTools(t *testing.T) {
	gh := testGapHeuristic(t)
	reg := testGapRegistry(t)
	ft := newFailureTracker()
	yt := newYieldTracker()
	ctx := context.Background()

	agentCtx := &AgentContext{
		Target:       "example.com",
		EntityCounts: map[string]int{},
	}

	gap, assetRef := gh.NextGapAnalysis(ctx, agentCtx, reg, ft, yt)
	if gap == nil {
		t.Fatal("expected non-nil gap")
	}

	// Should be the first stage (seed) since it has 0% coverage and
	// subfinder is available in the registry.
	if gap.GapType != "seed" {
		t.Errorf("GapType = %q, want %q", gap.GapType, "seed")
	}

	if gap.Reason == "" {
		t.Error("expected non-empty reason")
	}

	if len(gap.Available) == 0 {
		t.Error("expected available tools")
	}

	// With nil graph, no pending assets → assetRef should be nil.
	if assetRef != nil {
		t.Errorf("expected nil assetRef with nil graph, got %v", assetRef)
	}
}

func TestNextGapAnalysis_SkipsBlacklistedTools(t *testing.T) {
	gh := testGapHeuristic(t)
	reg := testGapRegistry(t)
	ft := newFailureTracker()
	yt := newYieldTracker()
	ctx := context.Background()

	agentCtx := &AgentContext{
		Target:       "example.com",
		EntityCounts: map[string]int{},
	}

	// Blacklist subfinder — the only tool in seed stage.
	for i := 0; i < 5; i++ {
		ft.RecordFailure("subfinder", "test failure")
	}

	gap, _ := gh.NextGapAnalysis(ctx, agentCtx, reg, ft, yt)
	if gap == nil {
		t.Fatal("expected non-nil gap (should fall through to next stage)")
	}

	// seed stage has all tools blacklisted, should skip to subdomain.
	if gap.GapType != "subdomain" {
		t.Errorf("GapType = %q, want %q (seed should be skipped)", gap.GapType, "subdomain")
	}

	// subdomain tools should be dnsx and subfinder. subfinder is blacklisted,
	// so only dnsx should be available.
	if len(gap.Available) != 1 || gap.Available[0] != "dnsx" {
		t.Errorf("Available = %v, want [dnsx]", gap.Available)
	}
}

func TestNextGapAnalysis_SkipsExhaustedTools(t *testing.T) {
	gh := testGapHeuristic(t)
	reg := testGapRegistry(t)
	ft := newFailureTracker()
	yt := newYieldTracker()
	ctx := context.Background()

	agentCtx := &AgentContext{
		Target:       "example.com",
		EntityCounts: map[string]int{},
	}

	// Exhaust subfinder for seed stage (3 zero-yield runs).
	yt.RecordZeroYield("subfinder", "seed")
	yt.RecordZeroYield("subfinder", "seed")
	yt.RecordZeroYield("subfinder", "seed")

	gap, _ := gh.NextGapAnalysis(ctx, agentCtx, reg, ft, yt)
	if gap == nil {
		t.Fatal("expected non-nil gap")
	}

	// subfinder exhausted for seed stage → should skip to subdomain.
	if gap.GapType != "subdomain" {
		t.Errorf("GapType = %q, want %q (seed tools exhausted)", gap.GapType, "subdomain")
	}
}

func TestNextGapAnalysis_AllStagesExhausted(t *testing.T) {
	gh := testGapHeuristic(t)
	reg := testGapRegistry(t)
	ft := newFailureTracker()
	yt := newYieldTracker()
	ctx := context.Background()

	agentCtx := &AgentContext{
		Target:       "example.com",
		EntityCounts: map[string]int{},
	}

	// Blacklist ALL tools.
	for _, tool := range []string{"subfinder", "dnsx", "httpx", "katana"} {
		for i := 0; i < 5; i++ {
			ft.RecordFailure(tool, "test failure")
		}
	}

	gap, _ := gh.NextGapAnalysis(ctx, agentCtx, reg, ft, yt)
	if gap != nil {
		t.Errorf("expected nil gap when all tools blacklisted, got GapType=%q", gap.GapType)
	}
}

func TestNextGapAnalysis_UnregisteredToolsFiltered(t *testing.T) {
	// Create a spec with tools not in the registry.
	dir := t.TempDir()
	specYAML := `
config:
  max_iterations: 50
stages:
  - id: seed
    name: Seed
    inputs: [apex_domain]
    tools: [nonexistent_tool]
    outputs: [subdomain]
    feeds_into: [subdomain]
  - id: subdomain
    name: Subdomain
    inputs: [subdomain]
    tools: [subfinder]
    outputs: [ip_address]
    feeds_into: []
cycles: []
`
	specPath := filepath.Join(dir, "pipeline.yaml")
	if err := os.WriteFile(specPath, []byte(specYAML), 0644); err != nil {
		t.Fatalf("write spec: %v", err)
	}
	spec, err := pipeline.LoadSpec(specPath, "")
	if err != nil {
		t.Fatalf("LoadSpec: %v", err)
	}

	gh := &GapHeuristic{
		tracker: pipeline.NewStageTracker(nil, spec, "test-scan"),
		spec:    spec,
		graph:   nil,
	}
	reg := testGapRegistry(t)
	ft := newFailureTracker()
	yt := newYieldTracker()
	ctx := context.Background()

	agentCtx := &AgentContext{
		Target:       "example.com",
		EntityCounts: map[string]int{},
	}

	gap, _ := gh.NextGapAnalysis(ctx, agentCtx, reg, ft, yt)
	if gap == nil {
		t.Fatal("expected non-nil gap")
	}

	// seed stage has nonexistent_tool → filtered out. Should skip to subdomain.
	if gap.GapType != "subdomain" {
		t.Errorf("GapType = %q, want %q (seed tool not in registry)", gap.GapType, "subdomain")
	}
}

// ── Coverage ──────────────────────────────────────────────────────────────

func TestCoverage_NilGraph(t *testing.T) {
	gh := testGapHeuristic(t)
	ctx := context.Background()

	cov, err := gh.Coverage(ctx)
	if err != nil {
		t.Fatalf("Coverage: %v", err)
	}

	// Nil graph → nil map.
	if cov != nil {
		t.Errorf("expected nil coverage map with nil graph, got %v", cov)
	}
}

// ── HasPendingWork ────────────────────────────────────────────────────────

func TestHasPendingWork_NilGraph(t *testing.T) {
	gh := testGapHeuristic(t)
	ctx := context.Background()

	pending, err := gh.HasPendingWork(ctx)
	if err != nil {
		t.Fatalf("HasPendingWork: %v", err)
	}

	// Nil graph → PendingAssets returns nil for all stages → no pending work.
	if pending {
		t.Error("expected no pending work with nil graph")
	}
}
