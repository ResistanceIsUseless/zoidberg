package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// setupConcurrentRegistry creates a temp registry with tools that have
// specific produces/requires for testing identifyConcurrentGaps.
func setupConcurrentRegistry(t *testing.T) *tools.Registry {
	t.Helper()
	dir := t.TempDir()

	manifests := map[string]string{
		"subfinder": `name: subfinder
description: Subdomain finder
produces: ["subdomain", "domain"]
requires: []
tags: [recon, passive, subdomain]`,

		"dnsx": `name: dnsx
description: DNS resolver
produces: ["domain", "ip"]
requires: [domain]
tags: [recon, active, dns]`,

		"nmap": `name: nmap
description: Port scanner
produces: ["port", "service"]
requires: [ip]
tags: [recon, active, network]`,

		"httpx": `name: httpx
description: HTTP probe
produces: ["technology", "endpoint"]
requires: [domain]
tags: [recon, active, web, http]`,

		"nuclei": `name: nuclei
description: Vulnerability scanner
produces: ["vulnerability"]
requires: [endpoint]
tags: [recon, active, web]`,

		"curl": `name: curl
description: HTTP client
produces: ["endpoint"]
requires: []
tags: [web, http]`,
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

func TestIdentifyConcurrentGaps_DomainTarget_NoEntities(t *testing.T) {
	reg := setupConcurrentRegistry(t)
	ctx := &AgentContext{
		Target:       "example.com",
		Mode:         "recon",
		EntityCounts: map[string]int{},
	}

	gaps := identifyConcurrentGaps(ctx, reg, 3)

	// Domain target → "domain" is implicit (count=1), so the first gap
	// should be "subdomain" (produced by subfinder, requires=[]).
	if len(gaps) == 0 {
		t.Fatal("expected at least one gap")
	}
	if gaps[0].GapType != "subdomain" {
		t.Errorf("first gap = %q, want %q", gaps[0].GapType, "subdomain")
	}
}

func TestIdentifyConcurrentGaps_ImplicitDomainSkipped(t *testing.T) {
	reg := setupConcurrentRegistry(t)
	ctx := &AgentContext{
		Target:       "example.com",
		Mode:         "recon",
		EntityCounts: map[string]int{},
	}

	gaps := identifyConcurrentGaps(ctx, reg, 5)

	// "domain" should NOT appear as a gap — it's implicitly satisfied.
	for _, gap := range gaps {
		if gap.GapType == "domain" {
			t.Error("domain should not appear as a gap for a domain target (implicit entity)")
		}
	}
}

func TestIdentifyConcurrentGaps_IPTarget_NoEntities(t *testing.T) {
	reg := setupConcurrentRegistry(t)
	ctx := &AgentContext{
		Target:       "10.0.0.1",
		Mode:         "recon",
		EntityCounts: map[string]int{},
	}

	gaps := identifyConcurrentGaps(ctx, reg, 3)

	// IP target → "ip" is implicit. First gap should be something with
	// available tools whose requires are satisfied.
	if len(gaps) == 0 {
		t.Fatal("expected at least one gap for IP target")
	}
	// "ip" implicit means nmap (requires: [ip]) should be eligible for "port" gap.
	foundPort := false
	for _, gap := range gaps {
		if gap.GapType == "port" {
			foundPort = true
		}
	}
	if !foundPort {
		types := make([]string, len(gaps))
		for i, g := range gaps {
			types[i] = g.GapType
		}
		t.Errorf("expected 'port' gap for IP target, got gaps: %v", types)
	}
}

func TestIdentifyConcurrentGaps_SkipsFilledEntities(t *testing.T) {
	reg := setupConcurrentRegistry(t)
	ctx := &AgentContext{
		Target: "example.com",
		Mode:   "recon",
		EntityCounts: map[string]int{
			"subdomain": 10, // already have subdomains
		},
	}

	gaps := identifyConcurrentGaps(ctx, reg, 5)

	// "subdomain" should not appear as a gap — we already have data.
	for _, gap := range gaps {
		if gap.GapType == "subdomain" {
			t.Error("subdomain should not be a gap when we already have 10 subdomains")
		}
	}
}

func TestIdentifyConcurrentGaps_RespectsMaxConcurrent(t *testing.T) {
	reg := setupConcurrentRegistry(t)
	ctx := &AgentContext{
		Target:       "example.com",
		Mode:         "recon",
		EntityCounts: map[string]int{},
	}

	gaps := identifyConcurrentGaps(ctx, reg, 1)

	if len(gaps) > 1 {
		t.Fatalf("expected at most 1 gap with maxConcurrent=1, got %d", len(gaps))
	}
}

func TestIdentifyConcurrentGaps_FiltersUnsatisfiedRequires(t *testing.T) {
	reg := setupConcurrentRegistry(t)
	ctx := &AgentContext{
		Target:       "example.com",
		Mode:         "recon",
		EntityCounts: map[string]int{},
	}

	gaps := identifyConcurrentGaps(ctx, reg, 10)

	// nuclei requires "endpoint" which hasn't been discovered.
	// It should not appear in any gap's Available list unless the gap
	// is for a type where other tools with satisfied requires exist.
	for _, gap := range gaps {
		if gap.GapType == "vulnerability" {
			// nuclei requires endpoint, which is 0. So it should have
			// been filtered out.
			for _, tool := range gap.Available {
				if tool == "nuclei" {
					t.Error("nuclei should be filtered out — requires endpoint which is 0")
				}
			}
		}
	}
}

func TestIdentifyConcurrentGaps_QuickMode(t *testing.T) {
	reg := setupConcurrentRegistry(t)
	ctx := &AgentContext{
		Target:       "example.com",
		Mode:         "recon",
		Quick:        true,
		EntityCounts: map[string]int{},
	}

	gaps := identifyConcurrentGaps(ctx, reg, 3)

	// Quick mode should use quickChains instead of regular mode chains.
	// First gap should still be subdomain (same chain start for domain target).
	if len(gaps) == 0 {
		t.Fatal("expected gaps in quick mode")
	}
	if gaps[0].GapType != "subdomain" {
		t.Errorf("first gap in quick mode = %q, want 'subdomain'", gaps[0].GapType)
	}
}

func TestIdentifyConcurrentGaps_EmptyRegistry(t *testing.T) {
	dir := t.TempDir()
	reg, err := tools.NewRegistry(dir)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	ctx := &AgentContext{
		Target:       "example.com",
		Mode:         "recon",
		EntityCounts: map[string]int{},
	}

	gaps := identifyConcurrentGaps(ctx, reg, 3)

	if len(gaps) != 0 {
		t.Fatalf("expected no gaps with empty registry, got %d", len(gaps))
	}
}

func TestIdentifyConcurrentGaps_GapContainsAvailableTools(t *testing.T) {
	reg := setupConcurrentRegistry(t)
	ctx := &AgentContext{
		Target:       "example.com",
		Mode:         "recon",
		EntityCounts: map[string]int{},
	}

	gaps := identifyConcurrentGaps(ctx, reg, 3)

	// Every gap should have at least one available tool.
	for _, gap := range gaps {
		if len(gap.Available) == 0 {
			t.Errorf("gap %q has no available tools", gap.GapType)
		}
	}
}

func TestIdentifyConcurrentGaps_GapHasEntityCounts(t *testing.T) {
	reg := setupConcurrentRegistry(t)
	counts := map[string]int{"domain": 3, "subdomain": 5}
	ctx := &AgentContext{
		Target:       "example.com",
		Mode:         "recon",
		EntityCounts: counts,
	}

	gaps := identifyConcurrentGaps(ctx, reg, 3)

	for _, gap := range gaps {
		if gap.EntityCounts == nil {
			t.Errorf("gap %q should have EntityCounts set", gap.GapType)
		}
	}
}

func TestIdentifyConcurrentGaps_URLTarget(t *testing.T) {
	reg := setupConcurrentRegistry(t)
	ctx := &AgentContext{
		Target:       "https://example.com/api",
		Mode:         "recon",
		EntityCounts: map[string]int{},
	}

	gaps := identifyConcurrentGaps(ctx, reg, 5)

	// URL target → "endpoint" is implicit. "endpoint" gap should not appear
	// (implicit count=1).
	for _, gap := range gaps {
		if gap.GapType == "endpoint" {
			t.Error("endpoint should not be a gap for URL target (implicit entity)")
		}
	}
}
