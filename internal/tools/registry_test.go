package tools

import (
	"os"
	"path/filepath"
	"testing"
)

// writeToolYAML creates a tool manifest YAML in dir and returns the path.
func writeToolYAML(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name+".yaml")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func setupTestRegistry(t *testing.T) (*Registry, string) {
	t.Helper()
	dir := t.TempDir()

	writeToolYAML(t, dir, "subfinder", `
name: subfinder
description: "Fast passive subdomain enumeration"
produces: ["domain"]
requires: ["domain"]
command: "subfinder -d {{target}}"
timeout: 120
parsing:
  format: jsonl
  extractors:
    domains:
      enabled: true
      json_path: ".host"
      entity_type: domain
`)

	writeToolYAML(t, dir, "nmap", `
name: nmap
description: "Network port scanner"
produces: ["port", "service"]
requires: ["ip"]
command: "nmap {{target}}"
timeout: 300
`)

	writeToolYAML(t, dir, "httpx", `
name: httpx
description: "HTTP probe and technology detector"
produces: ["technology", "endpoint"]
requires: ["domain"]
command: "httpx -l {{target}}"
timeout: 180
`)

	writeToolYAML(t, dir, "subscope", `
name: subscope
description: "Compound subdomain and HTTP probe"
produces: ["domain", "ip", "technology"]
requires: ["domain"]
replaces: ["subfinder", "httpx"]
command: "subscope -t {{target}}"
timeout: 300
`)

	reg, err := NewRegistry(dir)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg, dir
}

func TestNewRegistry_ScanFindsAllTools(t *testing.T) {
	reg, _ := setupTestRegistry(t)

	if got := reg.ToolCount(); got != 4 {
		t.Errorf("ToolCount = %d, want 4", got)
	}
}

func TestNewRegistry_EmptyDir(t *testing.T) {
	dir := t.TempDir()
	reg, err := NewRegistry(dir)
	if err != nil {
		t.Fatalf("NewRegistry empty: %v", err)
	}
	if reg.ToolCount() != 0 {
		t.Errorf("expected 0 tools, got %d", reg.ToolCount())
	}
}

func TestNewRegistry_NonexistentDir(t *testing.T) {
	reg, err := NewRegistry(filepath.Join(t.TempDir(), "nonexistent"))
	if err != nil {
		t.Fatalf("NewRegistry nonexistent should not fail: %v", err)
	}
	if reg.ToolCount() != 0 {
		t.Errorf("expected 0 tools, got %d", reg.ToolCount())
	}
}

func TestNewRegistry_MissingNameField(t *testing.T) {
	dir := t.TempDir()
	writeToolYAML(t, dir, "bad", `
description: "No name field"
produces: ["domain"]
`)
	_, err := NewRegistry(dir)
	if err == nil {
		t.Fatal("expected error for manifest missing 'name'")
	}
}

func TestListTools(t *testing.T) {
	reg, _ := setupTestRegistry(t)

	tools := reg.ListTools()
	if len(tools) != 4 {
		t.Fatalf("ListTools returned %d, want 4", len(tools))
	}

	// Check that compound tool is identified.
	found := false
	for _, ts := range tools {
		if ts.Name == "subscope" {
			found = true
			if !ts.IsCompound {
				t.Error("subscope should be compound")
			}
			if len(ts.Replaces) != 2 {
				t.Errorf("subscope replaces = %v, want 2 items", ts.Replaces)
			}
		}
	}
	if !found {
		t.Error("subscope not found in ListTools")
	}
}

func TestGetTool_LazyLoads(t *testing.T) {
	reg, _ := setupTestRegistry(t)

	// Full manifest should not be loaded yet.
	reg.mu.RLock()
	_, loaded := reg.manifests["subfinder"]
	reg.mu.RUnlock()
	if loaded {
		t.Error("subfinder manifest should not be loaded before GetTool")
	}

	manifest, err := reg.GetTool("subfinder")
	if err != nil {
		t.Fatalf("GetTool: %v", err)
	}
	if manifest.Name != "subfinder" {
		t.Errorf("Name = %q, want %q", manifest.Name, "subfinder")
	}
	if manifest.Timeout != 120 {
		t.Errorf("Timeout = %d, want 120", manifest.Timeout)
	}

	// Should be cached now.
	reg.mu.RLock()
	_, loaded = reg.manifests["subfinder"]
	reg.mu.RUnlock()
	if !loaded {
		t.Error("subfinder manifest should be cached after GetTool")
	}

	// Second call should hit cache.
	manifest2, err := reg.GetTool("subfinder")
	if err != nil {
		t.Fatalf("GetTool cached: %v", err)
	}
	if manifest2 != manifest {
		t.Error("expected same pointer from cache")
	}
}

func TestGetTool_UnknownTool(t *testing.T) {
	reg, _ := setupTestRegistry(t)

	_, err := reg.GetTool("ghost")
	if err == nil {
		t.Fatal("expected error for unknown tool")
	}
}

func TestToolsForGap_Basic(t *testing.T) {
	reg, _ := setupTestRegistry(t)

	// "port" should return only nmap.
	portTools := reg.ToolsForGap("port")
	if len(portTools) != 1 {
		t.Fatalf("ToolsForGap(port) = %d, want 1", len(portTools))
	}
	if portTools[0].Name != "nmap" {
		t.Errorf("expected nmap, got %q", portTools[0].Name)
	}
}

func TestToolsForGap_CompoundPreference(t *testing.T) {
	reg, _ := setupTestRegistry(t)

	// "domain" should return subscope first (compound), then subfinder (fallback since replaced).
	domainTools := reg.ToolsForGap("domain")
	if len(domainTools) < 2 {
		t.Fatalf("ToolsForGap(domain) = %d, want >= 2", len(domainTools))
	}

	// subscope should be first (compound gets priority).
	if domainTools[0].Name != "subscope" {
		t.Errorf("first tool should be subscope (compound), got %q", domainTools[0].Name)
	}

	// subfinder should be in fallback (it's replaced by subscope).
	found := false
	for _, ts := range domainTools[1:] {
		if ts.Name == "subfinder" {
			found = true
		}
	}
	if !found {
		t.Error("subfinder should appear as fallback after subscope")
	}
}

func TestToolsForGap_CaseInsensitive(t *testing.T) {
	reg, _ := setupTestRegistry(t)

	tools := reg.ToolsForGap("Domain")
	if len(tools) == 0 {
		t.Fatal("expected tools for 'Domain' (case-insensitive)")
	}
}

func TestToolsForGap_NoMatch(t *testing.T) {
	reg, _ := setupTestRegistry(t)

	tools := reg.ToolsForGap("cryptocurrency")
	if len(tools) != 0 {
		t.Errorf("expected 0 tools for nonexistent gap, got %d", len(tools))
	}
}

func TestProducesHelper(t *testing.T) {
	tests := []struct {
		list     []string
		entity   string
		expected bool
	}{
		{[]string{"domain", "ip"}, "domain", true},
		{[]string{"domain", "ip"}, "Domain", true}, // case-insensitive
		{[]string{"domain", "ip"}, "port", false},
		{nil, "domain", false},
		{[]string{}, "domain", false},
	}

	for _, tt := range tests {
		got := produces(tt.list, tt.entity)
		if got != tt.expected {
			t.Errorf("produces(%v, %q) = %v, want %v", tt.list, tt.entity, got, tt.expected)
		}
	}
}
