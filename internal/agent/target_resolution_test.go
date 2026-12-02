package agent

import (
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

func TestSubdomainEnumeratorTargetError(t *testing.T) {
	subdomainTool := &tools.ToolManifest{
		Name: "subscope",
		Tags: []string{"subdomain"},
	}

	tests := []struct {
		name        string
		scopeTarget string
		target      string
		manifest    *tools.ToolManifest
		wantBlocked bool
	}{
		{
			name:        "user subdomain cannot be rewritten to its parent",
			scopeTarget: "app.example.com",
			target:      "example.com",
			manifest:    subdomainTool,
			wantBlocked: true,
		},
		{
			name:        "selected leaf host is blocked",
			scopeTarget: "example.com",
			target:      "app.example.com",
			manifest:    subdomainTool,
			wantBlocked: true,
		},
		{
			name:        "apex target is allowed",
			scopeTarget: "example.com",
			target:      "example.com",
			manifest:    subdomainTool,
		},
		{
			name:        "other tools may target a leaf host",
			scopeTarget: "app.example.com",
			target:      "app.example.com",
			manifest:    &tools.ToolManifest{Name: "httpx", Tags: []string{"web"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := subdomainEnumeratorTargetError(tt.scopeTarget, tt.target, tt.manifest)
			if blocked := got != ""; blocked != tt.wantBlocked {
				t.Fatalf("blocked = %v, want %v (reason: %q)", blocked, tt.wantBlocked, got)
			}
		})
	}
}

func TestResolveTargetForToolDoesNotRewriteTargets(t *testing.T) {
	tests := []struct {
		name     string
		manifest *tools.ToolManifest
		target   string
	}{
		{
			name: "subdomain enumerator keeps subdomain unchanged",
			manifest: &tools.ToolManifest{
				Name:     "subscope",
				Requires: []string{"domain"},
				Tags:     []string{"subdomain"},
			},
			target: "app.example.com",
		},
		{
			name: "web tool keeps hostname despite ip requirement",
			manifest: &tools.ToolManifest{
				Name:     "httpx",
				Requires: []string{"domain", "endpoint", "ip"},
				Tags:     []string{"web", "http"},
			},
			target: "app.example.com",
		},
		{
			name: "network scanner keeps IP target",
			manifest: &tools.ToolManifest{
				Name:     "nmap",
				Requires: []string{"ip", "domain"},
				Tags:     []string{"network", "ports"},
			},
			target: "192.0.2.10",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := map[string]string{"target": tt.target}
			(&Agent{}).resolveTargetForTool("session", tt.manifest, args)
			if got := args["target"]; got != tt.target {
				t.Fatalf("target changed to %q, want %q", got, tt.target)
			}
		})
	}
}

func TestToolSelectTierUsesSmartByDefault(t *testing.T) {
	a := &Agent{config: &config.Config{}}
	if got := a.toolSelectTier(); got != "smart" {
		t.Fatalf("toolSelectTier() = %q, want smart", got)
	}

	a.config.Agent.Quick = true
	if got := a.toolSelectTier(); got != "smart" {
		t.Fatalf("quick-mode toolSelectTier() = %q, want smart", got)
	}
}
