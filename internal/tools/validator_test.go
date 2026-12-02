package tools

import "testing"

func TestValidateToolInputRejectsIPTargetsForWebTools(t *testing.T) {
	manifest := &ToolManifest{
		Name:     "httpx",
		Requires: []string{"domain", "endpoint", "ip"},
		Tags:     []string{"web", "http"},
	}

	for _, target := range []string{
		"192.0.2.10",
		"192.0.2.10:443",
		"https://192.0.2.10/",
		"https://example.com/,https://192.0.2.10/",
	} {
		t.Run(target, func(t *testing.T) {
			if err := ValidateToolInput(manifest, target); err == nil {
				t.Fatalf("ValidateToolInput(%q) = nil, want DNS-hostname error", target)
			}
		})
	}

	if err := ValidateToolInput(manifest, "app.example.com"); err != nil {
		t.Fatalf("hostname rejected: %v", err)
	}
}

func TestValidateToolInputAllowsIPForNetworkTool(t *testing.T) {
	manifest := &ToolManifest{
		Name:     "nmap",
		Requires: []string{"ip", "domain"},
		Tags:     []string{"network", "ports"},
	}

	if err := ValidateToolInput(manifest, "192.0.2.10"); err != nil {
		t.Fatalf("IP target rejected: %v", err)
	}
}
