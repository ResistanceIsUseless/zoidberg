package scope

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/pkg/proto"
)

func TestLoad(t *testing.T) {
	s, err := Load(filepath.Join("testdata", "valid.yaml"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if s.Engagement != "acme-q2-2026" {
		t.Errorf("Engagement = %q, want %q", s.Engagement, "acme-q2-2026")
	}
	if !s.ActiveEnabled {
		t.Error("ActiveEnabled should be true")
	}
	if len(s.AllowedPorts) != 4 {
		t.Errorf("AllowedPorts len = %d, want 4", len(s.AllowedPorts))
	}
	if len(s.Domains()) != 2 {
		t.Errorf("Domains len = %d, want 2", len(s.Domains()))
	}
	if len(s.ExcludedDomains()) != 1 {
		t.Errorf("ExcludedDomains len = %d, want 1", len(s.ExcludedDomains()))
	}
	if len(s.CIDRs()) != 1 {
		t.Errorf("CIDRs len = %d, want 1", len(s.CIDRs()))
	}
}

func TestLoadInvalid(t *testing.T) {
	_, err := Load(filepath.Join("testdata", "invalid.yaml"))
	if err == nil {
		t.Fatal("expected error for invalid YAML, got nil")
	}
}

func TestLoadMissing(t *testing.T) {
	_, err := Load("nonexistent.yaml")
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestParseEmptyEngagement(t *testing.T) {
	_, err := Parse([]byte(`engagement: ""`))
	if err == nil {
		t.Fatal("expected error for empty engagement, got nil")
	}
}

func validScope(t *testing.T) *Scope {
	t.Helper()
	s, err := Load(filepath.Join("testdata", "valid.yaml"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return s
}

func TestValidateTarget_Domains(t *testing.T) {
	s := validScope(t)
	ctx := context.Background()

	// In-scope: matches *.acme.example
	for _, target := range []string{
		"app.acme.example",
		"deep.sub.acme.example",
		"APP.ACME.EXAMPLE",
		"https://app.acme.example/path",
	} {
		if err := s.ValidateTarget(ctx, target); err != nil {
			t.Errorf("ValidateTarget(%q) should be allowed: %v", target, err)
		}
	}

	// In-scope: exact match acme-staging.example
	if err := s.ValidateTarget(ctx, "acme-staging.example"); err != nil {
		t.Errorf("ValidateTarget(acme-staging.example) should be allowed: %v", err)
	}

	// Out-of-scope: not in any domain
	if err := s.ValidateTarget(ctx, "evil.com"); err == nil {
		t.Error("ValidateTarget(evil.com) should be denied")
	}
}

func TestValidateTarget_ExcludedDomain(t *testing.T) {
	s := validScope(t)
	ctx := context.Background()

	// billing.acme.example is excluded even though *.acme.example is allowed.
	if err := s.ValidateTarget(ctx, "billing.acme.example"); err == nil {
		t.Error("ValidateTarget(billing.acme.example) should be denied (excluded)")
	}
}

func TestValidateTarget_CIDR(t *testing.T) {
	s := validScope(t)
	ctx := context.Background()

	// In-scope: 198.51.100.0/24
	if err := s.ValidateTarget(ctx, "198.51.100.42"); err != nil {
		t.Errorf("ValidateTarget(198.51.100.42) should be allowed: %v", err)
	}

	// Out-of-scope: different subnet
	if err := s.ValidateTarget(ctx, "198.51.101.1"); err == nil {
		t.Error("ValidateTarget(198.51.101.1) should be denied")
	}
}

func TestValidateTarget_AllowedPorts(t *testing.T) {
	s := validScope(t)
	ctx := context.Background()

	// Allowed port
	if err := s.ValidateTarget(ctx, "app.acme.example:443"); err != nil {
		t.Errorf("port 443 should be allowed: %v", err)
	}

	// Disallowed port
	if err := s.ValidateTarget(ctx, "app.acme.example:9999"); err == nil {
		t.Error("port 9999 should be denied")
	}

	// No port specified — should not be blocked by port check
	if err := s.ValidateTarget(ctx, "app.acme.example"); err != nil {
		t.Errorf("no port should be allowed: %v", err)
	}
}

func TestRequiresActive(t *testing.T) {
	s := validScope(t)
	ctx := context.Background()

	// active_enabled is true in the fixture
	if err := s.RequiresActive(ctx, "app.acme.example"); err != nil {
		t.Errorf("RequiresActive should pass when active_enabled=true: %v", err)
	}

	// Disable active
	s.ActiveEnabled = false
	if err := s.RequiresActive(ctx, "app.acme.example"); err == nil {
		t.Error("RequiresActive should fail when active_enabled=false")
	}
}

func TestDryRun(t *testing.T) {
	s := validScope(t)
	ctx := context.Background()

	// In-scope target → Allow regardless of dry_run
	if v := s.DryRun(ctx, "app.acme.example"); v != proto.Allow {
		t.Errorf("DryRun(in-scope) = %v, want Allow", v)
	}

	// Out-of-scope with dry_run=false → Deny
	if v := s.DryRun(ctx, "evil.com"); v != proto.Deny {
		t.Errorf("DryRun(out-of-scope, dry_run=false) = %v, want Deny", v)
	}

	// Out-of-scope with dry_run=true → DryRunVerdict
	s.DryRunMode = true
	if v := s.DryRun(ctx, "evil.com"); v != proto.DryRunVerdict {
		t.Errorf("DryRun(out-of-scope, dry_run=true) = %v, want DryRunVerdict", v)
	}
}

func TestValidateTarget_CancelledContext(t *testing.T) {
	s := validScope(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := s.ValidateTarget(ctx, "app.acme.example"); err == nil {
		t.Error("ValidateTarget with cancelled context should return error")
	}
}

func TestValidateTarget_NoConstraints(t *testing.T) {
	s, err := Parse([]byte(`engagement: test`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	ctx := context.Background()

	// No domains or CIDRs → everything allowed
	if err := s.ValidateTarget(ctx, "anything.com"); err != nil {
		t.Errorf("no constraints should allow everything: %v", err)
	}
}
