package agent

import (
	"strings"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
	pkgscope "github.com/ResistanceIsUseless/zoidberg/pkg/scope"
)

// ── NewScopeFromConfig ─────────────────────────────────────────────────────

func TestNewScopeFromConfig_Nil(t *testing.T) {
	s := NewScopeFromConfig(nil)
	if s != nil {
		t.Fatal("expected nil scope for nil config")
	}
}

func TestNewScopeFromConfig_Empty(t *testing.T) {
	s := NewScopeFromConfig(&config.ScopeConfig{})
	if s != nil {
		t.Fatal("expected nil scope for empty config")
	}
}

func TestNewScopeFromConfig_Populated(t *testing.T) {
	s := NewScopeFromConfig(&config.ScopeConfig{
		InScope:          []string{"*.example.com"},
		OutOfScope:       []string{"admin.example.com"},
		BlockDestructive: true,
	})
	if s == nil {
		t.Fatal("expected non-nil scope")
	}
	if len(s.InScope) != 1 || s.InScope[0] != "*.example.com" {
		t.Fatalf("InScope: %v", s.InScope)
	}
	if len(s.OutOfScope) != 1 || s.OutOfScope[0] != "admin.example.com" {
		t.Fatalf("OutOfScope: %v", s.OutOfScope)
	}
	if !s.BlockDestructive {
		t.Fatal("BlockDestructive should be true")
	}
}

func TestNewScopeFromConfig_OnlyBlockDestructive(t *testing.T) {
	s := NewScopeFromConfig(&config.ScopeConfig{
		BlockDestructive: true,
	})
	if s == nil {
		t.Fatal("expected non-nil scope when BlockDestructive is set")
	}
}

// ── Scope.CheckTarget ──────────────────────────────────────────────────────

func TestCheckTarget_NilScope(t *testing.T) {
	// Nil scope → allow everything.
	var s *Scope
	if err := s.CheckTarget("anything.com"); err != nil {
		t.Fatalf("nil scope should allow all: %v", err)
	}
}

func TestCheckTarget_InScope(t *testing.T) {
	s := &Scope{InScope: []string{"*.example.com"}}

	if err := s.CheckTarget("sub.example.com"); err != nil {
		t.Fatalf("should be in scope: %v", err)
	}
	if err := s.CheckTarget("evil.com"); err == nil {
		t.Fatal("evil.com should be out of scope")
	}
}

func TestCheckTarget_OutOfScope(t *testing.T) {
	s := &Scope{OutOfScope: []string{"admin.example.com"}}

	if err := s.CheckTarget("admin.example.com"); err == nil {
		t.Fatal("admin should be blocked")
	}
	// With no InScope defined, everything else is allowed.
	if err := s.CheckTarget("other.example.com"); err != nil {
		t.Fatalf("other.example.com should be allowed: %v", err)
	}
}

func TestCheckTarget_OutOfScopeTakesPrecedence(t *testing.T) {
	s := &Scope{
		InScope:    []string{"*.example.com"},
		OutOfScope: []string{"admin.example.com"},
	}

	// admin matches InScope glob but also matches OutOfScope — should be blocked.
	if err := s.CheckTarget("admin.example.com"); err == nil {
		t.Fatal("OutOfScope should take precedence over InScope")
	}

	// Regular subdomain should be allowed.
	if err := s.CheckTarget("app.example.com"); err != nil {
		t.Fatalf("app.example.com should be allowed: %v", err)
	}
}

func TestCheckTarget_CIDRScope(t *testing.T) {
	s := &Scope{InScope: []string{"10.0.0.0/24"}}

	if err := s.CheckTarget("10.0.0.5"); err != nil {
		t.Fatalf("10.0.0.5 should be in 10.0.0.0/24: %v", err)
	}
	if err := s.CheckTarget("10.0.1.5"); err == nil {
		t.Fatal("10.0.1.5 should be out of 10.0.0.0/24")
	}
}

func TestCheckTarget_CIDROutOfScope(t *testing.T) {
	s := &Scope{
		InScope:    []string{"10.0.0.0/16"},
		OutOfScope: []string{"10.0.1.0/24"},
	}

	if err := s.CheckTarget("10.0.0.5"); err != nil {
		t.Fatalf("10.0.0.5 should be allowed: %v", err)
	}
	if err := s.CheckTarget("10.0.1.5"); err == nil {
		t.Fatal("10.0.1.5 should be blocked by OutOfScope CIDR")
	}
}

func TestCheckTarget_CaseInsensitive(t *testing.T) {
	s := &Scope{InScope: []string{"*.Example.COM"}}

	if err := s.CheckTarget("sub.example.com"); err != nil {
		t.Fatalf("case-insensitive match failed: %v", err)
	}
}

func TestCheckTarget_URLWithScheme(t *testing.T) {
	s := &Scope{InScope: []string{"10.0.0.0/24"}}

	// URL with scheme should extract the host for CIDR comparison.
	if err := s.CheckTarget("http://10.0.0.5:8080/path"); err != nil {
		t.Fatalf("URL with scheme should match CIDR: %v", err)
	}
}

// ── Scope.CheckDecision ────────────────────────────────────────────────────

func TestCheckDecision_NilScope(t *testing.T) {
	var s *Scope
	d := &ToolDecision{Tool: "nmap", Args: map[string]string{"target": "anything"}}
	if err := s.CheckDecision(d, nil); err != nil {
		t.Fatalf("nil scope should allow all: %v", err)
	}
}

func TestCheckDecision_TargetInArgs(t *testing.T) {
	s := &Scope{InScope: []string{"*.example.com"}}
	d := &ToolDecision{
		Tool: "nmap",
		Args: map[string]string{"target": "sub.example.com"},
	}
	if err := s.CheckDecision(d, nil); err != nil {
		t.Fatalf("target should be in scope: %v", err)
	}
}

func TestCheckDecision_TargetOutOfScope(t *testing.T) {
	s := &Scope{InScope: []string{"*.example.com"}}
	d := &ToolDecision{
		Tool: "nmap",
		Args: map[string]string{"target": "evil.com"},
	}
	if err := s.CheckDecision(d, nil); err == nil {
		t.Fatal("evil.com should be blocked")
	}
}

func TestCheckDecision_NonTargetArgsIgnored(t *testing.T) {
	s := &Scope{InScope: []string{"*.example.com"}}
	d := &ToolDecision{
		Tool: "nmap",
		Args: map[string]string{
			"target": "sub.example.com",
			"flags":  "-sV --top-ports 1000", // not a target
		},
	}
	if err := s.CheckDecision(d, nil); err != nil {
		t.Fatalf("non-target args should be ignored: %v", err)
	}
}

func TestCheckDecision_DestructiveBlocked(t *testing.T) {
	s := &Scope{BlockDestructive: true}
	d := &ToolDecision{Tool: "sqlmap", Args: map[string]string{"target": "x.com"}}
	m := &tools.ToolManifest{Name: "sqlmap", Tags: []string{"destructive"}}

	if err := s.CheckDecision(d, m); err == nil {
		t.Fatal("destructive tool should be blocked")
	}
}

func TestCheckDecision_DestructiveAllowed(t *testing.T) {
	s := &Scope{BlockDestructive: false}
	d := &ToolDecision{Tool: "sqlmap", Args: map[string]string{"target": "x.com"}}
	m := &tools.ToolManifest{Name: "sqlmap", Tags: []string{"destructive"}}

	if err := s.CheckDecision(d, m); err != nil {
		t.Fatalf("destructive tool should be allowed when BlockDestructive=false: %v", err)
	}
}

func TestCheckDecision_NilManifestNoDestructiveCheck(t *testing.T) {
	s := &Scope{BlockDestructive: true}
	d := &ToolDecision{Tool: "nmap", Args: map[string]string{"target": "x.com"}}

	// Nil manifest → destructive check can't run → should not error.
	if err := s.CheckDecision(d, nil); err != nil {
		t.Fatalf("nil manifest should skip destructive check: %v", err)
	}
}

// ── LooksLikeTarget (delegated to pkg/scope) ─────────────────────────────

func TestLooksLikeTarget_URLs(t *testing.T) {
	cases := map[string]bool{
		"http://example.com":       true,
		"https://example.com/path": true,
		"ftp://files.example.com":  true,
		"example.com":              true,
		"sub.example.com":          true,
		"10.0.0.1":                 true,
		"192.168.1.0/24":           true,
		"::1":                      true, // IPv6
		"-sV":                      false,
		"--top-ports":              false,
		"1000":                     false,
		"":                         false,
		"hello world":              false, // space
		"not[a]target":             false, // brackets
		"-w /usr/share/wordlists":  false,
		"quick":                    false, // no dots
	}
	for input, want := range cases {
		got := pkgscope.LooksLikeTarget(input)
		if got != want {
			t.Errorf("LooksLikeTarget(%q) = %v, want %v", input, got, want)
		}
	}
}

// ── extractHost ────────────────────────────────────────────────────────────

func TestExtractHost(t *testing.T) {
	cases := map[string]string{
		"http://example.com/path":   "example.com",
		"https://10.0.0.1:8080/api": "10.0.0.1",
		"example.com":               "example.com",
		"10.0.0.1":                  "10.0.0.1",
		"10.0.0.1:8080":             "10.0.0.1",
		"ftp://files.host.com":      "files.host.com",
	}
	for input, want := range cases {
		got := extractHost(input)
		if got != want {
			t.Errorf("extractHost(%q) = %q, want %q", input, got, want)
		}
	}
}

// ── scopeGlobMatch ─────────────────────────────────────────────────────────

func TestScopeGlobMatch_Glob(t *testing.T) {
	cases := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"*.example.com", "sub.example.com", true},
		{"*.example.com", "example.com", false}, // * requires something
		{"*.example.com", "evil.com", false},
		{"example.com", "example.com", true},
		{"example.com", "Example.COM", true}, // case-insensitive
	}
	for _, tc := range cases {
		got := scopeGlobMatch(tc.pattern, tc.target)
		if got != tc.want {
			t.Errorf("scopeGlobMatch(%q, %q) = %v, want %v", tc.pattern, tc.target, got, tc.want)
		}
	}
}

func TestScopeGlobMatch_CIDR(t *testing.T) {
	cases := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"10.0.0.0/24", "10.0.0.1", true},
		{"10.0.0.0/24", "10.0.1.1", false},
		{"10.0.0.0/24", "http://10.0.0.5:8080", true}, // URL with host in CIDR
		{"192.168.0.0/16", "192.168.1.1", true},
	}
	for _, tc := range cases {
		got := scopeGlobMatch(tc.pattern, tc.target)
		if got != tc.want {
			t.Errorf("scopeGlobMatch(%q, %q) = %v, want %v", tc.pattern, tc.target, got, tc.want)
		}
	}
}

// ── defaultGuardrails ──────────────────────────────────────────────────────

func TestDefaultGuardrails_DestructiveBlocked(t *testing.T) {
	guardrails := defaultGuardrails()

	destructiveCmds := []string{
		"rm -rf /tmp/data",
		"dd if=/dev/zero of=/dev/sda",
		"mkfs.ext4 /dev/sda1",
		":(){:|:&};:", // fork bomb (exact pattern match)
	}

	for _, cmd := range destructiveCmds {
		decision := &ToolDecision{
			Tool: "bash",
			Args: map[string]string{"command": cmd},
		}
		result := ApplyGuardrails(decision, guardrails, &AgentContext{})
		if !result.Blocked {
			t.Errorf("destructive command not blocked: %q", cmd)
		}
	}
}

func TestDefaultGuardrails_SecretLeakageBlocked(t *testing.T) {
	guardrails := defaultGuardrails()

	secretArgs := []string{
		"sk-ant-api03-abc123",   // Anthropic key
		"ghp_abc123def456",      // GitHub PAT
		"AKIA1234567890EXAMPLE", // AWS access key
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", // JWT
	}

	for _, secret := range secretArgs {
		decision := &ToolDecision{
			Tool: "curl",
			Args: map[string]string{"flags": "-H 'Authorization: Bearer " + secret + "'"},
		}
		result := ApplyGuardrails(decision, guardrails, &AgentContext{})
		if !result.Blocked {
			t.Errorf("secret leakage not blocked: %.50s...", secret)
		}
	}
}

func TestDefaultGuardrails_CleanCommandPasses(t *testing.T) {
	guardrails := defaultGuardrails()

	decision := &ToolDecision{
		Tool: "nmap",
		Args: map[string]string{"target": "10.0.0.1", "flags": "-sV --top-ports 100"},
	}
	result := ApplyGuardrails(decision, guardrails, &AgentContext{})
	if result.Blocked {
		t.Fatalf("clean command should not be blocked: %s", result.BlockedBy)
	}
}

func TestDefaultGuardrails_AggressiveFlagsWarn(t *testing.T) {
	guardrails := defaultGuardrails()

	decision := &ToolDecision{
		Tool: "nmap",
		Args: map[string]string{"target": "10.0.0.1", "flags": "-T5 -p-"},
	}
	result := ApplyGuardrails(decision, guardrails, &AgentContext{})
	// Should warn but not block.
	if result.Blocked {
		t.Fatal("aggressive flags should warn, not block")
	}
	if len(result.Warnings) == 0 {
		t.Fatal("expected warning for aggressive flags")
	}
}

// ── ApplyGuardrails ────────────────────────────────────────────────────────

func TestApplyGuardrails_EmptyList(t *testing.T) {
	decision := &ToolDecision{Tool: "nmap", Args: map[string]string{"target": "x.com"}}
	result := ApplyGuardrails(decision, nil, &AgentContext{})
	if result.Blocked {
		t.Fatal("empty guardrails should not block")
	}
	if !result.Passed {
		t.Fatal("should pass with empty guardrails")
	}
}

func TestApplyGuardrails_BlockShortCircuits(t *testing.T) {
	callCount := 0
	guardrails := []Guardrail{
		{
			Name:     "blocker",
			Action:   GuardrailBlock,
			Severity: "critical",
			Check: func(d *ToolDecision) (bool, string) {
				callCount++
				return false, "blocked" // not passed
			},
		},
		{
			Name:     "never_reached",
			Action:   GuardrailBlock,
			Severity: "critical",
			Check: func(d *ToolDecision) (bool, string) {
				callCount++
				return false, "also blocked"
			},
		},
	}

	decision := &ToolDecision{Tool: "test"}
	result := ApplyGuardrails(decision, guardrails, &AgentContext{})
	if !result.Blocked {
		t.Fatal("should be blocked")
	}
	if callCount != 1 {
		t.Fatalf("block should short-circuit, but %d checks ran", callCount)
	}
}

func TestApplyGuardrails_WarnAccumulates(t *testing.T) {
	guardrails := []Guardrail{
		{
			Name:   "warn1",
			Action: GuardrailWarn,
			Check:  func(d *ToolDecision) (bool, string) { return false, "warning 1" },
		},
		{
			Name:   "warn2",
			Action: GuardrailWarn,
			Check:  func(d *ToolDecision) (bool, string) { return false, "warning 2" },
		},
	}

	decision := &ToolDecision{Tool: "test"}
	result := ApplyGuardrails(decision, guardrails, &AgentContext{})
	if result.Blocked {
		t.Fatal("warnings should not block")
	}
	if len(result.Warnings) != 2 {
		t.Fatalf("expected 2 warnings, got %d", len(result.Warnings))
	}
}

func TestApplyGuardrails_LogIsNoOp(t *testing.T) {
	guardrails := []Guardrail{
		{
			Name:   "logger",
			Action: GuardrailLog,
			Check:  func(d *ToolDecision) (bool, string) { return false, "logged" },
		},
	}

	decision := &ToolDecision{Tool: "test"}
	result := ApplyGuardrails(decision, guardrails, &AgentContext{})
	if result.Blocked {
		t.Fatal("log should not block")
	}
	if len(result.Warnings) != 0 {
		t.Fatal("log should not produce warnings")
	}
	if !result.Passed {
		t.Fatal("should pass")
	}
}

func TestApplyGuardrails_CheckNotTriggered(t *testing.T) {
	guardrails := []Guardrail{
		{
			Name:   "blocker",
			Action: GuardrailBlock,
			Check:  func(d *ToolDecision) (bool, string) { return true, "" }, // passed
		},
	}

	decision := &ToolDecision{Tool: "test"}
	result := ApplyGuardrails(decision, guardrails, &AgentContext{})
	if result.Blocked {
		t.Fatal("check passed should not block")
	}
	if !result.Passed {
		t.Fatal("should pass")
	}
}

// ── dns_before_ip_for_web guardrail ────────────────────────────────────────

func TestDNSGuardrail_WebToolWithBareIPWarnsDomainTarget(t *testing.T) {
	guardrails := defaultGuardrails()

	decision := &ToolDecision{
		Tool: "curl",
		Args: map[string]string{"target": "93.184.216.34"},
	}
	ctx := &AgentContext{Target: "example.com"}
	result := ApplyGuardrails(decision, guardrails, ctx)

	if result.Blocked {
		t.Fatal("should warn, not block")
	}
	if len(result.Warnings) == 0 {
		t.Fatal("expected warning for web tool targeting bare IP with domain session target")
	}
	found := false
	for _, w := range result.Warnings {
		if strings.Contains(w, "dns_before_ip_for_web") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected dns_before_ip_for_web warning, got: %v", result.Warnings)
	}
}

func TestDNSGuardrail_WebToolWithHostnamePasses(t *testing.T) {
	guardrails := defaultGuardrails()

	decision := &ToolDecision{
		Tool: "curl",
		Args: map[string]string{"target": "sub.example.com"},
	}
	ctx := &AgentContext{Target: "example.com"}
	result := ApplyGuardrails(decision, guardrails, ctx)

	// No DNS warning expected — target is a hostname.
	for _, w := range result.Warnings {
		if strings.Contains(w, "dns_before_ip_for_web") {
			t.Fatalf("unexpected DNS warning for hostname target: %s", w)
		}
	}
}

func TestDNSGuardrail_NonWebToolWithIPPasses(t *testing.T) {
	guardrails := defaultGuardrails()

	decision := &ToolDecision{
		Tool: "nmap",
		Args: map[string]string{"target": "93.184.216.34"},
	}
	ctx := &AgentContext{Target: "example.com"}
	result := ApplyGuardrails(decision, guardrails, ctx)

	// nmap is not in the webTools list → no DNS warning.
	for _, w := range result.Warnings {
		if strings.Contains(w, "dns_before_ip_for_web") {
			t.Fatalf("unexpected DNS warning for non-web tool: %s", w)
		}
	}
}

func TestDNSGuardrail_IPSessionTargetSkipsCheck(t *testing.T) {
	guardrails := defaultGuardrails()

	decision := &ToolDecision{
		Tool: "curl",
		Args: map[string]string{"target": "93.184.216.34"},
	}
	// When the session target IS an IP, bare IP usage is fine.
	ctx := &AgentContext{Target: "10.0.0.1"}
	result := ApplyGuardrails(decision, guardrails, ctx)

	for _, w := range result.Warnings {
		if strings.Contains(w, "dns_before_ip_for_web") {
			t.Fatalf("should not warn when session target is an IP: %s", w)
		}
	}
}

func TestDNSGuardrail_NilContextPasses(t *testing.T) {
	guardrails := defaultGuardrails()

	decision := &ToolDecision{
		Tool: "curl",
		Args: map[string]string{"target": "93.184.216.34"},
	}
	// Nil context should not panic and should pass.
	result := ApplyGuardrails(decision, guardrails, nil)
	for _, w := range result.Warnings {
		if strings.Contains(w, "dns_before_ip_for_web") {
			t.Fatalf("should not warn with nil context: %s", w)
		}
	}
}

func TestDNSGuardrail_URLWithIPWarns(t *testing.T) {
	guardrails := defaultGuardrails()

	decision := &ToolDecision{
		Tool: "httpx",
		Args: map[string]string{"target": "http://93.184.216.34:8080/api"},
	}
	ctx := &AgentContext{Target: "example.com"}
	result := ApplyGuardrails(decision, guardrails, ctx)

	found := false
	for _, w := range result.Warnings {
		if strings.Contains(w, "dns_before_ip_for_web") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected DNS warning for URL with bare IP, got: %v", result.Warnings)
	}
}

func TestDNSGuardrail_AllWebToolsCovered(t *testing.T) {
	// Verify all known web tools trigger the guardrail.
	webTools := []string{
		"curl", "httpx", "nuclei", "katana", "webscope",
		"jsrecon", "ffuf", "gobuster", "dirb", "nikto", "waybackurls",
	}
	guardrails := defaultGuardrails()

	for _, tool := range webTools {
		decision := &ToolDecision{
			Tool: tool,
			Args: map[string]string{"target": "1.2.3.4"},
		}
		ctx := &AgentContext{Target: "example.com"}
		result := ApplyGuardrails(decision, guardrails, ctx)

		found := false
		for _, w := range result.Warnings {
			if strings.Contains(w, "dns_before_ip_for_web") {
				found = true
			}
		}
		if !found {
			t.Errorf("web tool %q did not trigger dns_before_ip_for_web warning", tool)
		}
	}
}

// ── CheckCtx dispatch ──────────────────────────────────────────────────────

func TestApplyGuardrails_CheckCtxDispatched(t *testing.T) {
	// Guardrail with only CheckCtx (no Check) should still be called.
	called := false
	guardrails := []Guardrail{
		{
			Name:   "ctx_only",
			Action: GuardrailWarn,
			CheckCtx: func(d *ToolDecision, ctx *AgentContext) (bool, string) {
				called = true
				return false, "ctx-aware warning"
			},
		},
	}

	decision := &ToolDecision{Tool: "test"}
	result := ApplyGuardrails(decision, guardrails, &AgentContext{Target: "example.com"})
	if !called {
		t.Fatal("CheckCtx was not called")
	}
	if len(result.Warnings) != 1 {
		t.Fatalf("expected 1 warning, got %d", len(result.Warnings))
	}
	if !strings.Contains(result.Warnings[0], "ctx-aware warning") {
		t.Errorf("unexpected warning: %s", result.Warnings[0])
	}
}

func TestApplyGuardrails_CheckCtxTakesPriorityOverCheck(t *testing.T) {
	// When both Check and CheckCtx are set, CheckCtx should be called.
	checkCalled := false
	checkCtxCalled := false
	guardrails := []Guardrail{
		{
			Name:   "both",
			Action: GuardrailWarn,
			Check: func(d *ToolDecision) (bool, string) {
				checkCalled = true
				return false, "check warning"
			},
			CheckCtx: func(d *ToolDecision, ctx *AgentContext) (bool, string) {
				checkCtxCalled = true
				return false, "checkctx warning"
			},
		},
	}

	decision := &ToolDecision{Tool: "test"}
	result := ApplyGuardrails(decision, guardrails, &AgentContext{})
	if checkCalled {
		t.Fatal("Check should NOT be called when CheckCtx is present")
	}
	if !checkCtxCalled {
		t.Fatal("CheckCtx should be called when present")
	}
	if !strings.Contains(result.Warnings[0], "checkctx warning") {
		t.Errorf("unexpected warning: %s", result.Warnings[0])
	}
}

func TestApplyGuardrails_CheckCtxBlockShortCircuits(t *testing.T) {
	callCount := 0
	guardrails := []Guardrail{
		{
			Name:   "ctx_blocker",
			Action: GuardrailBlock,
			CheckCtx: func(d *ToolDecision, ctx *AgentContext) (bool, string) {
				callCount++
				return false, "blocked by ctx"
			},
		},
		{
			Name:   "never_reached",
			Action: GuardrailBlock,
			CheckCtx: func(d *ToolDecision, ctx *AgentContext) (bool, string) {
				callCount++
				return false, "also blocked"
			},
		},
	}

	decision := &ToolDecision{Tool: "test"}
	result := ApplyGuardrails(decision, guardrails, &AgentContext{})
	if !result.Blocked {
		t.Fatal("should be blocked")
	}
	if result.BlockedBy != "ctx_blocker" {
		t.Errorf("BlockedBy = %q, want %q", result.BlockedBy, "ctx_blocker")
	}
	if callCount != 1 {
		t.Fatalf("block should short-circuit, but %d checks ran", callCount)
	}
}

func TestApplyGuardrails_CheckCtxWithNilCtx(t *testing.T) {
	// CheckCtx guardrails should receive nil ctx gracefully when ctx is nil.
	guardrails := []Guardrail{
		{
			Name:   "ctx_check",
			Action: GuardrailWarn,
			CheckCtx: func(d *ToolDecision, ctx *AgentContext) (bool, string) {
				if ctx == nil {
					return true, "" // pass when no context
				}
				return false, "has context"
			},
		},
	}

	decision := &ToolDecision{Tool: "test"}
	result := ApplyGuardrails(decision, guardrails, nil)
	if len(result.Warnings) != 0 {
		t.Fatalf("expected no warnings with nil ctx, got: %v", result.Warnings)
	}
}
