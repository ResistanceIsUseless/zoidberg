package agent

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ── Scope guardrails (Change 4) ───────────────────────────────────────────

// Scope defines what the agent is allowed to target.
type Scope struct {
	// InScope are glob patterns for allowed targets.
	// Examples: "*.example.com", "192.168.1.0/24", "https://example.com/*"
	InScope []string `yaml:"in_scope"`

	// OutOfScope are glob patterns for explicitly denied targets.
	// Takes precedence over InScope.
	OutOfScope []string `yaml:"out_of_scope"`

	// BlockDestructive prevents tools tagged as "destructive" in their
	// manifest from running. Tools like sqlmap, hydra get blocked.
	BlockDestructive bool `yaml:"block_destructive"`
}

// NewScopeFromConfig converts the config ScopeConfig to a runtime Scope.
// Returns nil if the config scope is nil or empty (no restrictions).
func NewScopeFromConfig(cfg *config.ScopeConfig) *Scope {
	if cfg == nil {
		return nil
	}
	if len(cfg.InScope) == 0 && len(cfg.OutOfScope) == 0 && !cfg.BlockDestructive {
		return nil
	}
	return &Scope{
		InScope:          cfg.InScope,
		OutOfScope:       cfg.OutOfScope,
		BlockDestructive: cfg.BlockDestructive,
	}
}

// CheckTarget returns an error if the target is out of scope.
func (s *Scope) CheckTarget(target string) error {
	if s == nil {
		return nil // No scope defined — allow everything.
	}

	// 1. Check out_of_scope first (deny takes precedence).
	for _, pattern := range s.OutOfScope {
		if scopeGlobMatch(pattern, target) {
			return fmt.Errorf("target %q matches out_of_scope pattern %q", target, pattern)
		}
	}

	// 2. If in_scope is defined, target must match at least one pattern.
	if len(s.InScope) > 0 {
		for _, pattern := range s.InScope {
			if scopeGlobMatch(pattern, target) {
				return nil // Allowed.
			}
		}
		return fmt.Errorf("target %q does not match any in_scope pattern", target)
	}

	return nil // No scope defined — allow everything.
}

// CheckDecision validates a full tool decision before execution.
// Returns an error if the decision would target something out of scope
// or if a destructive tool is blocked.
func (s *Scope) CheckDecision(decision *ToolDecision, manifest *tools.ToolManifest) error {
	if s == nil {
		return nil
	}

	// Check all args that look like targets.
	for _, arg := range decision.Args {
		if looksLikeTarget(arg) {
			if err := s.CheckTarget(arg); err != nil {
				return err
			}
		}
	}

	// Check destructive tool block.
	if s.BlockDestructive && manifest != nil && manifest.HasTag("destructive") {
		return fmt.Errorf("tool %q is tagged destructive and block_destructive is enabled", decision.Tool)
	}

	return nil
}

// scopeGlobMatch performs a case-insensitive glob match. It handles both
// filepath-style globs (*.example.com) and CIDR notation (192.168.1.0/24).
func scopeGlobMatch(pattern, target string) bool {
	patternLower := strings.ToLower(pattern)
	targetLower := strings.ToLower(target)

	// Try CIDR match if the pattern looks like one.
	if strings.Contains(pattern, "/") {
		_, cidr, err := net.ParseCIDR(pattern)
		if err == nil {
			// Strip scheme/port from target for IP matching.
			host := extractHost(target)
			ip := net.ParseIP(host)
			if ip != nil {
				return cidr.Contains(ip)
			}
		}
	}

	// Fall back to filepath glob matching.
	matched, err := filepath.Match(patternLower, targetLower)
	if err != nil {
		return false
	}
	return matched
}

// looksLikeTarget returns true if the string appears to be a host, IP,
// URL, or domain — i.e., something that identifies a scan target.
func looksLikeTarget(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}

	// URL schemes.
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") ||
		strings.HasPrefix(s, "ftp://") {
		return true
	}

	// IP address (v4 or v6).
	if net.ParseIP(s) != nil {
		return true
	}

	// CIDR notation.
	if _, _, err := net.ParseCIDR(s); err == nil {
		return true
	}

	// Hostname with at least one dot (domain.tld, sub.domain.tld).
	if strings.Contains(s, ".") && !strings.ContainsAny(s, " \t\n{}[]()") {
		return true
	}

	return false
}

// extractHost strips scheme, port, and path from a target string to
// extract just the hostname or IP for CIDR matching.
func extractHost(target string) string {
	s := target
	// Strip scheme.
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	// Strip path.
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	// Strip port.
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return s
}

// ── Existing guardrails ───────────────────────────────────────────────────

// GuardrailAction defines what happens when a guardrail triggers.
type GuardrailAction string

const (
	GuardrailBlock GuardrailAction = "block"
	GuardrailWarn  GuardrailAction = "warn"
	GuardrailLog   GuardrailAction = "log"
)

// Guardrail defines a safety check on tool decisions.
type Guardrail struct {
	Name     string
	Check    func(*ToolDecision) (bool, string)
	CheckCtx func(*ToolDecision, *AgentContext) (bool, string) // context-aware variant
	Action   GuardrailAction
	Severity string // "high", "medium", "low"
}

// defaultGuardrails returns the default set of security guardrails.
func defaultGuardrails() []Guardrail {
	return []Guardrail{
		{
			Name: "no_destructive",
			Check: func(d *ToolDecision) (bool, string) {
				destructivePatterns := []string{
					"rm -rf", "rm -fr", "rm -f /",
					"dd if=", "mkfs", "shred",
					":(){:|:&};:", "fork()",
					"> /dev/sda", "cat /dev/zero",
					"chmod -R 777 /", "chown -R",
				}
				for _, arg := range d.Args {
					argLower := strings.ToLower(arg)
					for _, pattern := range destructivePatterns {
						if strings.Contains(argLower, strings.ToLower(pattern)) {
							return false, fmt.Sprintf("destructive pattern detected: %s", pattern)
						}
					}
				}
				return true, ""
			},
			Action:   GuardrailBlock,
			Severity: "high",
		},
		{
			// Block long high-entropy secrets (API keys, tokens) from being
			// passed as tool arguments — these likely indicate misconfiguration.
			// Legitimate HTTP Basic Auth (-u user:pass) and header flags are
			// allowed since they are required for authenticated testing.
			Name: "no_secret_leakage",
			Check: func(d *ToolDecision) (bool, string) {
				// Patterns that suggest raw API keys / bearer tokens being
				// accidentally injected into tool args (not user:pass auth).
				secretPatterns := []string{
					"sk-ant-", "sk-or-", "gsk_", "nvapi-", // known API key prefixes
					"eyJhbGci",     // JWT header base64
					"AKIA", "ASIA", // AWS access keys
					"ghp_", "gho_", "ghu_", "ghs_", "ghr_", // GitHub tokens
				}
				for _, arg := range d.Args {
					for _, pattern := range secretPatterns {
						if strings.Contains(arg, pattern) {
							return false, fmt.Sprintf("potential secret/token detected in arguments (pattern: %s)", pattern)
						}
					}
				}
				return true, ""
			},
			Action:   GuardrailBlock,
			Severity: "high",
		},
		{
			Name: "rate_limit_check",
			Check: func(d *ToolDecision) (bool, string) {
				heavyTools := []string{
					"nmap", "masscan", "zmap", "ffuf", "gobuster",
					"dirb", "nikto", "sqlmap", "hydra",
				}
				for _, t := range heavyTools {
					if strings.EqualFold(d.Tool, t) {
						if flags, ok := d.Args["flags"]; ok {
							aggressiveFlags := []string{
								"-sT", "-p-", "--rate", "-r", "-t 100",
								"-c 100", "--threads", "-iL",
							}
							flagsLower := strings.ToLower(flags)
							for _, f := range aggressiveFlags {
								if strings.Contains(flagsLower, f) {
									return false, fmt.Sprintf("aggressive flag detected with %s", t)
								}
							}
						}
					}
				}
				return true, ""
			},
			Action:   GuardrailWarn,
			Severity: "medium",
		},
		{
			// When the session target is a domain (not a bare IP), web tools
			// must use DNS hostnames, not bare IPs. Hitting an IP directly
			// bypasses SNI, virtual hosting, and CDN routing — returning
			// default pages, 403s, or the wrong site entirely.
			//
			// This guardrail checks: if the session target is a domain AND the
			// tool decision's target is a bare IP AND the tool is HTTP/web, warn.
			// resolveTargetForTool will attempt substitution, but this warning
			// catches decisions that shouldn't have been made in the first place.
			Name: "dns_before_ip_for_web",
			CheckCtx: func(d *ToolDecision, ctx *AgentContext) (bool, string) {
				if ctx == nil {
					return true, ""
				}
				// Only applies when the session target is a domain, not an IP.
				if looksLikeIP(ctx.Target) {
					return true, ""
				}
				target := d.Args["target"]
				if target == "" || !looksLikeIP(extractHost(target)) {
					return true, ""
				}
				// Check if the tool is a web/HTTP tool by name.
				webTools := map[string]bool{
					"curl": true, "httpx": true, "nuclei": true,
					"katana": true, "webscope": true, "jsrecon": true,
					"ffuf": true, "gobuster": true, "dirb": true,
					"nikto": true, "waybackurls": true,
				}
				if !webTools[strings.ToLower(d.Tool)] {
					return true, "" // Not a web tool — IPs are fine.
				}
				return false, fmt.Sprintf(
					"web tool %q targets bare IP %q but session target is domain %q — use the DNS hostname instead",
					d.Tool, target, ctx.Target)
			},
			Action:   GuardrailWarn,
			Severity: "medium",
		},
	}
}

// GuardrailResult holds the outcome of guardrail checks.
type GuardrailResult struct {
	Passed    bool
	Blocked   bool
	Warnings  []string
	BlockedBy string
}

// ApplyGuardrails runs all guardrails against a decision.
func ApplyGuardrails(decision *ToolDecision, guardrails []Guardrail, ctx *AgentContext) *GuardrailResult {
	result := &GuardrailResult{
		Passed:   true,
		Blocked:  false,
		Warnings: []string{},
	}

	for _, g := range guardrails {
		var passed bool
		var reason string
		if g.CheckCtx != nil {
			passed, reason = g.CheckCtx(decision, ctx)
		} else {
			passed, reason = g.Check(decision)
		}
		if !passed {
			switch g.Action {
			case GuardrailBlock:
				result.Passed = false
				result.Blocked = true
				result.BlockedBy = g.Name
				return result
			case GuardrailWarn:
				result.Warnings = append(result.Warnings, fmt.Sprintf("[%s] %s", g.Name, reason))
			case GuardrailLog:
				// Just log, don't affect result
			}
		}
	}

	return result
}
