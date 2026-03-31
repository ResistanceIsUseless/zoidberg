package agent

import (
	"fmt"
	"strings"
)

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
			Name: "scope_enforcement",
			Check: func(d *ToolDecision) (bool, string) {
				if d.Args == nil {
					return true, ""
				}
				if target, ok := d.Args["target"]; ok {
					target = strings.ToLower(target)
					dangerousPrivateRanges := []string{
						"10.", "172.16.", "172.17.", "172.18.", "172.19.",
						"172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
						"172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
						"172.30.", "172.31.", "192.168.", "127.", "localhost",
						"169.254.", // link-local
					}
					for _, private := range dangerousPrivateRanges {
						if strings.HasPrefix(target, private) {
							return false, fmt.Sprintf("target appears to be private network: %s", target)
						}
					}
				}
				return true, ""
			},
			Action:   GuardrailWarn,
			Severity: "medium",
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
		passed, reason := g.Check(decision)
		if !passed {
			switch g.Action {
			case GuardrailBlock:
				// Exception for scope_enforcement in pentest mode
				if g.Name == "scope_enforcement" && ctx.Mode == "pentest" {
					result.Warnings = append(result.Warnings, fmt.Sprintf("[%s] %s (allowed in pentest mode)", g.Name, reason))
				} else {
					result.Passed = false
					result.Blocked = true
					result.BlockedBy = g.Name
					return result
				}
			case GuardrailWarn:
				result.Warnings = append(result.Warnings, fmt.Sprintf("[%s] %s", g.Name, reason))
			case GuardrailLog:
				// Just log, don't affect result
			}
		}
	}

	return result
}
