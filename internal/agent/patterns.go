package agent

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// ── Programmatic Pattern Scanner ──────────────────────────────────────────
//
// Fast, deterministic pre-filter that runs compiled regexes against raw tool
// output BEFORE the LLM-based signal analysis (Layer 1). This gives:
//   - Zero LLM cost for obvious matches (known secret patterns, error strings)
//   - Deterministic detection — same input always produces same signals
//   - Signals fed into the existing Signal pipeline alongside LLM-detected ones
//
// Patterns are organized into categories, each mapping to a signal_type and
// priority. Categories are loaded from two sources:
//   1. Built-in curated patterns (hardcoded — always available)
//   2. Vendor-specific patterns from tools/wordlists/regex.txt (loaded at init)

// patternScanMaxBytes limits how much raw output the pattern scanner processes.
// 512KB is enough to catch secrets/errors in most tool output without burning
// CPU on multi-megabyte outputs (e.g., full directory brute-force results).
const patternScanMaxBytes = 512 * 1024

// PatternCategory groups compiled regexes that detect a specific class of signal.
type PatternCategory struct {
	Name       string           // e.g. "private_keys", "aws_keys"
	SignalType string           // maps to Signal.SignalType
	Priority   int              // 1=critical, 2=high, 3=medium, 4=low
	Confidence string           // high | medium | low
	Context    string           // why matches in this category matter
	Patterns   []*regexp.Regexp // compiled patterns
}

// PatternScanner holds all compiled pattern categories and provides
// thread-safe scanning of tool output.
type PatternScanner struct {
	categories []PatternCategory
	mu         sync.RWMutex // protects categories during lazy loading
}

// patternScannerInstance is the global singleton, initialized once via sync.Once.
var (
	patternScannerInstance *PatternScanner
	patternScannerOnce     sync.Once
)

// GetPatternScanner returns the global pattern scanner, initializing it on first call.
// The toolsDir parameter is used to locate regex.txt for vendor pattern loading.
// Subsequent calls ignore toolsDir (already initialized).
func GetPatternScanner(toolsDir string) *PatternScanner {
	patternScannerOnce.Do(func() {
		ps := &PatternScanner{}
		ps.categories = buildCuratedCategories()

		// Load vendor-specific patterns from regex.txt if available.
		regexPath := filepath.Join(toolsDir, "wordlists", "regex.txt")
		vendorCats := loadVendorPatterns(regexPath)
		if len(vendorCats) > 0 {
			ps.categories = append(ps.categories, vendorCats...)
			total := 0
			for _, c := range ps.categories {
				total += len(c.Patterns)
			}
			log.Printf("[patterns] Loaded %d pattern categories (%d total patterns)", len(ps.categories), total)
		}

		patternScannerInstance = ps
	})
	return patternScannerInstance
}

// ScanOutput runs all pattern categories against the given output and returns
// detected signals. Limits output scanning to maxBytes to bound CPU time.
// Each category stops after maxMatchesPerCat matches to avoid flooding.
func (ps *PatternScanner) ScanOutput(output []byte, maxBytes int) []Signal {
	ps.mu.RLock()
	defer ps.mu.RUnlock()

	if len(output) == 0 {
		return nil
	}

	// Truncate to limit CPU time on very large outputs.
	scanData := output
	if maxBytes > 0 && len(scanData) > maxBytes {
		scanData = scanData[:maxBytes]
	}
	text := string(scanData)

	const maxMatchesPerCat = 5
	var signals []Signal

	for _, cat := range ps.categories {
		matchCount := 0
		seen := make(map[string]bool) // dedup values within category

		for _, re := range cat.Patterns {
			if matchCount >= maxMatchesPerCat {
				break
			}

			matches := re.FindAllString(text, 3) // max 3 matches per pattern
			for _, m := range matches {
				if matchCount >= maxMatchesPerCat {
					break
				}
				// Truncate long match values for signal storage.
				value := m
				if len(value) > 200 {
					value = value[:200] + "..."
				}
				if seen[value] {
					continue
				}
				seen[value] = true
				matchCount++

				signals = append(signals, Signal{
					SignalType: cat.SignalType,
					Value:      value,
					Confidence: cat.Confidence,
					Priority:   cat.Priority,
					Context:    fmt.Sprintf("[pattern:%s] %s", cat.Name, cat.Context),
				})
			}
		}
	}

	return signals
}

// ── Built-in Curated Patterns ─────────────────────────────────────────────

// buildCuratedCategories returns the hardcoded high-value pattern categories.
// These are always available regardless of whether regex.txt is present.
func buildCuratedCategories() []PatternCategory {
	return []PatternCategory{
		{
			Name:       "private_keys",
			SignalType: "secret",
			Priority:   1,
			Confidence: "high",
			Context:    "Private key detected in output — immediate credential exposure",
			Patterns: compileAll(
				`-----BEGIN ((EC|PGP|DSA|RSA|OPENSSH) )?PRIVATE KEY( BLOCK)?-----`,
				`-----BEGIN RSA PRIVATE KEY-----`,
				`-----BEGIN DSA PRIVATE KEY-----`,
				`-----BEGIN EC PRIVATE KEY-----`,
				`-----BEGIN OPENSSH PRIVATE KEY-----`,
				`-----BEGIN PGP PRIVATE KEY BLOCK-----`,
			),
		},
		{
			Name:       "jwt_tokens",
			SignalType: "secret",
			Priority:   1,
			Confidence: "high",
			Context:    "JWT token exposed — may contain auth claims, session data, or secrets",
			Patterns: compileAll(
				`eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_\-]{10,}`,
			),
		},
		{
			Name:       "aws_keys",
			SignalType: "secret",
			Priority:   1,
			Confidence: "high",
			Context:    "AWS credential detected — potential cloud account compromise",
			Patterns: compileAll(
				`(?:AKIA|ASIA)[0-9A-Z]{16}`,
				`(?:A3T[A-Z0-9]|AGPA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}`,
				`amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`,
			),
		},
		{
			Name:       "github_tokens",
			SignalType: "secret",
			Priority:   1,
			Confidence: "high",
			Context:    "GitHub/GitLab token detected — source code repository access",
			Patterns: compileAll(
				`(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36,255}`,
				`glpat-[a-zA-Z0-9\-=_]{20,22}`,
			),
		},
		{
			Name:       "stripe_keys",
			SignalType: "secret",
			Priority:   1,
			Confidence: "high",
			Context:    "Stripe API key detected — payment processing access",
			Patterns: compileAll(
				`sk_live_[0-9a-zA-Z]{24,}`,
				`pk_live_[0-9a-zA-Z]{24,}`,
				`rk_(?:live|test)_[0-9a-zA-Z]{24,}`,
			),
		},
		{
			Name:       "google_keys",
			SignalType: "secret",
			Priority:   1,
			Confidence: "high",
			Context:    "Google API key or OAuth token detected",
			Patterns: compileAll(
				`AIza[0-9a-zA-Z\-_]{35}`,
				`ya29\.[0-9A-Za-z\-_]+`,
				`[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com`,
				`"type":\s*"service_account"`,
			),
		},
		{
			Name:       "slack_tokens",
			SignalType: "secret",
			Priority:   1,
			Confidence: "high",
			Context:    "Slack token or webhook detected — workspace access",
			Patterns: compileAll(
				`xox[baprs]-[0-9a-zA-Z]{10,48}`,
				`https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,10}/B[a-zA-Z0-9_]{8,12}/[a-zA-Z0-9_]{23,24}`,
			),
		},
		{
			Name:       "webhook_urls",
			SignalType: "secret",
			Priority:   2,
			Confidence: "high",
			Context:    "Webhook URL exposed — potential for data exfiltration or abuse",
			Patterns: compileAll(
				`https://discordapp\.com/api/webhooks/[0-9]+/[A-Za-z0-9\-]+`,
				`https://discord\.com/api/webhooks/[0-9]+/[A-Za-z0-9\-]+`,
				`https://hooks\.zapier\.com/hooks/catch/[0-9]+/[A-Za-z0-9]+`,
				`https://outlook\.office\.com/webhook/[A-Za-z0-9\-]+`,
			),
		},
		{
			Name:       "url_credentials",
			SignalType: "secret",
			Priority:   1,
			Confidence: "high",
			Context:    "URL with embedded credentials detected — cleartext password in URL",
			Patterns: compileAll(
				`[a-zA-Z]{3,10}://[^/\s:@]{3,20}:[^/\s:@]{3,20}@.{1,100}["'\s]`,
			),
		},
		{
			Name:       "jdbc_strings",
			SignalType: "secret",
			Priority:   1,
			Confidence: "high",
			Context:    "JDBC connection string detected — database credentials exposure",
			Patterns: compileAll(
				`jdbc:[a-z:]+://[A-Za-z0-9\.\-_:;=/@?,&]+`,
			),
		},
		{
			Name:       "aws_infrastructure",
			SignalType: "infrastructure",
			Priority:   2,
			Confidence: "medium",
			Context:    "AWS infrastructure endpoint detected — potential attack surface",
			Patterns: compileAll(
				`[a-z0-9.-]+\.s3\.amazonaws\.com`,
				`[a-z0-9.-]+\.s3-[a-z0-9-]+\.amazonaws\.com`,
				`s3://[0-9a-z.\-_/]+`,
				`[0-9a-z.-]+\.execute-api\.[0-9a-z.\-_]+\.amazonaws\.com`,
				`ec2-[0-9a-z.\-]+\.compute(-1)?\.amazonaws\.com`,
				`[0-9a-z.\-]+\.elb\.amazonaws\.com`,
				`[0-9a-z.\-]+\.rds\.amazonaws\.com`,
				`[0-9a-z.\-]+\.cache\.amazonaws\.com`,
				`[0-9a-z.\-]+\.cloudfront\.net`,
				`arn:aws:[a-z0-9\-]+:[a-z]{2}-[a-z]+-[0-9]+:[0-9]+:.+`,
			),
		},
		{
			Name:       "firebase_config",
			SignalType: "config_leak",
			Priority:   2,
			Confidence: "medium",
			Context:    "Firebase configuration detected — potential misconfigured cloud services",
			Patterns: compileAll(
				`[a-z0-9.\-]+\.firebaseio\.com`,
				`[a-z0-9.\-]+\.firebaseapp\.com`,
				`FirebaseConfig`,
			),
		},
		{
			Name:       "serialization_markers",
			SignalType: "vulnerability",
			Priority:   2,
			Confidence: "medium",
			Context:    "Serialization marker detected — potential deserialization vulnerability",
			Patterns: compileAll(
				`AAEAAAD`,                              // .NET BinaryFormatter
				`rO0[A-Za-z0-9+/]`,                     // Java serialized (Base64)
				`H4sIA`,                                // Gzip compressed (often serialized)
				`a:[0-9]+:\{`,                          // PHP serialized array
				`O:[0-9]+:"`,                           // PHP serialized object
				`application/x-java-serialized-object`, // MIME type
			),
		},
		{
			Name:       "error_messages",
			SignalType: "info_disclosure",
			Priority:   3,
			Confidence: "medium",
			Context:    "Error/debug message detected — information disclosure",
			Patterns: compileAll(
				`(?i)(sqlstate|\bORA-[0-9]+|PGSQL_|MySQL.*error|Microsoft SQL Server error)`,
				`(?i)(Application-Trace|Routing Error|DEBUG["']?\s*[=:]\s*True)`,
				`(?i)(Caused by:|stack trace:|Traceback \(most recent call last\))`,
				`(?i)(java\.lang\.[A-Z][a-zA-Z]+Exception)`,
				`(?i)(phpinfo\(\)|php (warning|error|fatal))`,
				`(?i)(uncaught exception|undefined (index|variable))`,
				`(?i)(Microsoft \.NET Framework|swaggerUi)`,
				`(?i)include_path`,
			),
		},
		{
			Name:       "dangerous_functions",
			SignalType: "vulnerability",
			Priority:   2,
			Confidence: "medium",
			Context:    "Dangerous function call detected in source — potential code execution",
			Patterns: compileAll(
				`[^a-z0-9_](system|exec|popen|pcntl_exec|eval|create_function|unserialize|assert)\s*\(`,
			),
		},
		{
			Name:       "tech_fingerprints",
			SignalType: "fingerprint",
			Priority:   3,
			Confidence: "medium",
			Context:    "Technology fingerprint detected — useful for targeted exploitation",
			Patterns: compileAll(
				`(?i)X-Drupal-Cache`,
				`(?i)X-Powered-By:\s*(PHP|ASP\.NET|Express|Django|Ruby)`,
				`(?i)com\.atlassian\.jira`,
				`(?i)(grafana|kibana|elasticsearch)\s`,
				`(?i)(RabbitMQ Management|Chef Server|Travis CI)`,
				`(?i)Apache Subversion`,
			),
		},
		{
			Name:       "generic_secrets",
			SignalType: "secret",
			Priority:   2,
			Confidence: "medium",
			Context:    "Generic secret pattern detected — credential or API key exposure",
			Patterns: compileAll(
				`(?i)[aA][pP][iI]_?[kK][eE][yY].*['"][0-9a-zA-Z]{32,45}['"]`,
				`(?i)[sS][eE][cC][rR][eE][tT].*['"][0-9a-zA-Z]{32,45}['"]`,
				`(?i)(?:"|'|`+"`"+`)(aws_access_key_id|aws_secret_access_key)(?:"|'|`+"`"+`)`,
				`ssh-rsa\s+AAAA[A-Za-z0-9+/]+`,
			),
		},
	}
}

// ── Vendor Pattern Loading ────────────────────────────────────────────────

// noisy patterns to skip when loading from regex.txt.
var noisyPatterns = map[string]bool{
	`secret.+`:                               true,
	`token.+`:                                true,
	`password.+`:                             true,
	`(master_password).+`:                    true,
	`test`:                                   true,
	`\b(test)\b`:                             true,
	`var [a-z0-9_]+\\=.`:                     true,
	`Access-Control-Allow`:                   true,
	`(bearer).+`:                             true,
	`og:(title|type|image|url)`:              true,
	`(admin).+(secret|token|key|password).+`: true,
}

// loadVendorPatterns reads regex.txt and categorizes the patterns.
// Returns additional PatternCategory entries for vendor API keys and
// credential env var patterns. Returns nil if the file doesn't exist.
func loadVendorPatterns(path string) []PatternCategory {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			log.Printf("[patterns] regex.txt not found at %s — using built-in patterns only", path)
		} else {
			log.Printf("[patterns] Failed to open regex.txt: %v", err)
		}
		return nil
	}
	defer f.Close()

	var (
		vendorKeyPatterns       []*regexp.Regexp
		credEnvVarPatterns      []*regexp.Regexp
		namedCredPatterns       []*regexp.Regexp
		skipped, failed, loaded int
	)

	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Skip noisy patterns.
		if noisyPatterns[line] {
			skipped++
			continue
		}

		// Skip overly broad patterns (bare character class matches).
		if isTooGeneric(line) {
			skipped++
			continue
		}

		// Skip patterns already covered by curated categories to avoid duplication.
		if isCoveredByCurated(line) {
			skipped++
			continue
		}

		// Attempt compilation.
		re, compErr := regexp.Compile(line)
		if compErr != nil {
			failed++
			continue
		}

		// Categorize by pattern structure.
		switch {
		case isVendorAPIKeyPattern(line):
			vendorKeyPatterns = append(vendorKeyPatterns, re)
		case isCredEnvVarPattern(line):
			credEnvVarPatterns = append(credEnvVarPatterns, re)
		case isNamedCredentialPattern(line):
			namedCredPatterns = append(namedCredPatterns, re)
		default:
			// Patterns that don't fit into bulk categories are skipped —
			// they're either covered by curated categories or too niche.
			skipped++
			continue
		}
		loaded++
	}

	if scanErr := scanner.Err(); scanErr != nil {
		log.Printf("[patterns] Error reading regex.txt: %v", scanErr)
	}

	log.Printf("[patterns] regex.txt: loaded %d, skipped %d, failed %d (of %d lines)",
		loaded, skipped, failed, lineNum)

	var cats []PatternCategory

	if len(vendorKeyPatterns) > 0 {
		cats = append(cats, PatternCategory{
			Name:       "vendor_api_keys",
			SignalType: "secret",
			Priority:   1,
			Confidence: "high",
			Context:    "Vendor-specific API key detected (pattern match from known vendor signatures)",
			Patterns:   vendorKeyPatterns,
		})
	}

	if len(credEnvVarPatterns) > 0 {
		cats = append(cats, PatternCategory{
			Name:       "credential_env_vars",
			SignalType: "secret",
			Priority:   2,
			Confidence: "medium",
			Context:    "Credential environment variable assignment detected — possible config/env file leak",
			Patterns:   credEnvVarPatterns,
		})
	}

	if len(namedCredPatterns) > 0 {
		cats = append(cats, PatternCategory{
			Name:       "named_credentials",
			SignalType: "secret",
			Priority:   2,
			Confidence: "medium",
			Context:    "Known credential variable name detected in output",
			Patterns:   namedCredPatterns,
		})
	}

	return cats
}

// ── Pattern Classification Helpers ────────────────────────────────────────

// isVendorAPIKeyPattern detects the (?:vendorname).{0,40}... pattern format
// used by the ~700 vendor-specific API key patterns.
func isVendorAPIKeyPattern(pattern string) bool {
	return strings.HasPrefix(pattern, "(?:") && strings.Contains(pattern, ").{0,")
}

// isCredEnvVarPattern detects the varname(=| =|:| :) pattern format
// used by the ~680 credential environment variable patterns.
func isCredEnvVarPattern(pattern string) bool {
	return strings.HasSuffix(pattern, `(=| =|:| :)`)
}

// isNamedCredentialPattern detects bare credential variable names
// (single-word patterns like "algolia_api_key", "stripe_key_live").
func isNamedCredentialPattern(pattern string) bool {
	// Named creds are simple identifiers with underscores, no regex metacharacters.
	if len(pattern) < 8 || len(pattern) > 60 {
		return false
	}
	for _, c := range pattern {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	// Must contain a credential-related keyword.
	lower := strings.ToLower(pattern)
	credKeywords := []string{"key", "token", "secret", "password", "pass", "auth", "api", "access", "private", "credential", "ssh"}
	for _, kw := range credKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// isTooGeneric returns true for patterns that would match far too broadly.
func isTooGeneric(pattern string) bool {
	// Bare character class of fixed length (matches any N-char string).
	tooGeneric := []string{
		`\b([a-zA-Z0-9]{30})\b`,
		`\b([a-zA-Z0-9]{40})\b`,
		`\b([a-zA-Z0-9]{73})`,
		`\b[0-9a-f]{32}\b`,
		`\b(\d{6})\b`,
		`\b([0-9Aa-z]{8}-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{12})\b`, // generic UUID
	}
	for _, g := range tooGeneric {
		if pattern == g {
			return true
		}
	}

	// Patterns that are just a single common word.
	singleWords := []string{"django", "laravel", "symfony", "graphite", "grafana",
		"struts", "grails", "Mongo", "plist", "kibana", "firebaseio.com",
		"FirebaseConfig"}
	for _, w := range singleWords {
		if pattern == w {
			return true
		}
	}

	// Query parameter patterns (too noisy for passive scanning).
	if strings.HasPrefix(pattern, "(&|[?])") {
		return true
	}

	// OG meta tag patterns (informational, not security).
	if strings.HasPrefix(pattern, "<meta[^>]+property=") {
		return true
	}

	return false
}

// isCoveredByCurated returns true for patterns already handled by curated categories.
func isCoveredByCurated(pattern string) bool {
	coveredPrefixes := []string{
		"-----BEGIN",                           // private_keys
		"AKIA",                                 // aws_keys (but only exact AKIA prefix)
		"eyJ",                                  // jwt_tokens
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", // github_tokens
		"glpat-",               // gitlab tokens
		"sk_live_",             // stripe
		"pk_live_",             // stripe
		"rk_live_", "rk_test_", // stripe
		"AIza",                                // google keys
		"ya29.",                               // google oauth
		"xox",                                 // slack tokens
		"https://hooks.slack.com",             // slack webhooks
		"https://discordapp.com/api/webhooks", // discord webhooks
		"https://discord.com/api/webhooks",
	}
	for _, prefix := range coveredPrefixes {
		if strings.HasPrefix(pattern, prefix) {
			return true
		}
	}
	return false
}

// ── Compile Helper ────────────────────────────────────────────────────────

// compileAll compiles a list of regex patterns, logging and skipping any that fail.
func compileAll(patterns ...string) []*regexp.Regexp {
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			log.Printf("[patterns] Failed to compile built-in pattern %q: %v", p, err)
			continue
		}
		compiled = append(compiled, re)
	}
	return compiled
}
