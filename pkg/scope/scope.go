package scope

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// RateLimit controls request pacing for active scanning.
// Enforcement is the consumer's responsibility; this package stores the config.
type RateLimit struct {
	RPS   int `yaml:"rps" json:"rps"`
	Burst int `yaml:"burst" json:"burst"`
}

// Scope is the parsed, validated representation of an engagement scope file.
type Scope struct {
	Engagement      string    `yaml:"engagement" json:"engagement"`
	ActiveEnabled   bool      `yaml:"active_enabled" json:"active_enabled"`
	AllowedPorts    []int     `yaml:"allowed_ports" json:"allowed_ports"`
	DryRunMode      bool      `yaml:"dry_run" json:"dry_run"`
	RateLimit       RateLimit `yaml:"rate_limit" json:"rate_limit"`

	// Parsed at load time from YAML string slices.
	domains         []string   // lowercased allowed domains/wildcards
	excludedDomains []string   // lowercased denied domains/wildcards
	cidrs           []*net.IPNet
	excludedCIDRs   []*net.IPNet
}

// rawScope is the intermediate YAML representation before parsing CIDRs.
type rawScope struct {
	Engagement      string    `yaml:"engagement"`
	Domains         []string  `yaml:"domains"`
	ExcludedDomains []string  `yaml:"excluded_domains"`
	CIDRs           []string  `yaml:"cidrs"`
	ExcludedCIDRs   []string  `yaml:"excluded_cidrs"`
	ActiveEnabled   bool      `yaml:"active_enabled"`
	AllowedPorts    []int     `yaml:"allowed_ports"`
	DryRun          bool      `yaml:"dry_run"`
	RateLimit       RateLimit `yaml:"rate_limit"`
}

// Load reads a scope definition from a YAML file at path.
func Load(path string) (*Scope, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("scope: read %s: %w", path, err)
	}
	return Parse(data)
}

// Parse parses a scope definition from raw YAML bytes.
func Parse(data []byte) (*Scope, error) {
	var raw rawScope
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("scope: parse yaml: %w", err)
	}
	if raw.Engagement == "" {
		return nil, fmt.Errorf("scope: engagement field is required")
	}

	s := &Scope{
		Engagement:    raw.Engagement,
		ActiveEnabled: raw.ActiveEnabled,
		AllowedPorts:  raw.AllowedPorts,
		DryRunMode:    raw.DryRun,
		RateLimit:     raw.RateLimit,
	}

	for _, d := range raw.Domains {
		s.domains = append(s.domains, strings.ToLower(d))
	}
	for _, d := range raw.ExcludedDomains {
		s.excludedDomains = append(s.excludedDomains, strings.ToLower(d))
	}

	var err error
	s.cidrs, err = parseCIDRs(raw.CIDRs)
	if err != nil {
		return nil, err
	}
	s.excludedCIDRs, err = parseCIDRs(raw.ExcludedCIDRs)
	if err != nil {
		return nil, err
	}

	return s, nil
}

// FromTarget synthesizes an ad-hoc Scope covering a single target host.
// It is used when no --scope file is supplied but a chain (or chat-mode
// run) still needs a scope object so audit logs and per-step
// ValidateTarget calls have a meaningful engagement label and domain
// allow-list. The synthesized scope:
//   - sets engagement to "ad-hoc-{unix-timestamp}"
//   - allows the bare target plus its wildcard subdomain pattern
//   - enables active scanning (active_enabled: true) — callers that
//     don't want active probes must build their own scope
//   - sets a conservative default rate limit (10 rps, burst 25)
//
// Target may be a hostname, FQDN, or IP literal; the value is
// lowercased and stripped of leading scheme/path before use.
func FromTarget(target string) *Scope {
	t := strings.ToLower(strings.TrimSpace(target))
	// Strip scheme.
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	// Strip path.
	if i := strings.Index(t, "/"); i >= 0 {
		t = t[:i]
	}
	// Strip port.
	if i := strings.LastIndex(t, ":"); i >= 0 {
		// Avoid stripping the colon in an IPv6 literal — IPv6 literals
		// in URLs are wrapped in brackets, which we already stripped
		// above, so a colon here means host:port.
		t = t[:i]
	}

	s := &Scope{
		Engagement:    fmt.Sprintf("ad-hoc-%d", time.Now().Unix()),
		ActiveEnabled: true,
		DryRunMode:    false,
		RateLimit:     RateLimit{RPS: 10, Burst: 25},
	}
	if t != "" {
		s.domains = []string{t}
		// Add wildcard pattern only for hostnames, not IPs.
		if net.ParseIP(t) == nil {
			s.domains = append(s.domains, "*."+t)
		}
	}
	return s
}

// Domains returns the allowed domain patterns (lowercased).
func (s *Scope) Domains() []string { return s.domains }

// ExcludedDomains returns the denied domain patterns (lowercased).
func (s *Scope) ExcludedDomains() []string { return s.excludedDomains }

// CIDRs returns the allowed CIDR blocks.
func (s *Scope) CIDRs() []*net.IPNet { return s.cidrs }

// ExcludedCIDRs returns the denied CIDR blocks.
func (s *Scope) ExcludedCIDRs() []*net.IPNet { return s.excludedCIDRs }

func parseCIDRs(raw []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, c := range raw {
		_, cidr, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("scope: invalid CIDR %q: %w", c, err)
		}
		out = append(out, cidr)
	}
	return out, nil
}
