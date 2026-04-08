package pipeline

import (
	"log"
	"net"
	"path/filepath"
	"strings"
)

// ScopeValidator validates assets against pipeline scope rules.
// It is re-evaluated on every cyclical back-edge to ensure newly discovered
// assets (e.g., SANs from certificates, PTR records) are still in scope
// before being added to the processing queue.
type ScopeValidator struct {
	domains []string // in-scope domain suffixes/globs
	cidrs   []*net.IPNet
	asns    []string // ASN numbers (string form, e.g. "AS12345")
	outPat  []string // out-of-scope patterns (glob)
}

// NewScopeValidator creates a validator from the objective's scope config.
// Returns nil if no scope constraints are defined (everything is in scope).
func NewScopeValidator(scope *Scope) *ScopeValidator {
	if scope == nil {
		return nil
	}

	sv := &ScopeValidator{
		asns:   scope.OutOfScopePatterns, // reuse for exclusions
		outPat: scope.OutOfScopePatterns,
	}

	// Parse domain constraints.
	for _, d := range scope.InScopeDomains {
		sv.domains = append(sv.domains, strings.ToLower(d))
	}

	// Parse ASN constraints.
	sv.asns = make([]string, len(scope.InScopeASN))
	copy(sv.asns, scope.InScopeASN)

	// Parse CIDR constraints from pipeline config (if provided via objective).
	// CIDRs aren't in the Objective scope struct, but we handle them if added.

	return sv
}

// NewScopeValidatorFromConfig creates a validator from pipeline config scope.
func NewScopeValidatorFromConfig(cfg ScopeConfig) *ScopeValidator {
	sv := &ScopeValidator{}

	for _, d := range cfg.InScopeDomains {
		sv.domains = append(sv.domains, strings.ToLower(d))
	}
	for _, a := range cfg.InScopeASN {
		sv.asns = append(sv.asns, a)
	}
	for _, c := range cfg.InScopeCIDR {
		_, cidr, err := net.ParseCIDR(c)
		if err != nil {
			log.Printf("[scope] invalid CIDR %q: %v", c, err)
			continue
		}
		sv.cidrs = append(sv.cidrs, cidr)
	}

	if len(sv.domains) == 0 && len(sv.asns) == 0 && len(sv.cidrs) == 0 {
		return nil // no constraints
	}
	return sv
}

// InScope returns true if the given asset value is within the defined scope.
// The value can be a domain name, IP address, URL, or other identifier.
func (sv *ScopeValidator) InScope(value string) bool {
	if sv == nil {
		return true // no scope constraints → everything in scope
	}

	// Check out-of-scope patterns first (deny takes precedence).
	for _, pat := range sv.outPat {
		if scopeMatch(pat, value) {
			return false
		}
	}

	// If no positive constraints, everything not excluded is in scope.
	if len(sv.domains) == 0 && len(sv.cidrs) == 0 {
		return true
	}

	// Check domain match.
	lower := strings.ToLower(value)
	for _, d := range sv.domains {
		if domainMatch(d, lower) {
			return true
		}
	}

	// Check IP/CIDR match.
	ip := net.ParseIP(value)
	if ip != nil {
		for _, cidr := range sv.cidrs {
			if cidr.Contains(ip) {
				return true
			}
		}
	}

	return false
}

// FilterAssets returns only the assets that are in scope.
func (sv *ScopeValidator) FilterAssets(assets []AssetRef) []AssetRef {
	if sv == nil {
		return assets
	}

	var result []AssetRef
	for _, a := range assets {
		if sv.InScope(a.Value) {
			result = append(result, a)
		} else {
			log.Printf("[scope] filtered out-of-scope asset: %s=%s", a.Key, a.Value)
		}
	}
	return result
}

// ── Helpers ───────────────────────────────────────────────────────────────

// domainMatch checks if value is a subdomain of or equal to the pattern.
// Pattern "example.com" matches "foo.example.com", "example.com", etc.
func domainMatch(pattern, value string) bool {
	// Strip URL scheme and path if present.
	v := value
	if idx := strings.Index(v, "://"); idx >= 0 {
		v = v[idx+3:]
	}
	if idx := strings.IndexByte(v, '/'); idx >= 0 {
		v = v[:idx]
	}
	if idx := strings.IndexByte(v, ':'); idx >= 0 {
		v = v[:idx]
	}

	if v == pattern {
		return true
	}
	return strings.HasSuffix(v, "."+pattern)
}

// scopeMatch does glob-style matching (supports * and **).
func scopeMatch(pattern, value string) bool {
	matched, _ := filepath.Match(pattern, value)
	if matched {
		return true
	}
	// Also try matching just the hostname part.
	v := value
	if idx := strings.Index(v, "://"); idx >= 0 {
		v = v[idx+3:]
	}
	if idx := strings.IndexByte(v, '/'); idx >= 0 {
		v = v[:idx]
	}
	matched, _ = filepath.Match(pattern, v)
	return matched
}
