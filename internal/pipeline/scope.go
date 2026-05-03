package pipeline

import (
	"context"
	"log"
	"net"
	"path/filepath"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/pkg/scope"
)

// ScopeValidator validates assets against pipeline scope rules.
// It delegates to pkg/scope when a canonical Scope is available,
// and falls back to legacy matching for config-based construction.
type ScopeValidator struct {
	canonical *scope.Scope // preferred — from engagement YAML

	// Legacy fields for backward compatibility with pipeline/objective configs.
	domains []string     // in-scope domain suffixes (lowercased)
	cidrs   []*net.IPNet
	asns    []string
	outPat  []string // out-of-scope glob patterns
}

// NewScopeValidator creates a validator from the objective's scope config.
// Returns nil if no scope constraints are defined (everything is in scope).
func NewScopeValidator(s *Scope) *ScopeValidator {
	if s == nil {
		return nil
	}

	sv := &ScopeValidator{
		outPat: s.OutOfScopePatterns,
	}

	for _, d := range s.InScopeDomains {
		sv.domains = append(sv.domains, strings.ToLower(d))
	}

	sv.asns = make([]string, len(s.InScopeASN))
	copy(sv.asns, s.InScopeASN)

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
		return nil
	}
	return sv
}

// NewScopeValidatorFromCanonical creates a validator backed by a canonical
// pkg/scope.Scope instance (e.g. loaded from an engagement YAML file).
func NewScopeValidatorFromCanonical(s *scope.Scope) *ScopeValidator {
	if s == nil {
		return nil
	}
	return &ScopeValidator{canonical: s}
}

// InScope returns true if the given asset value is within the defined scope.
func (sv *ScopeValidator) InScope(value string) bool {
	if sv == nil {
		return true
	}

	// Delegate to canonical scope if available.
	if sv.canonical != nil {
		return sv.canonical.ValidateTarget(context.Background(), value) == nil
	}

	// Legacy matching path.
	for _, pat := range sv.outPat {
		if legacyScopeMatch(pat, value) {
			return false
		}
	}

	if len(sv.domains) == 0 && len(sv.cidrs) == 0 {
		return true
	}

	lower := strings.ToLower(value)
	for _, d := range sv.domains {
		if legacyDomainMatch(d, lower) {
			return true
		}
	}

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

// ── Legacy helpers (used when canonical scope is not available) ───────────

func legacyDomainMatch(pattern, value string) bool {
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

func legacyScopeMatch(pattern, value string) bool {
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
