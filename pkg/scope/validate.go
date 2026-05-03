package scope

import (
	"context"
	"fmt"

	"github.com/ResistanceIsUseless/zoidberg/pkg/proto"
)

// ValidateTarget checks whether target is within scope.
// Returns nil if the target is allowed, or an error describing why it is denied.
// The target can be a domain, IP, URL, or CIDR.
func (s *Scope) ValidateTarget(ctx context.Context, target string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	// Deny list takes precedence.
	if s.matchesExcluded(target) {
		return fmt.Errorf("scope: target %q matches exclusion list", target)
	}

	// Check port restrictions if the target specifies a port.
	if len(s.AllowedPorts) > 0 {
		if port := extractPort(target); port > 0 {
			if !s.portAllowed(port) {
				return fmt.Errorf("scope: port %d is not in allowed_ports", port)
			}
		}
	}

	// If no positive constraints, everything not excluded is in scope.
	if len(s.domains) == 0 && len(s.cidrs) == 0 {
		return nil
	}

	// Check domain match.
	if s.matchesDomains(target) {
		return nil
	}

	// Check CIDR match.
	if s.matchesCIDRs(target) {
		return nil
	}

	return fmt.Errorf("scope: target %q is not in scope", target)
}

// RequiresActive checks whether target is in scope AND active scanning
// is enabled. Returns an error if active scanning is disabled or the
// target is out of scope.
func (s *Scope) RequiresActive(ctx context.Context, target string) error {
	if !s.ActiveEnabled {
		return fmt.Errorf("scope: active scanning is disabled")
	}
	return s.ValidateTarget(ctx, target)
}

// DryRun returns a Verdict for the target without side effects.
// If dry_run is true in the scope config, out-of-scope targets get
// DryRunVerdict instead of Deny.
func (s *Scope) DryRun(ctx context.Context, target string) proto.Verdict {
	err := s.ValidateTarget(ctx, target)
	if err == nil {
		return proto.Allow
	}
	if s.DryRunMode {
		return proto.DryRunVerdict
	}
	return proto.Deny
}

// matchesExcluded returns true if the target matches any exclusion pattern.
func (s *Scope) matchesExcluded(target string) bool {
	for _, d := range s.excludedDomains {
		if domainMatch(d, target) || globMatch(d, target) {
			return true
		}
	}
	for _, cidr := range s.excludedCIDRs {
		if cidrContains(cidr, target) {
			return true
		}
	}
	return false
}

// matchesDomains returns true if the target matches any allowed domain pattern.
func (s *Scope) matchesDomains(target string) bool {
	for _, d := range s.domains {
		// Wildcard patterns (*.example.com) use glob matching.
		if len(d) > 0 && d[0] == '*' {
			if globMatch(d, target) {
				return true
			}
			continue
		}
		// Bare domains use suffix matching.
		if domainMatch(d, target) {
			return true
		}
	}
	return false
}

// matchesCIDRs returns true if the target IP falls within any allowed CIDR.
func (s *Scope) matchesCIDRs(target string) bool {
	for _, cidr := range s.cidrs {
		if cidrContains(cidr, target) {
			return true
		}
	}
	return false
}

// portAllowed returns true if the port is in the allowed_ports list.
func (s *Scope) portAllowed(port int) bool {
	for _, p := range s.AllowedPorts {
		if p == port {
			return true
		}
	}
	return false
}
