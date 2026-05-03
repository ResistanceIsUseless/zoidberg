package scope

import (
	"net"
	"path/filepath"
	"strings"
)

// extractHost strips scheme, port, and path from a target string to
// extract just the hostname or IP.
func extractHost(target string) string {
	s := target
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return s
}

// extractPort returns the port from a target string, or 0 if none.
func extractPort(target string) int {
	s := target
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if _, port, err := net.SplitHostPort(s); err == nil {
		var p int
		for _, c := range port {
			if c < '0' || c > '9' {
				return 0
			}
			p = p*10 + int(c-'0')
		}
		return p
	}
	return 0
}

// domainMatch checks if value is a subdomain of or equal to the pattern.
// Both are compared case-insensitively. Handles URL-formatted values.
func domainMatch(pattern, value string) bool {
	v := strings.ToLower(extractHost(value))
	p := strings.ToLower(pattern)

	if v == p {
		return true
	}
	return strings.HasSuffix(v, "."+p)
}

// globMatch performs filepath-style glob matching, case-insensitive.
// Strips scheme/path from target before matching.
func globMatch(pattern, target string) bool {
	p := strings.ToLower(pattern)
	t := strings.ToLower(target)

	matched, _ := filepath.Match(p, t)
	if matched {
		return true
	}
	// Also try matching just the hostname part.
	host := extractHost(t)
	matched, _ = filepath.Match(p, host)
	return matched
}

// cidrContains checks if the target IP falls within the given CIDR.
// Handles URL-formatted targets by extracting the host.
func cidrContains(cidr *net.IPNet, target string) bool {
	host := extractHost(target)
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return cidr.Contains(ip)
}

// LooksLikeTarget returns true if the string appears to be a host, IP,
// URL, or domain — i.e., something that identifies a scan target.
func LooksLikeTarget(s string) bool {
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
