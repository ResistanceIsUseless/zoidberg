// Package channel implements the messaging platform adapter layer for Zoidberg.
// It wraps the agent loop with a conversational interface via Discord and Slack.
package channel

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

var (
	domainRegex = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$`)
	repoRegex   = regexp.MustCompile(`^(github\.com|gitlab\.com|bitbucket\.org)/[a-zA-Z0-9_.\-]+/[a-zA-Z0-9_.\-]+$`)
)

// ValidateTarget sanitizes and validates a target string from user chat input.
// Returns the cleaned target or an error if the input is invalid.
func ValidateTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("empty target")
	}

	// Strip shell metacharacters.
	dangerous := []string{";", "|", "&", "`", "$(", ")", ">", "<", "\\", "'", "\"", "\n", "\r"}
	for _, d := range dangerous {
		if strings.Contains(raw, d) {
			return "", fmt.Errorf("target contains disallowed character: %q", d)
		}
	}

	switch classifyTarget(raw) {
	case "domain":
		if !isValidDomain(raw) {
			return "", fmt.Errorf("invalid domain format")
		}
	case "cidr":
		if _, _, err := net.ParseCIDR(raw); err != nil {
			return "", fmt.Errorf("invalid CIDR: %w", err)
		}
	case "ip":
		if net.ParseIP(raw) == nil {
			return "", fmt.Errorf("invalid IP address")
		}
	case "url":
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return "", fmt.Errorf("invalid URL (must be http or https)")
		}
	case "repo":
		if !isValidRepoURL(raw) {
			return "", fmt.Errorf("invalid repository URL")
		}
	default:
		return "", fmt.Errorf("unrecognized target format (expected domain, IP, CIDR, URL, or repo)")
	}

	return raw, nil
}

// classifyTarget guesses the target type from its format.
func classifyTarget(s string) string {
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return "url"
	}
	if strings.Contains(s, "/") {
		// Could be CIDR or repo path.
		if strings.Contains(s, ".") && !strings.Contains(s, "github.com") &&
			!strings.Contains(s, "gitlab.com") && !strings.Contains(s, "bitbucket.org") {
			return "cidr"
		}
		return "repo"
	}
	if strings.Contains(s, ":") {
		return "ip" // IPv6
	}
	// Count dots to distinguish IP from domain.
	parts := strings.Split(s, ".")
	if len(parts) == 4 {
		allNumeric := true
		for _, p := range parts {
			for _, c := range p {
				if c < '0' || c > '9' {
					allNumeric = false
					break
				}
			}
		}
		if allNumeric {
			return "ip"
		}
	}
	return "domain"
}

func isValidDomain(s string) bool {
	if len(s) > 253 {
		return false
	}
	return domainRegex.MatchString(s)
}

func isValidRepoURL(s string) bool {
	// Accept "github.com/org/repo" and "https://github.com/org/repo" patterns.
	clean := strings.TrimPrefix(s, "https://")
	clean = strings.TrimPrefix(clean, "http://")
	return repoRegex.MatchString(clean)
}
