package tools

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// EntityType represents a classified input type.
type EntityType string

const (
	EntityDomain  EntityType = "domain" // example.com, sub.example.com
	EntityIP      EntityType = "ip"     // 192.168.1.1
	EntityCIDR    EntityType = "cidr"   // 192.168.0.0/24
	EntityURL     EntityType = "url"    // https://example.com/path
	EntityPort    EntityType = "port"   // 80, 443
	EntityEmail   EntityType = "email"  // user@example.com
	EntityRepo    EntityType = "repo"   // github.com/org/repo
	EntityFile    EntityType = "file"   // /path/to/file
	EntityUnknown EntityType = "unknown"
)

// portRe matches a bare port number (1-5 digits).
var portRe = regexp.MustCompile(`^\d{1,5}$`)

// ClassifyTarget determines the entity type of a given input string.
// This prevents the agent from feeding domains to port scanners or
// IPs to subdomain enumerators.
func ClassifyTarget(input string) EntityType {
	input = strings.TrimSpace(input)
	if input == "" {
		return EntityUnknown
	}

	// Check URL first (most specific).
	if strings.HasPrefix(input, "http://") || strings.HasPrefix(input, "https://") {
		return EntityURL
	}

	// Check repo patterns.
	if strings.Contains(input, "github.com/") || strings.Contains(input, "gitlab.com/") {
		return EntityRepo
	}

	// Check file paths.
	if strings.HasPrefix(input, "/") || strings.HasPrefix(input, "./") {
		return EntityFile
	}

	// Check CIDR notation.
	if _, _, err := net.ParseCIDR(input); err == nil {
		return EntityCIDR
	}

	// Check bare IP.
	if net.ParseIP(input) != nil {
		return EntityIP
	}

	// Check email.
	if strings.Contains(input, "@") && strings.Contains(input, ".") {
		return EntityEmail
	}

	// Check if it looks like a port number.
	if portRe.MatchString(input) {
		return EntityPort
	}

	// Check domain — must have at least one dot and no spaces.
	if strings.Contains(input, ".") && !strings.Contains(input, " ") {
		parts := strings.Split(input, ".")
		if len(parts) >= 2 {
			return EntityDomain
		}
	}

	return EntityUnknown
}

// ValidateToolInput checks whether the target's entity type is compatible
// with what the tool's manifest says it requires. Returns an error with
// a clear explanation if there's a mismatch.
func ValidateToolInput(manifest *ToolManifest, target string) error {
	targetType := ClassifyTarget(target)

	if isWebTool(manifest) && containsIPWebTarget(target) {
		return fmt.Errorf(
			"web tool %q requires a DNS hostname, not a bare IP target %q",
			manifest.Name, target,
		)
	}

	// If the manifest doesn't declare requirements, allow anything.
	if len(manifest.Requires) == 0 {
		return nil
	}

	// Check if the target type matches any of the tool's required types.
	for _, req := range manifest.Requires {
		if EntityType(req) == targetType {
			return nil
		}
		// Allow URL targets for tools that require domains (URL contains domain).
		if EntityType(req) == EntityDomain && targetType == EntityURL {
			return nil
		}
		// Allow domain targets for tools that require endpoints (domain is
		// a valid starting point for web tools).
		if EntityType(req) == EntityURL && targetType == EntityDomain {
			return nil
		}
		// "endpoint" is a logical type meaning "web-accessible target" —
		// accept domains and URLs since both are valid inputs for tools
		// like nuclei that scan web endpoints.
		if req == "endpoint" && (targetType == EntityDomain || targetType == EntityURL) {
			return nil
		}
		// Allow CIDR targets for tools that require IPs (CIDR expands to IPs).
		if EntityType(req) == EntityIP && targetType == EntityCIDR {
			return nil
		}
	}

	return fmt.Errorf(
		"input type mismatch: tool %q requires %v but target %q is type %q — "+
			"the agent tried to run a %s tool against a %s input",
		manifest.Name, manifest.Requires, target, targetType,
		describeToolPurpose(manifest), describeEntityType(targetType))
}

func isWebTool(manifest *ToolManifest) bool {
	if manifest.HasTag("web") || manifest.HasTag("http") {
		return true
	}
	for _, req := range manifest.Requires {
		if req == "endpoint" {
			return true
		}
	}
	return false
}

func containsIPWebTarget(target string) bool {
	for _, item := range strings.FieldsFunc(target, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	}) {
		item = strings.TrimSpace(item)
		if net.ParseIP(item) != nil {
			return true
		}
		if host, _, err := net.SplitHostPort(item); err == nil && net.ParseIP(host) != nil {
			return true
		}
		if parsed, err := url.Parse(item); err == nil && net.ParseIP(parsed.Hostname()) != nil {
			return true
		}
	}
	return false
}

// describeToolPurpose returns a human-readable description of what the
// tool does based on its manifest, for clear error messages.
func describeToolPurpose(m *ToolManifest) string {
	if containsStr(m.Produces, "domain") {
		return "subdomain enumeration"
	}
	if containsStr(m.Produces, "port") {
		return "port scanning"
	}
	if containsStr(m.Produces, "endpoint") {
		return "web content discovery"
	}
	return m.Description
}

// describeEntityType returns a human-readable explanation of the input type.
func describeEntityType(t EntityType) string {
	switch t {
	case EntityIP:
		return "IP address (use a port scanner or service enumerator, not a subdomain tool)"
	case EntityCIDR:
		return "CIDR range (use a network scanner, not a web tool)"
	case EntityDomain:
		return "domain name"
	case EntityURL:
		return "URL"
	case EntityPort:
		return "port number"
	case EntityEmail:
		return "email address"
	case EntityRepo:
		return "code repository"
	case EntityFile:
		return "file path"
	default:
		return string(t)
	}
}

// containsStr checks if a string slice contains a given value.
func containsStr(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}
