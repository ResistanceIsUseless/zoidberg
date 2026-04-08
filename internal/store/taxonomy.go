// Package store — taxonomy.go defines the canonical entity type taxonomy.
//
// This is the single source of truth for all entity types stored in the database.
// Both the intelligence layer (agent package) and report generator (reporting
// package) use these definitions. The LLM is constrained to this list via JSON
// schema enum at the intelligence layer, and the report reads types directly.
package store

import "strings"

// EntityTypes is the canonical taxonomy of finding categories.
// All entity types stored in the findings table must be one of these values.
// Categories are deliberately broad to prevent the LLM from inventing
// near-duplicate labels.
var EntityTypes = []string{
	// Assets / recon primitives.
	"subdomain",
	"domain",
	"ip",
	"port",
	"service",
	"endpoint",
	"tls_endpoint",
	"technology",

	// Security findings.
	"vulnerability",
	"secret",
	"misconfiguration",
	"info_disclosure",

	// Intelligence / analysis results.
	"infrastructure",
	"config_leak",
	"fingerprint",

	// Code analysis.
	"source_file",
	"dependency",

	// Catch-all for anything that doesn't fit above.
	"other",
}

// EntityTypeEnum returns the comma-separated list of entity types for use in
// struct tags and prompts.
func EntityTypeEnum() string {
	return strings.Join(EntityTypes, ",")
}

// entityTypeSet is a lookup set built from EntityTypes for O(1) validation.
var entityTypeSet = func() map[string]bool {
	m := make(map[string]bool, len(EntityTypes))
	for _, t := range EntityTypes {
		m[t] = true
	}
	return m
}()

// ValidateEntityType returns true if the given type is in the canonical taxonomy.
func ValidateEntityType(t string) bool {
	return entityTypeSet[t]
}

// entityTypeAliases maps common non-canonical labels to their canonical form.
// This list should stay small — if it grows past ~30 entries, the LLM prompt
// or schema constraint needs tightening instead.
var entityTypeAliases = map[string]string{
	// Secrets / credentials.
	"secret_key":          "secret",
	"api_key":             "secret",
	"credential":          "secret",
	"credentials":         "secret",
	"password":            "secret",
	"exposed_secret":      "secret",
	"credential_exposure": "secret",

	// Vulnerabilities.
	"vuln":           "vulnerability",
	"cve":            "vulnerability",
	"security_issue": "vulnerability",

	// Misconfigurations.
	"misconfig":                 "misconfiguration",
	"security_misconfiguration": "misconfiguration",
	"missing_header":            "misconfiguration",
	"missing_security_headers":  "misconfiguration",
	"security_header":           "misconfiguration",
	"security_header_gap":       "misconfiguration",
	"security_header_anomaly":   "misconfiguration",
	"cookie_security":           "misconfiguration",
	"header_issue":              "misconfiguration",
	"admin_panel_exposure":      "misconfiguration",
	"admin_panel_accessibility": "misconfiguration",
	"admin_interface_exposure":  "misconfiguration",
	"port_filtering":            "misconfiguration",

	// Info disclosure.
	"information_disclosure":      "info_disclosure",
	"sensitive_data":              "info_disclosure",
	"data_exposure":               "info_disclosure",
	"environment_file_exposure":   "info_disclosure",
	"source_control_exposure":     "info_disclosure",
	"configuration_file_exposure": "info_disclosure",

	// Config leaks.
	"config_exposure":       "config_leak",
	"configuration_leak":    "config_leak",
	"exposed_config":        "config_leak",
	"cloud_config_exposure": "config_leak",

	// Fingerprinting.
	"tech_fingerprint":       "fingerprint",
	"technology_fingerprint": "fingerprint",
	"server_info":            "fingerprint",

	// Infrastructure.
	"cloud_service":     "infrastructure",
	"cdn":               "infrastructure",
	"hosting":           "infrastructure",
	"cdn_edge_detected": "infrastructure",

	// Domains / DNS.
	"hostname":   "domain",
	"dns":        "domain",
	"dns_record": "domain",

	// Endpoints.
	"url":          "endpoint",
	"api_endpoint": "endpoint",
	"web_endpoint": "endpoint",

	// Misc.
	"host":            "ip",
	"open_port":       "port",
	"network_service": "service",
	"software":        "technology",
	"framework":       "technology",
	"ai_review":       "other",

	// Exposed environments — map to infrastructure.
	"exposed_environment":             "infrastructure",
	"exposed_development_environment": "infrastructure",
	"exposed_internal_env":            "infrastructure",
	"environment_exposure":            "infrastructure",
	"environment_sprawl":              "infrastructure",
}

// NormalizeEntityType maps a freeform entity type string to the closest
// canonical type. Returns the input unchanged if it's already canonical,
// or "other" if no match is found.
func NormalizeEntityType(t string) string {
	t = strings.ToLower(strings.TrimSpace(t))
	t = strings.ReplaceAll(t, " ", "_")
	if entityTypeSet[t] {
		return t
	}
	if canonical, ok := entityTypeAliases[t]; ok {
		return canonical
	}
	return "other"
}

// EntityTypeSectionOrder defines the order and grouping of entity types in reports.
// Each section has a human-readable title and a list of canonical entity types.
// Entity types not listed in any section go into "Other Findings".
var EntityTypeSections = []struct {
	Title       string
	EntityTypes []string
}{
	{
		Title:       "Vulnerabilities",
		EntityTypes: []string{"vulnerability"},
	},
	{
		Title:       "Security Misconfigurations",
		EntityTypes: []string{"misconfiguration"},
	},
	{
		Title:       "Secrets & Credentials",
		EntityTypes: []string{"secret"},
	},
	{
		Title:       "Information Disclosure",
		EntityTypes: []string{"info_disclosure", "config_leak"},
	},
	{
		Title:       "Infrastructure",
		EntityTypes: []string{"subdomain", "domain", "ip", "port", "service", "tls_endpoint", "technology", "infrastructure", "fingerprint"},
	},
	{
		Title:       "Web Application",
		EntityTypes: []string{"endpoint"},
	},
	{
		Title:       "Code Analysis",
		EntityTypes: []string{"source_file", "dependency"},
	},
}
