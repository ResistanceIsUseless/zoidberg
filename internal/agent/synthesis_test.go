package agent

import (
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

func TestSynthesizeEntities_TLSFromHTTPSService(t *testing.T) {
	findings := []store.Finding{
		{SessionID: "s1", EntityType: "ip", Value: "10.0.0.1", SourceTool: "nmap"},
		{SessionID: "s1", EntityType: "service", Value: "443:https", SourceTool: "nmap"},
	}
	existingSubs := map[string]bool{}
	existingTLS := map[string]bool{}

	synthetic := synthesizeEntities("s1", "nmap", findings, existingSubs, existingTLS, "example.com")

	var tlsFound bool
	for _, f := range synthetic {
		if f.EntityType == "tls_endpoint" && f.Value == "10.0.0.1:443" {
			tlsFound = true
		}
	}
	if !tlsFound {
		t.Errorf("expected tls_endpoint 10.0.0.1:443, got %v", synthetic)
	}
}

func TestSynthesizeEntities_TLSFromHTTPSEndpoint(t *testing.T) {
	findings := []store.Finding{
		{SessionID: "s1", EntityType: "endpoint", Value: "https://admin.example.com:8443/login", SourceTool: "httpx"},
	}
	existingSubs := map[string]bool{}
	existingTLS := map[string]bool{}

	synthetic := synthesizeEntities("s1", "httpx", findings, existingSubs, existingTLS, "example.com")

	var tlsFound, subFound bool
	for _, f := range synthetic {
		if f.EntityType == "tls_endpoint" && f.Value == "admin.example.com:8443" {
			tlsFound = true
		}
		if f.EntityType == "subdomain" && f.Value == "admin.example.com" {
			subFound = true
		}
	}
	if !tlsFound {
		t.Errorf("expected tls_endpoint admin.example.com:8443, got %v", synthetic)
	}
	if !subFound {
		t.Errorf("expected subdomain admin.example.com, got %v", synthetic)
	}
}

func TestSynthesizeEntities_TLSDedup(t *testing.T) {
	findings := []store.Finding{
		{SessionID: "s1", EntityType: "ip", Value: "10.0.0.1", SourceTool: "nmap"},
		{SessionID: "s1", EntityType: "service", Value: "443:https", SourceTool: "nmap"},
	}
	// Already exists.
	existingTLS := map[string]bool{"10.0.0.1:443": true}

	synthetic := synthesizeEntities("s1", "nmap", findings, map[string]bool{}, existingTLS, "example.com")

	for _, f := range synthetic {
		if f.EntityType == "tls_endpoint" {
			t.Errorf("expected no tls_endpoint (already exists), got %s", f.Value)
		}
	}
}

func TestSynthesizeEntities_BackwardEdgePTR(t *testing.T) {
	findings := []store.Finding{
		{SessionID: "s1", EntityType: "domain", Value: "mail.example.com.", SourceTool: "nmap"},
	}
	existingSubs := map[string]bool{}
	existingTLS := map[string]bool{}

	synthetic := synthesizeEntities("s1", "nmap", findings, existingSubs, existingTLS, "example.com")

	var subFound bool
	for _, f := range synthetic {
		if f.EntityType == "subdomain" && f.Value == "mail.example.com" {
			subFound = true
		}
	}
	if !subFound {
		t.Errorf("expected subdomain mail.example.com from PTR backward edge, got %v", synthetic)
	}
}

func TestSynthesizeEntities_BackwardEdgeURLHost(t *testing.T) {
	findings := []store.Finding{
		{SessionID: "s1", EntityType: "endpoint", Value: "http://api.example.com/v2/users", SourceTool: "katana"},
	}
	existingSubs := map[string]bool{}
	existingTLS := map[string]bool{}

	synthetic := synthesizeEntities("s1", "katana", findings, existingSubs, existingTLS, "example.com")

	var subFound bool
	for _, f := range synthetic {
		if f.EntityType == "subdomain" && f.Value == "api.example.com" {
			subFound = true
		}
	}
	if !subFound {
		t.Errorf("expected subdomain api.example.com from URL backward edge, got %v", synthetic)
	}
}

func TestSynthesizeEntities_NoThirdPartySubdomains(t *testing.T) {
	findings := []store.Finding{
		{SessionID: "s1", EntityType: "endpoint", Value: "https://cdn.cloudflare.com/script.js", SourceTool: "katana"},
	}

	synthetic := synthesizeEntities("s1", "katana", findings, map[string]bool{}, map[string]bool{}, "example.com")

	for _, f := range synthetic {
		if f.EntityType == "subdomain" && f.Value == "cdn.cloudflare.com" {
			t.Errorf("should not create subdomain for third-party host cloudflare.com")
		}
	}
}

func TestSynthesizeEntities_SubdomainDedup(t *testing.T) {
	findings := []store.Finding{
		{SessionID: "s1", EntityType: "domain", Value: "www.example.com", SourceTool: "nmap"},
	}
	existingSubs := map[string]bool{"www.example.com": true}

	synthetic := synthesizeEntities("s1", "nmap", findings, existingSubs, map[string]bool{}, "example.com")

	for _, f := range synthetic {
		if f.EntityType == "subdomain" && f.Value == "www.example.com" {
			t.Errorf("should not create duplicate subdomain for www.example.com")
		}
	}
}

func TestSynthesizeEntities_TLSImplicitServices(t *testing.T) {
	// imaps, pop3s, smtps are TLS services too.
	findings := []store.Finding{
		{SessionID: "s1", EntityType: "ip", Value: "10.0.0.1", SourceTool: "nmap"},
		{SessionID: "s1", EntityType: "service", Value: "993:imaps", SourceTool: "nmap"},
		{SessionID: "s1", EntityType: "service", Value: "587:submission", SourceTool: "nmap"},
	}

	synthetic := synthesizeEntities("s1", "nmap", findings, map[string]bool{}, map[string]bool{}, "10.0.0.1")

	tlsEndpoints := make(map[string]bool)
	for _, f := range synthetic {
		if f.EntityType == "tls_endpoint" {
			tlsEndpoints[f.Value] = true
		}
	}
	if !tlsEndpoints["10.0.0.1:993"] {
		t.Errorf("expected tls_endpoint for imaps 993, got %v", tlsEndpoints)
	}
	if !tlsEndpoints["10.0.0.1:587"] {
		t.Errorf("expected tls_endpoint for submission 587, got %v", tlsEndpoints)
	}
}

func TestSynthesizeEntities_NoSynthesisForNonTLS(t *testing.T) {
	findings := []store.Finding{
		{SessionID: "s1", EntityType: "ip", Value: "10.0.0.1", SourceTool: "nmap"},
		{SessionID: "s1", EntityType: "service", Value: "80:http", SourceTool: "nmap"},
		{SessionID: "s1", EntityType: "service", Value: "22:ssh", SourceTool: "nmap"},
	}

	synthetic := synthesizeEntities("s1", "nmap", findings, map[string]bool{}, map[string]bool{}, "10.0.0.1")

	for _, f := range synthetic {
		if f.EntityType == "tls_endpoint" {
			t.Errorf("should not create tls_endpoint for non-TLS services, got %s", f.Value)
		}
	}
}

func TestSynthesizeEntities_IPTargetAcceptsAllHostnames(t *testing.T) {
	// When target is an IP, all hostnames are candidates (can't determine domain relevance).
	findings := []store.Finding{
		{SessionID: "s1", EntityType: "domain", Value: "internal.corp.local", SourceTool: "nmap"},
	}

	synthetic := synthesizeEntities("s1", "nmap", findings, map[string]bool{}, map[string]bool{}, "10.0.0.1")

	var subFound bool
	for _, f := range synthetic {
		if f.EntityType == "subdomain" && f.Value == "internal.corp.local" {
			subFound = true
		}
	}
	if !subFound {
		t.Errorf("expected subdomain from PTR when target is IP, got %v", synthetic)
	}
}

func TestSynthesizeEntities_EmptyFindings(t *testing.T) {
	synthetic := synthesizeEntities("s1", "nmap", nil, map[string]bool{}, map[string]bool{}, "example.com")
	if len(synthetic) != 0 {
		t.Errorf("expected no synthetic entities for empty findings, got %d", len(synthetic))
	}
}

// ── Helper function tests ──────────────────────────────────────────────────

func TestIsTLSService(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"https", true},
		{"ssl", true},
		{"tls", true},
		{"imaps", true},
		{"pop3s", true},
		{"smtps", true},
		{"submission", true},
		{"ldaps", true},
		{"ftps", true},
		{"http/ssl", true},
		{"smtp-ssl", true},
		{"http", false},
		{"ssh", false},
		{"ftp", false},
		{"smtp", false},
		{"dns", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isTLSService(tt.name); got != tt.want {
				t.Errorf("isTLSService(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestExtractRootDomain(t *testing.T) {
	tests := []struct {
		hostname string
		want     string
	}{
		{"www.example.com", "example.com"},
		{"api.sub.example.com", "example.com"},
		{"example.com", "example.com"},
		{"www.example.co.uk", "example.co.uk"},
		{"mail.corp.example.co.uk", "example.co.uk"},
		{"localhost", "localhost"},
	}
	for _, tt := range tests {
		t.Run(tt.hostname, func(t *testing.T) {
			if got := extractRootDomain(tt.hostname); got != tt.want {
				t.Errorf("extractRootDomain(%q) = %q, want %q", tt.hostname, got, tt.want)
			}
		})
	}
}

func TestIsSubdomainCandidate(t *testing.T) {
	tests := []struct {
		hostname string
		target   string
		want     bool
	}{
		{"www.example.com", "example.com", true},
		{"api.example.com", "https://example.com", true},
		{"cdn.cloudflare.com", "example.com", false},
		{"internal.corp.local", "10.0.0.1", true}, // IP target accepts all
		{"", "example.com", false},
		{"www.example.com", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.hostname+"/"+tt.target, func(t *testing.T) {
			if got := isSubdomainCandidate(tt.hostname, tt.target); got != tt.want {
				t.Errorf("isSubdomainCandidate(%q, %q) = %v, want %v", tt.hostname, tt.target, got, tt.want)
			}
		})
	}
}

func TestParseServiceValue(t *testing.T) {
	tests := []struct {
		val     string
		port    string
		service string
	}{
		{"443:https", "443", "https"},
		{"80:http", "80", "http"},
		{"22:ssh", "22", "ssh"},
		{"http", "", "http"}, // no port prefix
	}
	for _, tt := range tests {
		t.Run(tt.val, func(t *testing.T) {
			port, svc := parseServiceValue(tt.val)
			if port != tt.port || svc != tt.service {
				t.Errorf("parseServiceValue(%q) = (%q, %q), want (%q, %q)", tt.val, port, svc, tt.port, tt.service)
			}
		})
	}
}

func TestExtractHostPort(t *testing.T) {
	tests := []struct {
		url      string
		wantHost string
		wantPort string
	}{
		{"https://example.com/path", "example.com", ""},
		{"https://example.com:8443/path", "example.com", "8443"},
		{"http://10.0.0.1:8080", "10.0.0.1", "8080"},
		{"not-a-url", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			host, port := extractHostPort(tt.url)
			if host != tt.wantHost || port != tt.wantPort {
				t.Errorf("extractHostPort(%q) = (%q, %q), want (%q, %q)", tt.url, host, port, tt.wantHost, tt.wantPort)
			}
		})
	}
}
