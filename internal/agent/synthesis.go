package agent

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// synthesizeEntities generates derived entities from raw findings, implementing
// two critical pipeline features:
//
//  1. TLS endpoint synthesis: when HTTPS/SSL/TLS services are discovered,
//     creates tls_endpoint entities so the TLS enrichment stage can run
//     (cert parsing, SAN extraction, cipher audit).
//
//  2. Backward edge detection: when tool output reveals new hostnames
//     (PTR records, TLS SANs, JS-referenced hosts, redirect targets),
//     creates subdomain entities that feed back to the subdomain resolution
//     stage — closing the cycle in the pipeline graph.
//
// Called after initial findings are saved, before recon tree ingestion.
// Returns synthetic findings to be saved separately.
func synthesizeEntities(
	sessionID string,
	sourceTool string,
	findings []store.Finding,
	existingSubdomains map[string]bool,
	existingTLSEndpoints map[string]bool,
	sessionTarget string,
) []store.Finding {
	var synthetic []store.Finding

	// Collect IPs from this batch for TLS endpoint construction.
	batchIPs := make(map[string]bool)
	for _, f := range findings {
		if f.EntityType == "ip" {
			batchIPs[f.Value] = true
		}
	}

	for _, f := range findings {
		// ── TLS endpoint synthesis ────────────────────────────────────
		// Service findings like "443:https", "8443:ssl", "993:imaps" etc.
		if f.EntityType == "service" {
			port, svcName := parseServiceValue(f.Value)
			if port != "" && isTLSService(svcName) {
				// Build tls_endpoint value as host:port.
				// Try to find the host from: batch IPs, session target, or metadata.
				hosts := resolveHostsForTLS(batchIPs, sessionTarget, f.Metadata)
				for _, host := range hosts {
					tlsVal := fmt.Sprintf("%s:%s", host, port)
					if !existingTLSEndpoints[tlsVal] {
						existingTLSEndpoints[tlsVal] = true
						synthetic = append(synthetic, store.Finding{
							SessionID:  sessionID,
							EntityType: "tls_endpoint",
							Value:      tlsVal,
							SourceTool: sourceTool,
							Confidence: "high",
							Metadata:   marshalMetadata(map[string]string{"derived_from": "service", "service": svcName, "port": port}),
						})
					}
				}
			}
		}

		// Endpoint findings with HTTPS URLs also imply TLS endpoints.
		if f.EntityType == "endpoint" && strings.HasPrefix(f.Value, "https://") {
			host, port := extractHostPort(f.Value)
			if host != "" {
				if port == "" {
					port = "443"
				}
				tlsVal := fmt.Sprintf("%s:%s", host, port)
				if !existingTLSEndpoints[tlsVal] {
					existingTLSEndpoints[tlsVal] = true
					synthetic = append(synthetic, store.Finding{
						SessionID:  sessionID,
						EntityType: "tls_endpoint",
						Value:      tlsVal,
						SourceTool: sourceTool,
						Confidence: "high",
						Metadata:   `{"derived_from":"endpoint"}`,
					})
				}
			}
		}

		// ── Backward edge: hostname detection ─────────────────────────
		// domain findings from nmap (PTR records, hostnames) may reveal
		// new subdomains that should feed back to subdomain resolution.
		if f.EntityType == "domain" {
			hostname := strings.TrimSuffix(strings.ToLower(f.Value), ".")
			if isSubdomainCandidate(hostname, sessionTarget) && !existingSubdomains[hostname] {
				existingSubdomains[hostname] = true
				synthetic = append(synthetic, store.Finding{
					SessionID:  sessionID,
					EntityType: "subdomain",
					Value:      hostname,
					SourceTool: sourceTool,
					Confidence: f.Confidence,
					Metadata:   marshalMetadata(map[string]string{"backward_edge": "ptr_hostname", "original_type": "domain", "source": sourceTool}),
				})
			}
		}

		// endpoint/url findings may contain hostnames not yet tracked as subdomains.
		if f.EntityType == "endpoint" || f.EntityType == "url" {
			host, _ := extractHostPort(f.Value)
			if host != "" && !isIPAddress(host) {
				hostname := strings.ToLower(host)
				if isSubdomainCandidate(hostname, sessionTarget) && !existingSubdomains[hostname] {
					existingSubdomains[hostname] = true
					synthetic = append(synthetic, store.Finding{
						SessionID:  sessionID,
						EntityType: "subdomain",
						Value:      hostname,
						SourceTool: sourceTool,
						Confidence: "medium",
						Metadata:   marshalMetadata(map[string]string{"backward_edge": "url_host", "original_type": f.EntityType, "source": sourceTool}),
					})
				}
			}
		}
	}

	if len(synthetic) > 0 {
		log.Printf("[synthesis] Generated %d synthetic entities from %s: %s",
			len(synthetic), sourceTool, summarizeSynthetic(synthetic))
	}

	return synthetic
}

// parseServiceValue splits a service finding value like "443:https" into port and service name.
func parseServiceValue(val string) (port, service string) {
	parts := strings.SplitN(val, ":", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return "", val
}

// isTLSService returns true if the service name indicates TLS/SSL transport.
func isTLSService(svcName string) bool {
	svc := strings.ToLower(svcName)
	// Direct TLS indicators.
	if svc == "https" || svc == "ssl" || svc == "tls" {
		return true
	}
	// Services that typically use TLS: imaps, pop3s, smtps, ldaps, ftps.
	tlsServices := map[string]bool{
		"imaps": true, "pop3s": true, "smtps": true, "submission": true,
		"ldaps": true, "ftps": true, "ircs": true, "sips": true,
		"https-alt": true, "ssl-http": true,
	}
	if tlsServices[svc] {
		return true
	}
	// Suffix patterns.
	if strings.HasSuffix(svc, "/ssl") || strings.HasSuffix(svc, "-ssl") {
		return true
	}
	return false
}

// resolveHostsForTLS determines the host addresses for TLS endpoint creation.
// Prefers IPs discovered in the same tool batch, falls back to session target.
func resolveHostsForTLS(batchIPs map[string]bool, sessionTarget string, metadata string) []string {
	// If we have IPs from the same batch, use those (most accurate).
	if len(batchIPs) > 0 {
		hosts := make([]string, 0, len(batchIPs))
		for ip := range batchIPs {
			hosts = append(hosts, ip)
		}
		return hosts
	}

	// Fall back to session target if it's an IP or hostname.
	target := strings.TrimSpace(sessionTarget)
	if target == "" {
		return nil
	}
	// Strip protocol prefix if present.
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil {
			target = u.Hostname()
		}
	}
	// Strip CIDR notation.
	if idx := strings.Index(target, "/"); idx > 0 {
		target = target[:idx]
	}
	if target != "" {
		return []string{target}
	}
	return nil
}

// extractHostPort extracts host and port from a URL string.
func extractHostPort(rawURL string) (host, port string) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "", ""
	}
	host = u.Hostname()
	port = u.Port()
	return host, port
}

// isIPAddress returns true if the string is a valid IPv4 or IPv6 address.
func isIPAddress(s string) bool {
	return net.ParseIP(s) != nil
}

// isSubdomainCandidate returns true if the hostname looks like it could be
// a subdomain related to the session target. This prevents creating subdomain
// entities for unrelated third-party hosts.
func isSubdomainCandidate(hostname, sessionTarget string) bool {
	if hostname == "" || sessionTarget == "" {
		return false
	}

	// Normalize.
	hostname = strings.TrimSuffix(strings.ToLower(hostname), ".")
	target := strings.TrimSuffix(strings.ToLower(sessionTarget), ".")

	// Strip protocol and path from target.
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil {
			target = u.Hostname()
		}
	}
	// Strip CIDR.
	if idx := strings.Index(target, "/"); idx > 0 {
		target = target[:idx]
	}

	// If target is an IP, we can't determine subdomain relevance — accept all hostnames.
	if isIPAddress(target) {
		return true
	}

	// Extract root domain from target (last two labels, or three for ccTLDs).
	targetRoot := extractRootDomain(target)
	hostnameRoot := extractRootDomain(hostname)

	// Same root domain = candidate.
	return targetRoot != "" && hostnameRoot != "" && targetRoot == hostnameRoot
}

// extractRootDomain extracts the registrable domain portion from a hostname.
// Simple heuristic: takes last 2 labels, or 3 for common ccTLDs (co.uk, com.au, etc.).
func extractRootDomain(hostname string) string {
	parts := strings.Split(hostname, ".")
	if len(parts) < 2 {
		return hostname
	}

	// Common ccTLD + SLD patterns that need 3 labels.
	ccTLDs := map[string]bool{
		"co.uk": true, "co.nz": true, "co.jp": true, "co.kr": true,
		"co.za": true, "co.in": true, "co.il": true, "co.id": true,
		"com.au": true, "com.br": true, "com.cn": true, "com.mx": true,
		"com.sg": true, "com.tw": true, "com.hk": true, "com.ar": true,
		"org.uk": true, "org.au": true, "net.au": true, "net.nz": true,
		"ac.uk": true, "gov.uk": true, "gov.au": true,
	}

	if len(parts) >= 3 {
		lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
		if ccTLDs[lastTwo] {
			return parts[len(parts)-3] + "." + lastTwo
		}
	}

	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

// loadExistingEntitySets queries the DB for existing subdomain and tls_endpoint
// values so synthesis can avoid creating duplicates.
func (a *Agent) loadExistingEntitySets(sessionID string) (subdomains map[string]bool, tlsEndpoints map[string]bool) {
	subdomains = make(map[string]bool)
	tlsEndpoints = make(map[string]bool)

	if subs, err := a.store.GetFindingValues(sessionID, "subdomain", 10000); err == nil {
		for _, s := range subs {
			subdomains[strings.ToLower(s)] = true
		}
	}
	if tls, err := a.store.GetFindingValues(sessionID, "tls_endpoint", 10000); err == nil {
		for _, t := range tls {
			tlsEndpoints[t] = true
		}
	}
	return
}

// loadExistingEntitySetsFromStore is the same as loadExistingEntitySets but
// takes an explicit store reference — used by sub-agents that don't have an Agent.
func loadExistingEntitySetsFromStore(s *store.Store, sessionID string) (subdomains map[string]bool, tlsEndpoints map[string]bool) {
	subdomains = make(map[string]bool)
	tlsEndpoints = make(map[string]bool)

	if subs, err := s.GetFindingValues(sessionID, "subdomain", 10000); err == nil {
		for _, sub := range subs {
			subdomains[strings.ToLower(sub)] = true
		}
	}
	if tls, err := s.GetFindingValues(sessionID, "tls_endpoint", 10000); err == nil {
		for _, t := range tls {
			tlsEndpoints[t] = true
		}
	}
	return
}

// summarizeSynthetic returns a brief summary of synthetic findings for logging.
func summarizeSynthetic(findings []store.Finding) string {
	counts := make(map[string]int)
	for _, f := range findings {
		counts[f.EntityType]++
	}
	var parts []string
	for t, c := range counts {
		parts = append(parts, fmt.Sprintf("%d %s", c, t))
	}
	return strings.Join(parts, ", ")
}

// marshalMetadata safely marshals a string map to JSON for the Metadata field.
// Falls back to "{}" on marshal error (should never happen for map[string]string).
func marshalMetadata(m map[string]string) string {
	b, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(b)
}
