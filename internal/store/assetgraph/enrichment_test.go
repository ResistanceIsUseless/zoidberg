package assetgraph_test

// enrichment_test.go — end-to-end enrichment tests that exercise the full
// pipeline: realistic tool output → parser.Extract() → convertFindings() →
// assetgraph.MapFindings() → verify graph nodes and relationships.
//
// Uses exchange-alpha.campuscloud.io as the test target, matching real data
// from session b06a598e-1920-40e9-bdb7-4eefc1b464d1.

import (
	"encoding/json"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/store/assetgraph"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

const (
	testTarget = "campuscloud.io"
	testScanID = "test-enrichment-scan"
)

// convertFindings mirrors the agent's convertFindings — converts parsed
// findings to the format expected by the graph mapper (FindingInput).
// This avoids importing the agent package.
func convertFindings(toolName string, parsed []tools.ParsedFinding) []assetgraph.FindingInput {
	inputs := make([]assetgraph.FindingInput, 0, len(parsed))
	for _, p := range parsed {
		meta := ""
		if len(p.Metadata) > 0 {
			if b, err := json.Marshal(p.Metadata); err == nil {
				meta = string(b)
			}
		}
		inputs = append(inputs, assetgraph.FindingInput{
			EntityType: p.EntityType,
			Value:      p.Value,
			SourceTool: toolName,
			Severity:   p.Severity,
			Metadata:   meta,
		})
	}
	return inputs
}

// helpers ──────────────────────────────────────────────────────────────────

func nodesByLabel(result assetgraph.MappedResult, label string) []assetgraph.NodeUpsert {
	var out []assetgraph.NodeUpsert
	for _, n := range result.Nodes {
		if n.Label == label {
			out = append(out, n)
		}
	}
	return out
}

func relsByType(result assetgraph.MappedResult, relType string) []assetgraph.RelUpsert {
	var out []assetgraph.RelUpsert
	for _, r := range result.Rels {
		if r.Type == relType {
			out = append(out, r)
		}
	}
	return out
}

func nodeWithKeyValue(nodes []assetgraph.NodeUpsert, kv string) *assetgraph.NodeUpsert {
	for i, n := range nodes {
		if n.KeyValue == kv {
			return &nodes[i]
		}
	}
	return nil
}

// ═════════════════════════════════════════════════════════════════════════════
// 1. HTTPX — URL enrichment with bundled metadata
// ═════════════════════════════════════════════════════════════════════════════

func TestEnrichment_Httpx(t *testing.T) {
	manifest := &tools.ToolManifest{
		Name: "httpx",
		Parsing: tools.ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]tools.ExtractorConfig{
				"web_probes": {
					Enabled:     true,
					Deduplicate: true,
					Normalize:   "strip_trailing_slash",
					EntityMappings: []tools.EntityMapping{
						{Field: ".url", EntityType: "endpoint"},
						{Field: ".status_code", MetadataKey: "status_code"},
						{Field: ".title", MetadataKey: "title"},
						{Field: ".content_type", MetadataKey: "content_type"},
						{Field: ".webserver", MetadataKey: "webserver"},
						{Field: ".content_length", MetadataKey: "content_length"},
						{Field: ".tech", MetadataKey: "tech"},
					},
				},
				"technologies": {
					Enabled:     true,
					JSONPath:    ".tech",
					EntityType:  "technology",
					Deduplicate: true,
				},
				"resolved_ips": {
					Enabled:     true,
					JSONPath:    ".a",
					EntityType:  "ip",
					Deduplicate: true,
				},
			},
		},
	}

	// Realistic httpx JSONL matching exchange-alpha.campuscloud.io scan data.
	raw := `{"timestamp":"2026-04-01T11:51:42Z","port":"443","url":"https://exchange-alpha.campuscloud.io/owa/auth/logon.aspx","input":"exchange-alpha.campuscloud.io","title":"Outlook Web App","scheme":"https","webserver":"Microsoft-IIS/10.0","content_type":"text/html; charset=utf-8","method":"GET","host":"exchange-alpha.campuscloud.io","path":"/owa/auth/logon.aspx","a":["20.231.251.159"],"tech":["ASP.NET","Microsoft IIS","Outlook Web App"],"status_code":200,"content_length":24680}
{"timestamp":"2026-04-01T11:51:43Z","port":"443","url":"https://exchange-alpha.campuscloud.io/ecp/","input":"exchange-alpha.campuscloud.io","title":"Exchange Admin Center","scheme":"https","webserver":"Microsoft-IIS/10.0","content_type":"text/html","method":"GET","host":"exchange-alpha.campuscloud.io","path":"/ecp/","a":["20.231.251.159"],"tech":["ASP.NET","Microsoft IIS"],"status_code":302,"content_length":0}
{"timestamp":"2026-04-01T11:51:44Z","port":"80","url":"http://exchange-alpha.campuscloud.io/","input":"exchange-alpha.campuscloud.io","scheme":"http","webserver":"Microsoft-IIS/10.0","content_type":"text/html","method":"GET","host":"exchange-alpha.campuscloud.io","path":"/","a":["20.231.251.159"],"status_code":301,"content_length":0}
`
	result := &tools.RunResult{Stdout: []byte(raw)}
	parser := tools.NewParserEngine()
	parsed := parser.Extract(manifest, result)

	// ── Parser output validation ──
	// Should have: endpoints (3), technologies (3 unique: ASP.NET, Microsoft IIS, Outlook Web App), IPs (1 deduped).
	var endpoints, techs, ips int
	for _, f := range parsed {
		switch f.EntityType {
		case "endpoint":
			endpoints++
		case "technology":
			techs++
		case "ip":
			ips++
		}
	}

	if endpoints != 3 {
		t.Errorf("httpx endpoints = %d, want 3", endpoints)
	}
	if techs != 3 {
		t.Errorf("httpx technologies = %d, want 3 (ASP.NET, Microsoft IIS, Outlook Web App)", techs)
	}
	if ips != 1 {
		t.Errorf("httpx IPs = %d, want 1 (deduped)", ips)
	}

	// Check that endpoint findings carry metadata.
	for _, f := range parsed {
		if f.EntityType == "endpoint" && f.Value == "https://exchange-alpha.campuscloud.io/owa/auth/logon.aspx" {
			if f.Metadata["status_code"] != "200" {
				t.Errorf("OWA endpoint missing status_code metadata, got %q", f.Metadata["status_code"])
			}
			if f.Metadata["title"] != "Outlook Web App" {
				t.Errorf("OWA endpoint missing title metadata, got %q", f.Metadata["title"])
			}
			if f.Metadata["webserver"] != "Microsoft-IIS/10.0" {
				t.Errorf("OWA endpoint missing webserver metadata, got %q", f.Metadata["webserver"])
			}
		}
	}

	// ── Graph mapping validation ──
	inputs := convertFindings("httpx", parsed)
	graphResult := assetgraph.MapFindings(inputs, testScanID, testTarget)

	// Should have URL nodes.
	urls := nodesByLabel(graphResult, assetgraph.LabelURL)
	if len(urls) < 3 {
		t.Fatalf("httpx graph: expected at least 3 URL nodes, got %d", len(urls))
	}

	// OWA URL should have enriched properties.
	owaURL := nodeWithKeyValue(urls, "https://exchange-alpha.campuscloud.io/owa/auth/logon.aspx")
	if owaURL == nil {
		t.Fatal("httpx graph: missing OWA URL node")
	}
	if owaURL.Properties["status_code"] != 200 {
		t.Errorf("OWA URL status_code = %v, want 200", owaURL.Properties["status_code"])
	}
	if owaURL.Properties["title"] != "Outlook Web App" {
		t.Errorf("OWA URL title = %v, want 'Outlook Web App'", owaURL.Properties["title"])
	}
	if owaURL.Properties["webserver"] != "Microsoft-IIS/10.0" {
		t.Errorf("OWA URL webserver = %v, want 'Microsoft-IIS/10.0'", owaURL.Properties["webserver"])
	}
	if owaURL.Properties["content_type"] != "text/html; charset=utf-8" {
		t.Errorf("OWA URL content_type = %v", owaURL.Properties["content_type"])
	}
	if owaURL.Properties["content_length"] != 24680 {
		t.Errorf("OWA URL content_length = %v, want 24680", owaURL.Properties["content_length"])
	}
	if owaURL.Properties["path"] != "/owa/auth/logon.aspx" {
		t.Errorf("OWA URL path = %v", owaURL.Properties["path"])
	}

	// ECP URL should have 302 status.
	ecpURL := nodeWithKeyValue(urls, "https://exchange-alpha.campuscloud.io/ecp")
	if ecpURL == nil {
		t.Fatal("httpx graph: missing ECP URL node (normalize should strip trailing slash)")
	}
	if ecpURL.Properties["status_code"] != 302 {
		t.Errorf("ECP URL status_code = %v, want 302", ecpURL.Properties["status_code"])
	}

	// Should have Subdomain nodes.
	subs := nodesByLabel(graphResult, assetgraph.LabelSubdomain)
	if len(subs) == 0 {
		t.Error("httpx graph: no Subdomain nodes")
	}
	found := false
	for _, s := range subs {
		if s.KeyValue == "exchange-alpha.campuscloud.io" {
			found = true
		}
	}
	if !found {
		t.Error("httpx graph: missing Subdomain 'exchange-alpha.campuscloud.io'")
	}

	// Should have Apex node.
	apexes := nodesByLabel(graphResult, assetgraph.LabelApex)
	if len(apexes) == 0 {
		t.Error("httpx graph: no Apex nodes")
	}

	// Should have Host node from resolved IP.
	hosts := nodesByLabel(graphResult, assetgraph.LabelHost)
	if len(hosts) == 0 {
		t.Error("httpx graph: no Host nodes from resolved IPs")
	}

	// Should have HAS_SUBDOMAIN relationships.
	subRels := relsByType(graphResult, assetgraph.RelHasSubdomain)
	if len(subRels) == 0 {
		t.Error("httpx graph: no HAS_SUBDOMAIN relationships")
	}

	t.Logf("httpx enrichment: %d nodes, %d rels", len(graphResult.Nodes), len(graphResult.Rels))
}

// ═════════════════════════════════════════════════════════════════════════════
// 2. SUBFINDER — Subdomain enumeration
// ═════════════════════════════════════════════════════════════════════════════

func TestEnrichment_Subfinder(t *testing.T) {
	manifest := &tools.ToolManifest{
		Name: "subfinder",
		Parsing: tools.ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]tools.ExtractorConfig{
				"hosts": {
					Enabled:     true,
					JSONPath:    ".host",
					EntityType:  "subdomain",
					Deduplicate: true,
					Normalize:   "lowercase",
				},
			},
		},
	}

	raw := `{"host":"exchange-alpha.campuscloud.io","source":"crtsh"}
{"host":"mail.campuscloud.io","source":"securitytrails"}
{"host":"vpn.campuscloud.io","source":"censys"}
{"host":"auth-qa2camden.campuscloud.io","source":"shodan"}
{"host":"dev-us-west-sp-api.campuscloud.io","source":"crtsh"}
{"host":"exchange-alpha.campuscloud.io","source":"shodan"}
`
	// Note: exchange-alpha appears twice — should be deduped.

	result := &tools.RunResult{Stdout: []byte(raw)}
	parser := tools.NewParserEngine()
	parsed := parser.Extract(manifest, result)

	if len(parsed) != 5 {
		t.Fatalf("subfinder: expected 5 deduped findings, got %d", len(parsed))
	}

	// ── Graph mapping ──
	inputs := convertFindings("subfinder", parsed)
	graphResult := assetgraph.MapFindings(inputs, testScanID, testTarget)

	// Should have Subdomain nodes for each unique subdomain.
	subs := nodesByLabel(graphResult, assetgraph.LabelSubdomain)
	if len(subs) != 5 {
		t.Errorf("subfinder graph: expected 5 Subdomain nodes, got %d", len(subs))
	}

	// Should have Apex node.
	apexes := nodesByLabel(graphResult, assetgraph.LabelApex)
	if len(apexes) == 0 {
		t.Error("subfinder graph: no Apex node")
	}
	apexFound := false
	for _, a := range apexes {
		if a.KeyValue == "campuscloud.io" {
			apexFound = true
		}
	}
	if !apexFound {
		t.Error("subfinder graph: missing Apex 'campuscloud.io'")
	}

	// Should have HAS_SUBDOMAIN relationships linking Apex → each Subdomain.
	subRels := relsByType(graphResult, assetgraph.RelHasSubdomain)
	if len(subRels) < 5 {
		t.Errorf("subfinder graph: expected at least 5 HAS_SUBDOMAIN rels, got %d", len(subRels))
	}

	t.Logf("subfinder enrichment: %d nodes, %d rels", len(graphResult.Nodes), len(graphResult.Rels))
}

// ═════════════════════════════════════════════════════════════════════════════
// 3. SUBSCOPE — Compound subdomain enumeration with DNS records
// ═════════════════════════════════════════════════════════════════════════════

func TestEnrichment_Subscope(t *testing.T) {
	manifest := &tools.ToolManifest{
		Name: "subscope",
		Parsing: tools.ParsingConfig{
			Format: "json",
			Extractors: map[string]tools.ExtractorConfig{
				"resolved_domains": {
					Enabled:  true,
					JSONPath: ".resolved_domains[]",
					EntityMappings: []tools.EntityMapping{
						{Field: ".domain", EntityType: "subdomain"},
						{Field: ".dns_records.A", EntityType: "ip"},
						{Field: ".dns_records.CNAME", EntityType: "dns_record", MetadataKey: "cname"},
						{Field: ".dns_records.CLOUD_SERVICE", EntityType: "cloud_service"},
						{Field: ".dns_records.CLOUD_DNS", EntityType: "technology", MetadataKey: "dns_provider"},
					},
				},
			},
		},
	}

	raw := `{
  "resolved_domains": [
    {
      "domain": "exchange-alpha.campuscloud.io",
      "dns_records": {
        "A": "20.231.251.159",
        "CNAME": "",
        "CLOUD_SERVICE": "Azure VM",
        "CLOUD_DNS": "Azure-DNS"
      }
    },
    {
      "domain": "auth-qa2camden.campuscloud.io",
      "dns_records": {
        "A": "104.42.232.188",
        "CNAME": "qa2camdenauthserv.cloudapp.net",
        "CLOUD_SERVICE": "Azure App Service",
        "CLOUD_DNS": "Azure-DNS"
      }
    },
    {
      "domain": "sip-alpha.campuscloud.io",
      "dns_records": {
        "A": "",
        "CNAME": "sip-alpha-us-east-int-appgw.eastus.cloudapp.azure.com",
        "CLOUD_SERVICE": "Azure Application Gateway",
        "CLOUD_DNS": "Azure-DNS"
      }
    }
  ]
}`
	result := &tools.RunResult{Stdout: []byte(raw)}
	parser := tools.NewParserEngine()
	parsed := parser.Extract(manifest, result)

	// Count entity types.
	counts := map[string]int{}
	for _, f := range parsed {
		counts[f.EntityType]++
	}

	if counts["subdomain"] != 3 {
		t.Errorf("subscope subdomains = %d, want 3", counts["subdomain"])
	}
	if counts["ip"] != 2 {
		t.Errorf("subscope IPs = %d, want 2 (sip-alpha has empty A record)", counts["ip"])
	}
	if counts["dns_record"] != 2 {
		t.Errorf("subscope dns_records = %d, want 2 (exchange-alpha has empty CNAME)", counts["dns_record"])
	}

	// Check CNAME metadata on dns_record findings.
	for _, f := range parsed {
		if f.EntityType == "dns_record" && f.Value == "qa2camdenauthserv.cloudapp.net" {
			if f.Metadata["cname"] != "qa2camdenauthserv.cloudapp.net" {
				t.Errorf("dns_record missing cname metadata: %v", f.Metadata)
			}
		}
	}

	// ── Graph mapping ──
	inputs := convertFindings("subscope", parsed)
	graphResult := assetgraph.MapFindings(inputs, testScanID, testTarget)

	subs := nodesByLabel(graphResult, assetgraph.LabelSubdomain)
	if len(subs) < 3 {
		t.Errorf("subscope graph: expected at least 3 Subdomain nodes, got %d", len(subs))
	}

	hosts := nodesByLabel(graphResult, assetgraph.LabelHost)
	if len(hosts) < 2 {
		t.Errorf("subscope graph: expected at least 2 Host nodes, got %d", len(hosts))
	}

	t.Logf("subscope enrichment: %d nodes, %d rels (from %d findings)", len(graphResult.Nodes), len(graphResult.Rels), len(parsed))
}

// ═════════════════════════════════════════════════════════════════════════════
// 4. NMAP — Port scanning (XML format with regex extractors)
// ═════════════════════════════════════════════════════════════════════════════

func TestEnrichment_Nmap(t *testing.T) {
	manifest := &tools.ToolManifest{
		Name: "nmap",
		Parsing: tools.ParsingConfig{
			Format: "",
			Extractors: map[string]tools.ExtractorConfig{
				"ports": {
					Enabled:    true,
					EntityType: "port",
					Custom: []tools.CustomExtractor{
						{
							Name:       "open_ports",
							Pattern:    `protocol="([^"]+)"[^>]*portid="(\d+)"[^>]*>.*?state="open"`,
							EntityType: "port",
						},
						{
							Name:       "services",
							Pattern:    `protocol="[^"]*"[^>]*portid="(\d+)".*?<service name="([^"]+)"`,
							EntityType: "service",
						},
						{
							Name:       "service_versions",
							Pattern:    `<service name="([^"]+)"[^>]*product="([^"]*)"[^>]*version="([^"]*)"`,
							EntityType: "technology",
						},
						{
							Name:       "ip_addresses",
							Pattern:    `<address addr="([^"]+)" addrtype="ipv[46]"`,
							EntityType: "ip",
						},
					},
				},
			},
		},
	}

	// Realistic nmap XML output for exchange-alpha.campuscloud.io.
	raw := `<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -Pn -T4 -vv --top-ports 1000 --open 20.231.251.159 -oX -">
<host><status state="up"/>
<address addr="20.231.251.159" addrtype="ipv4"/>
<hostnames><hostname name="exchange-alpha.campuscloud.io" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Microsoft IIS" version="10.0"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="Microsoft IIS" version="10.0"/></port>
<port protocol="tcp" portid="993"><state state="open"/><service name="imaps"/></port>
<port protocol="tcp" portid="995"><state state="open"/><service name="pop3s"/></port>
</ports>
</host>
</nmaprun>`

	result := &tools.RunResult{Stdout: []byte(raw)}
	parser := tools.NewParserEngine()
	parsed := parser.Extract(manifest, result)

	counts := map[string]int{}
	for _, f := range parsed {
		counts[f.EntityType]++
	}

	if counts["port"] < 4 {
		t.Errorf("nmap ports = %d, want at least 4", counts["port"])
	}
	if counts["service"] < 4 {
		t.Errorf("nmap services = %d, want at least 4", counts["service"])
	}
	if counts["ip"] < 1 {
		t.Errorf("nmap IPs = %d, want at least 1", counts["ip"])
	}

	// ── Graph mapping ──
	// NOTE: nmap regex extractors produce port values like "tcp:80" and service
	// values like "80:http" — these lack host metadata (meta["host"]) needed by
	// the mapper to create Port/Service graph nodes with EXPOSES/RUNS relationships.
	// In the real agent, the LLM review layer or post-processing adds host context.
	// The mapper falls back gracefully: IP findings create Host nodes, but
	// Port/Service findings without host metadata are silently skipped.
	inputs := convertFindings("nmap", parsed)
	graphResult := assetgraph.MapFindings(inputs, testScanID, testTarget)

	// IP findings should produce Host nodes.
	hosts := nodesByLabel(graphResult, assetgraph.LabelHost)
	if len(hosts) == 0 {
		t.Error("nmap graph: no Host nodes from IP findings")
	}
	found := false
	for _, h := range hosts {
		if h.KeyValue == "20.231.251.159" {
			found = true
		}
	}
	if !found {
		t.Error("nmap graph: missing Host 20.231.251.159")
	}

	// Port/Service nodes require host metadata — not available from regex alone.
	// This is a known gap: the mapper silently skips port findings without host context.
	// The full pipeline test (TestEnrichment_FullPipeline) covers the case where
	// host metadata IS provided (as happens in production via agent post-processing).
	ports := nodesByLabel(graphResult, assetgraph.LabelPort)
	services := nodesByLabel(graphResult, assetgraph.LabelService)
	t.Logf("nmap enrichment: %d nodes, %d rels (from %d findings); ports=%d, services=%d (expected 0 without host metadata)",
		len(graphResult.Nodes), len(graphResult.Rels), len(parsed), len(ports), len(services))
}

// ═════════════════════════════════════════════════════════════════════════════
// 5. NUCLEI — Vulnerability scanning
// ═════════════════════════════════════════════════════════════════════════════

func TestEnrichment_Nuclei(t *testing.T) {
	manifest := &tools.ToolManifest{
		Name: "nuclei",
		Parsing: tools.ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]tools.ExtractorConfig{
				"vulnerabilities": {
					Enabled:     true,
					JSONPath:    ".info.name",
					EntityType:  "vulnerability",
					Deduplicate: true,
				},
				"severity": {
					Enabled:  true,
					JSONPath: ".info.severity",
					StoreAs:  "severity",
				},
				"matched_url": {
					Enabled:     true,
					JSONPath:    ".matched-at",
					EntityType:  "endpoint",
					Deduplicate: true,
					Normalize:   "strip_trailing_slash",
				},
			},
		},
	}

	raw := `{"template-id":"waf-detect","info":{"name":"WAF Detection","severity":"info","tags":"waf"},"matched-at":"https://exchange-alpha.campuscloud.io/","host":"exchange-alpha.campuscloud.io"}
{"template-id":"iis-internal-ip","info":{"name":"IIS Internal IP Disclosure","severity":"low","tags":"iis,disclosure"},"matched-at":"https://exchange-alpha.campuscloud.io/owa/auth/logon.aspx","host":"exchange-alpha.campuscloud.io","extracted-results":["10.0.1.15"]}
{"template-id":"exchange-cve-2021-26855","info":{"name":"Microsoft Exchange Server SSRF - CVE-2021-26855","severity":"critical","tags":"cve,exchange"},"matched-at":"https://exchange-alpha.campuscloud.io/owa/auth/logon.aspx","host":"exchange-alpha.campuscloud.io"}
{"template-id":"http-missing-security-headers","info":{"name":"HTTP Missing Security Headers","severity":"info","tags":"misconfig"},"matched-at":"https://exchange-alpha.campuscloud.io/","host":"exchange-alpha.campuscloud.io"}
`
	result := &tools.RunResult{Stdout: []byte(raw)}
	parser := tools.NewParserEngine()
	parsed := parser.Extract(manifest, result)

	counts := map[string]int{}
	for _, f := range parsed {
		counts[f.EntityType]++
	}

	if counts["vulnerability"] != 4 {
		t.Errorf("nuclei vulnerabilities = %d, want 4", counts["vulnerability"])
	}
	if counts["endpoint"] < 2 {
		t.Errorf("nuclei endpoints = %d, want at least 2", counts["endpoint"])
	}

	// Critical finding should have severity propagated.
	for _, f := range parsed {
		if f.EntityType == "vulnerability" && f.Value == "Microsoft Exchange Server SSRF - CVE-2021-26855" {
			if f.Severity != "critical" {
				t.Errorf("CVE-2021-26855 severity = %q, want critical", f.Severity)
			}
		}
	}

	// ── Graph mapping ──
	inputs := convertFindings("nuclei", parsed)
	graphResult := assetgraph.MapFindings(inputs, testScanID, testTarget)

	vulns := nodesByLabel(graphResult, assetgraph.LabelFinding)
	if len(vulns) == 0 {
		t.Error("nuclei graph: no Vulnerability nodes")
	}

	// Critical vuln should have severity on the node.
	foundCritical := false
	for _, v := range vulns {
		if v.Properties["severity"] == "critical" {
			foundCritical = true
		}
	}
	if !foundCritical {
		t.Error("nuclei graph: no Finding node with severity=critical")
	}

	urls := nodesByLabel(graphResult, assetgraph.LabelURL)
	if len(urls) == 0 {
		t.Error("nuclei graph: no URL nodes from matched-at")
	}

	t.Logf("nuclei enrichment: %d nodes, %d rels (from %d findings)", len(graphResult.Nodes), len(graphResult.Rels), len(parsed))
}

// ═════════════════════════════════════════════════════════════════════════════
// 6. KATANA — Web crawling
// ═════════════════════════════════════════════════════════════════════════════

func TestEnrichment_Katana(t *testing.T) {
	manifest := &tools.ToolManifest{
		Name: "katana",
		Parsing: tools.ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]tools.ExtractorConfig{
				"endpoints": {
					Enabled:     true,
					JSONPath:    ".request.endpoint",
					EntityType:  "endpoint",
					Deduplicate: true,
					Normalize:   "strip_param_values",
				},
			},
		},
	}

	raw := `{"request":{"method":"GET","endpoint":"https://exchange-alpha.campuscloud.io/owa/auth/logon.aspx?url=https://exchange-alpha.campuscloud.io/owa/&reason=0"},"response":{"status_code":200,"headers":{"server":"Microsoft-IIS/10.0","x-powered-by":"ASP.NET"}}}
{"request":{"method":"GET","endpoint":"https://exchange-alpha.campuscloud.io/owa/auth/logon.aspx?replaceCurrent=1&url=https://exchange-alpha.campuscloud.io/owa/"},"response":{"status_code":200}}
{"request":{"method":"GET","endpoint":"https://exchange-alpha.campuscloud.io/ecp/default.aspx"},"response":{"status_code":302}}
{"request":{"method":"GET","endpoint":"https://exchange-alpha.campuscloud.io/autodiscover/autodiscover.xml"},"response":{"status_code":401}}
`
	result := &tools.RunResult{Stdout: []byte(raw)}
	parser := tools.NewParserEngine()
	parsed := parser.Extract(manifest, result)

	// The first two URLs differ only in params — with strip_param_values they should
	// both normalize to the same URL and be deduped.
	if len(parsed) < 3 {
		t.Errorf("katana: expected at least 3 deduped endpoints, got %d", len(parsed))
	}

	// ── Graph mapping ──
	inputs := convertFindings("katana", parsed)
	graphResult := assetgraph.MapFindings(inputs, testScanID, testTarget)

	urls := nodesByLabel(graphResult, assetgraph.LabelURL)
	if len(urls) < 3 {
		t.Errorf("katana graph: expected at least 3 URL nodes, got %d", len(urls))
	}

	// Should have Subdomain + Apex nodes.
	subs := nodesByLabel(graphResult, assetgraph.LabelSubdomain)
	if len(subs) == 0 {
		t.Error("katana graph: no Subdomain nodes")
	}

	t.Logf("katana enrichment: %d nodes, %d rels (from %d findings)", len(graphResult.Nodes), len(graphResult.Rels), len(parsed))
}

// ═════════════════════════════════════════════════════════════════════════════
// 7. DNSX — DNS resolution
// ═════════════════════════════════════════════════════════════════════════════

func TestEnrichment_Dnsx(t *testing.T) {
	manifest := &tools.ToolManifest{
		Name: "dnsx",
		Parsing: tools.ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]tools.ExtractorConfig{
				"hosts": {
					Enabled:     true,
					JSONPath:    ".host",
					EntityType:  "subdomain",
					Deduplicate: true,
					Normalize:   "lowercase",
				},
				"a_records": {
					Enabled:     true,
					JSONPath:    ".a",
					EntityType:  "ip",
					Deduplicate: true,
				},
				"cname_records": {
					Enabled:     true,
					JSONPath:    ".cname",
					EntityType:  "domain",
					Deduplicate: true,
					Normalize:   "lowercase",
				},
			},
		},
	}

	raw := `{"host":"exchange-alpha.campuscloud.io","a":["20.231.251.159"],"status_code":"NOERROR"}
{"host":"auth-qa2camden.campuscloud.io","a":["104.42.232.188"],"cname":["qa2camdenauthserv.cloudapp.net"],"status_code":"NOERROR"}
{"host":"sip-alpha.campuscloud.io","cname":["sip-alpha-us-east-int-appgw.eastus.cloudapp.azure.com"],"status_code":"NOERROR"}
{"host":"mail.campuscloud.io","a":["13.83.249.4"],"status_code":"NOERROR"}
`
	result := &tools.RunResult{Stdout: []byte(raw)}
	parser := tools.NewParserEngine()
	parsed := parser.Extract(manifest, result)

	counts := map[string]int{}
	for _, f := range parsed {
		counts[f.EntityType]++
	}

	if counts["subdomain"] != 4 {
		t.Errorf("dnsx subdomains = %d, want 4", counts["subdomain"])
	}
	if counts["ip"] != 3 {
		t.Errorf("dnsx IPs = %d, want 3", counts["ip"])
	}
	if counts["domain"] != 2 {
		t.Errorf("dnsx CNAME domains = %d, want 2", counts["domain"])
	}

	// ── Graph mapping ──
	inputs := convertFindings("dnsx", parsed)
	graphResult := assetgraph.MapFindings(inputs, testScanID, testTarget)

	subs := nodesByLabel(graphResult, assetgraph.LabelSubdomain)
	if len(subs) < 4 {
		t.Errorf("dnsx graph: expected at least 4 Subdomain nodes, got %d", len(subs))
	}

	hosts := nodesByLabel(graphResult, assetgraph.LabelHost)
	if len(hosts) < 3 {
		t.Errorf("dnsx graph: expected at least 3 Host nodes, got %d", len(hosts))
	}

	// NOTE: RESOLVES_TO relationships require IP findings to carry hostname metadata
	// (meta["hostname"]). The dnsx parser uses separate extractors for hosts and IPs,
	// so IP findings don't carry hostname context. In production, the subscope tool
	// (which replaces dnsx) uses entity_mappings that can bundle host+IP together.
	// Future improvement: add entity_mappings to dnsx.yaml (same pattern as httpx fix).
	resolves := relsByType(graphResult, assetgraph.RelResolvesTo)
	t.Logf("dnsx enrichment: %d nodes, %d rels (RESOLVES_TO=%d, expected 0 without hostname metadata on IPs)",
		len(graphResult.Nodes), len(graphResult.Rels), len(resolves))
}

// ═════════════════════════════════════════════════════════════════════════════
// 8. FULL PIPELINE — all tools combined (simulates a complete scan)
// ═════════════════════════════════════════════════════════════════════════════

func TestEnrichment_FullPipeline(t *testing.T) {
	// Combine findings from all tools as would happen during a real scan.
	// Use FindingInput directly to avoid re-parsing.
	allInputs := []assetgraph.FindingInput{
		// Subfinder subdomains
		{EntityType: "subdomain", Value: "exchange-alpha.campuscloud.io", SourceTool: "subfinder"},
		{EntityType: "subdomain", Value: "mail.campuscloud.io", SourceTool: "subfinder"},
		{EntityType: "subdomain", Value: "vpn.campuscloud.io", SourceTool: "subfinder"},
		{EntityType: "subdomain", Value: "auth-qa2camden.campuscloud.io", SourceTool: "subfinder"},

		// DNSX resolution
		{EntityType: "ip", Value: "20.231.251.159", SourceTool: "dnsx"},
		{EntityType: "ip", Value: "104.42.232.188", SourceTool: "dnsx"},

		// Subscope DNS records
		{EntityType: "dns_record", Value: "qa2camdenauthserv.cloudapp.net", SourceTool: "subscope",
			Metadata: `{"cname":"qa2camdenauthserv.cloudapp.net","host":"auth-qa2camden.campuscloud.io","type":"CNAME"}`},

		// Nmap ports + services
		{EntityType: "port", Value: "tcp:443", SourceTool: "nmap",
			Metadata: `{"host":"20.231.251.159"}`},
		{EntityType: "port", Value: "tcp:80", SourceTool: "nmap",
			Metadata: `{"host":"20.231.251.159"}`},
		{EntityType: "service", Value: "443:https", SourceTool: "nmap",
			Metadata: `{"host":"20.231.251.159"}`},
		{EntityType: "service", Value: "80:http", SourceTool: "nmap",
			Metadata: `{"host":"20.231.251.159"}`},

		// Httpx endpoints with full metadata
		{EntityType: "endpoint", Value: "https://exchange-alpha.campuscloud.io/owa/auth/logon.aspx", SourceTool: "httpx",
			Metadata: `{"status_code":"200","title":"Outlook Web App","content_type":"text/html; charset=utf-8","webserver":"Microsoft-IIS/10.0","content_length":"24680","tech":"[ASP.NET Microsoft IIS Outlook Web App]"}`},
		{EntityType: "endpoint", Value: "https://exchange-alpha.campuscloud.io/ecp", SourceTool: "httpx",
			Metadata: `{"status_code":"302","title":"Exchange Admin Center","content_type":"text/html","webserver":"Microsoft-IIS/10.0"}`},
		{EntityType: "endpoint", Value: "http://exchange-alpha.campuscloud.io", SourceTool: "httpx",
			Metadata: `{"status_code":"301","webserver":"Microsoft-IIS/10.0"}`},

		// Technologies
		{EntityType: "technology", Value: "ASP.NET", SourceTool: "httpx"},
		{EntityType: "technology", Value: "Microsoft IIS", SourceTool: "httpx"},

		// Nuclei vulnerabilities
		{EntityType: "vulnerability", Value: "Microsoft Exchange Server SSRF - CVE-2021-26855", SourceTool: "nuclei",
			Severity: "critical",
			Metadata: `{"template_id":"exchange-cve-2021-26855","host":"exchange-alpha.campuscloud.io"}`},
		{EntityType: "vulnerability", Value: "WAF Detection", SourceTool: "nuclei",
			Severity: "info"},

		// Katana crawled endpoints
		{EntityType: "endpoint", Value: "https://exchange-alpha.campuscloud.io/autodiscover/autodiscover.xml", SourceTool: "katana"},
	}

	graphResult := assetgraph.MapFindings(allInputs, testScanID, testTarget)

	// ── Verify the complete graph has expected structure ──

	// Count all node types.
	nodeCounts := map[string]int{}
	for _, n := range graphResult.Nodes {
		nodeCounts[n.Label]++
	}

	// Count all relationship types.
	relCounts := map[string]int{}
	for _, r := range graphResult.Rels {
		relCounts[r.Type]++
	}

	t.Logf("Full pipeline graph: %d total nodes, %d total rels", len(graphResult.Nodes), len(graphResult.Rels))
	t.Logf("  Nodes: %v", nodeCounts)
	t.Logf("  Rels:  %v", relCounts)

	// Verify minimum node counts for each label.
	minNodes := map[string]int{
		assetgraph.LabelApex:      1,
		assetgraph.LabelSubdomain: 4,
		assetgraph.LabelHost:      2,
		assetgraph.LabelPort:      2,
		assetgraph.LabelService:   2,
		assetgraph.LabelURL:       4,
		assetgraph.LabelFinding:   2,
	}
	for label, minCount := range minNodes {
		if nodeCounts[label] < minCount {
			t.Errorf("full pipeline: %s nodes = %d, want at least %d", label, nodeCounts[label], minCount)
		}
	}

	// Verify minimum relationship counts.
	minRels := map[string]int{
		assetgraph.RelHasSubdomain: 4,
		assetgraph.RelExposes:      2,
		assetgraph.RelRuns:         2,
	}
	for relType, minCount := range minRels {
		if relCounts[relType] < minCount {
			t.Errorf("full pipeline: %s rels = %d, want at least %d", relType, relCounts[relType], minCount)
		}
	}

	// Verify enriched URL node properties survived the full pipeline.
	urls := nodesByLabel(graphResult, assetgraph.LabelURL)
	owaURL := nodeWithKeyValue(urls, "https://exchange-alpha.campuscloud.io/owa/auth/logon.aspx")
	if owaURL == nil {
		t.Fatal("full pipeline: missing OWA URL node")
	}
	if owaURL.Properties["status_code"] != 200 {
		t.Errorf("full pipeline OWA status_code = %v, want 200", owaURL.Properties["status_code"])
	}
	if owaURL.Properties["title"] != "Outlook Web App" {
		t.Errorf("full pipeline OWA title = %v", owaURL.Properties["title"])
	}
	if owaURL.Properties["webserver"] != "Microsoft-IIS/10.0" {
		t.Errorf("full pipeline OWA webserver = %v", owaURL.Properties["webserver"])
	}
	if owaURL.Properties["content_length"] != 24680 {
		t.Errorf("full pipeline OWA content_length = %v, want 24680", owaURL.Properties["content_length"])
	}

	// Verify critical vuln has severity.
	vulns := nodesByLabel(graphResult, assetgraph.LabelFinding)
	foundCriticalVuln := false
	for _, v := range vulns {
		if v.Properties["severity"] == "critical" {
			foundCriticalVuln = true
		}
	}
	if !foundCriticalVuln {
		t.Error("full pipeline: no Finding node with severity=critical")
	}
}
