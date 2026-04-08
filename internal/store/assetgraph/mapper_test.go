package assetgraph

import (
	"testing"
)

func TestMapSubdomain(t *testing.T) {
	r := MapFinding("subdomain", "mail.campuscloud.io", "subfinder", "", "", "scan1", "campuscloud.io")

	if len(r.Nodes) < 2 {
		t.Fatalf("expected at least 2 nodes (subdomain + apex), got %d", len(r.Nodes))
	}

	// Check subdomain node
	var foundSub, foundApex bool
	for _, n := range r.Nodes {
		if n.Label == LabelSubdomain && n.KeyValue == "mail.campuscloud.io" {
			foundSub = true
		}
		if n.Label == LabelApex && n.KeyValue == "campuscloud.io" {
			foundApex = true
		}
	}
	if !foundSub {
		t.Error("missing Subdomain node")
	}
	if !foundApex {
		t.Error("missing Apex node")
	}

	// Check HAS_SUBDOMAIN relationship
	if len(r.Rels) != 1 {
		t.Fatalf("expected 1 relationship, got %d", len(r.Rels))
	}
	rel := r.Rels[0]
	if rel.Type != RelHasSubdomain {
		t.Errorf("expected %s, got %s", RelHasSubdomain, rel.Type)
	}
	if rel.FromValue != "campuscloud.io" || rel.ToValue != "mail.campuscloud.io" {
		t.Errorf("relationship endpoints wrong: %s -> %s", rel.FromValue, rel.ToValue)
	}
}

func TestMapIP(t *testing.T) {
	meta := `{"hostname":"exchange.campuscloud.io"}`
	r := MapFinding("ip", "203.0.113.45", "nmap", meta, "", "scan1", "campuscloud.io")

	if len(r.Nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(r.Nodes))
	}
	if r.Nodes[0].Label != LabelHost || r.Nodes[0].KeyValue != "203.0.113.45" {
		t.Errorf("unexpected node: %v", r.Nodes[0])
	}

	// RESOLVES_TO from hostname
	if len(r.Rels) != 1 {
		t.Fatalf("expected 1 relationship, got %d", len(r.Rels))
	}
	if r.Rels[0].Type != RelResolvesTo {
		t.Errorf("expected RESOLVES_TO, got %s", r.Rels[0].Type)
	}
}

func TestMapDNSRecord_ARecord(t *testing.T) {
	meta := `{"host":"exchange.campuscloud.io","type":"A","value":"203.0.113.45"}`
	r := MapFinding("dns_record", "A:exchange.campuscloud.io:203.0.113.45", "dnsx", meta, "", "scan1", "campuscloud.io")

	// Should have: Subdomain, Host, Apex nodes
	if len(r.Nodes) < 3 {
		t.Fatalf("expected at least 3 nodes, got %d", len(r.Nodes))
	}

	// Should have: RESOLVES_TO, HAS_SUBDOMAIN rels
	var hasResolvesTo, hasHasSub bool
	for _, rel := range r.Rels {
		if rel.Type == RelResolvesTo {
			hasResolvesTo = true
		}
		if rel.Type == RelHasSubdomain {
			hasHasSub = true
		}
	}
	if !hasResolvesTo {
		t.Error("missing RESOLVES_TO relationship")
	}
	if !hasHasSub {
		t.Error("missing HAS_SUBDOMAIN relationship")
	}
}

func TestMapDNSRecord_CNAME(t *testing.T) {
	meta := `{"host":"www.campuscloud.io","type":"CNAME","value":"campuscloud.io"}`
	r := MapFinding("dns_record", "CNAME:www.campuscloud.io:campuscloud.io", "dnsx", meta, "", "scan1", "campuscloud.io")

	var hasCNAME bool
	for _, rel := range r.Rels {
		if rel.Type == RelCNAME {
			hasCNAME = true
		}
	}
	if !hasCNAME {
		t.Error("missing CNAME relationship")
	}
}

func TestMapPort(t *testing.T) {
	meta := `{"ip":"203.0.113.45","protocol":"tcp"}`
	r := MapFinding("port", "443", "naabu", meta, "", "scan1", "campuscloud.io")

	// Should have: Host, Port nodes
	if len(r.Nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(r.Nodes))
	}

	var foundPort bool
	for _, n := range r.Nodes {
		if n.Label == LabelPort && n.KeyValue == "203.0.113.45:443:tcp" {
			foundPort = true
		}
	}
	if !foundPort {
		t.Error("missing Port node with correct composite key")
	}

	// Should have EXPOSES relationship
	if len(r.Rels) != 1 || r.Rels[0].Type != RelExposes {
		t.Errorf("expected EXPOSES relationship, got %v", r.Rels)
	}
}

func TestMapPort_NoHost(t *testing.T) {
	// Port without an IP should produce nothing
	r := MapFinding("port", "443", "naabu", "", "", "scan1", "campuscloud.io")
	if !r.IsEmpty() {
		t.Errorf("expected empty result for port without host IP, got %d nodes, %d rels", len(r.Nodes), len(r.Rels))
	}
}

func TestMapService(t *testing.T) {
	meta := `{"ip":"203.0.113.45"}`
	r := MapFinding("service", "443:https", "nmap", meta, "", "scan1", "campuscloud.io")

	// Should have: Host, Port, Service nodes
	if len(r.Nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(r.Nodes))
	}

	var foundService bool
	for _, n := range r.Nodes {
		if n.Label == LabelService && n.KeyValue == "203.0.113.45:443:https" {
			foundService = true
			if n.Properties["name"] != "https" {
				t.Errorf("service name wrong: %v", n.Properties["name"])
			}
		}
	}
	if !foundService {
		t.Error("missing Service node")
	}

	// Should have: EXPOSES (host->port), RUNS (port->service)
	relTypes := make(map[string]bool)
	for _, rel := range r.Rels {
		relTypes[rel.Type] = true
	}
	if !relTypes[RelExposes] {
		t.Error("missing EXPOSES relationship")
	}
	if !relTypes[RelRuns] {
		t.Error("missing RUNS relationship")
	}
}

func TestMapEndpoint(t *testing.T) {
	r := MapFinding("endpoint", "https://exchange.campuscloud.io/owa/auth/logon.aspx", "httpx", "", "", "scan1", "campuscloud.io")

	// Should have: URL, Subdomain, Apex nodes
	var foundURL, foundSub, foundApex bool
	for _, n := range r.Nodes {
		switch n.Label {
		case LabelURL:
			foundURL = true
			if n.KeyValue != "https://exchange.campuscloud.io/owa/auth/logon.aspx" {
				t.Errorf("URL key wrong: %s", n.KeyValue)
			}
			if n.Properties["path"] != "/owa/auth/logon.aspx" {
				t.Errorf("path wrong: %v", n.Properties["path"])
			}
		case LabelSubdomain:
			foundSub = true
			if n.KeyValue != "exchange.campuscloud.io" {
				t.Errorf("subdomain wrong: %s", n.KeyValue)
			}
		case LabelApex:
			foundApex = true
		}
	}
	if !foundURL {
		t.Error("missing URL node")
	}
	if !foundSub {
		t.Error("missing Subdomain node")
	}
	if !foundApex {
		t.Error("missing Apex node")
	}

	// Should have HAS_SUBDOMAIN rel
	var hasSubRel bool
	for _, rel := range r.Rels {
		if rel.Type == RelHasSubdomain {
			hasSubRel = true
		}
	}
	if !hasSubRel {
		t.Error("missing HAS_SUBDOMAIN relationship from endpoint")
	}
}

func TestMapEndpoint_WithIP(t *testing.T) {
	r := MapFinding("endpoint", "https://203.0.113.45:8443/api/v1", "httpx", "", "", "scan1", "campuscloud.io")

	// Should have: URL, Host, Port, Service nodes
	labels := make(map[string]int)
	for _, n := range r.Nodes {
		labels[n.Label]++
	}
	if labels[LabelURL] != 1 {
		t.Errorf("expected 1 URL node, got %d", labels[LabelURL])
	}
	if labels[LabelHost] != 1 {
		t.Errorf("expected 1 Host node, got %d", labels[LabelHost])
	}
	if labels[LabelPort] != 1 {
		t.Errorf("expected 1 Port node, got %d", labels[LabelPort])
	}
	if labels[LabelService] != 1 {
		t.Errorf("expected 1 Service node, got %d", labels[LabelService])
	}

	// Should have full chain: EXPOSES, RUNS, SERVES
	relTypes := make(map[string]bool)
	for _, rel := range r.Rels {
		relTypes[rel.Type] = true
	}
	if !relTypes[RelExposes] {
		t.Error("missing EXPOSES")
	}
	if !relTypes[RelRuns] {
		t.Error("missing RUNS")
	}
	if !relTypes[RelServes] {
		t.Error("missing SERVES")
	}
}

func TestMapVulnerability(t *testing.T) {
	meta := `{"name":"Exchange ProxyLogon","template":"CVE-2021-26855","matched_at":"https://exchange.campuscloud.io/owa"}`
	r := MapFinding("vulnerability", "CVE-2021-26855", "nuclei", meta, "critical", "scan1", "campuscloud.io")

	// Should have Finding node
	if len(r.Nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(r.Nodes))
	}
	n := r.Nodes[0]
	if n.Label != LabelFinding {
		t.Errorf("expected Finding label, got %s", n.Label)
	}
	if n.Properties["severity"] != "critical" {
		t.Errorf("severity wrong: %v", n.Properties["severity"])
	}

	// Should have HAS_FINDING rel to the matched URL
	if len(r.Rels) != 1 || r.Rels[0].Type != RelHasFinding {
		t.Errorf("expected HAS_FINDING relationship, got %v", r.Rels)
	}
}

func TestMapEmail(t *testing.T) {
	r := MapFinding("email", "admin@campuscloud.io", "theharvester", "", "", "scan1", "campuscloud.io")

	var foundEmail, foundApex bool
	for _, n := range r.Nodes {
		if n.Label == LabelEmail && n.KeyValue == "admin@campuscloud.io" {
			foundEmail = true
		}
		if n.Label == LabelApex && n.KeyValue == "campuscloud.io" {
			foundApex = true
		}
	}
	if !foundEmail {
		t.Error("missing Email node")
	}
	if !foundApex {
		t.Error("missing Apex node")
	}

	if len(r.Rels) != 1 || r.Rels[0].Type != RelOwnsEmail {
		t.Errorf("expected OWNS_EMAIL relationship, got %v", r.Rels)
	}
}

func TestMapDNSRecord_PTR(t *testing.T) {
	meta := `{"host":"203.0.113.45","type":"PTR","value":"mail.campuscloud.io"}`
	r := MapFinding("dns_record", "PTR:203.0.113.45:mail.campuscloud.io", "dnsx", meta, "", "scan1", "campuscloud.io")

	// Should create subdomain with PTR_REVEALED back-edge
	var foundSub bool
	for _, n := range r.Nodes {
		if n.Label == LabelSubdomain && n.KeyValue == "mail.campuscloud.io" {
			foundSub = true
		}
	}
	if !foundSub {
		t.Error("missing Subdomain node from PTR")
	}

	var hasPTR bool
	for _, rel := range r.Rels {
		if rel.Type == RelPTRRevealed {
			hasPTR = true
		}
	}
	if !hasPTR {
		t.Error("missing PTR_REVEALED back-edge")
	}
}

func TestMapFindings_Batch(t *testing.T) {
	findings := []FindingInput{
		{EntityType: "subdomain", Value: "www.campuscloud.io", SourceTool: "subfinder"},
		{EntityType: "subdomain", Value: "mail.campuscloud.io", SourceTool: "subfinder"},
		{EntityType: "ip", Value: "203.0.113.45", SourceTool: "nmap", Metadata: `{"hostname":"www.campuscloud.io"}`},
		{EntityType: "endpoint", Value: "https://www.campuscloud.io/", SourceTool: "httpx"},
	}

	result := MapFindings(findings, "scan1", "campuscloud.io")

	if len(result.Nodes) == 0 {
		t.Fatal("expected nodes from batch mapping")
	}
	if len(result.Rels) == 0 {
		t.Fatal("expected relationships from batch mapping")
	}

	// Count distinct labels
	labels := make(map[string]int)
	for _, n := range result.Nodes {
		labels[n.Label]++
	}
	if labels[LabelSubdomain] < 2 {
		t.Errorf("expected at least 2 Subdomain nodes, got %d", labels[LabelSubdomain])
	}
	if labels[LabelApex] < 1 {
		t.Errorf("expected at least 1 Apex node, got %d", labels[LabelApex])
	}
	if labels[LabelHost] < 1 {
		t.Errorf("expected at least 1 Host node, got %d", labels[LabelHost])
	}
	if labels[LabelURL] < 1 {
		t.Errorf("expected at least 1 URL node, got %d", labels[LabelURL])
	}
}

func TestMapUnknownEntityType(t *testing.T) {
	r := MapFinding("raw", "some raw data", "httpx", "", "", "scan1", "campuscloud.io")
	if !r.IsEmpty() {
		t.Errorf("expected empty result for unknown entity type, got %d nodes", len(r.Nodes))
	}
}

func TestExtractApex(t *testing.T) {
	tests := []struct {
		hostname string
		target   string
		want     string
	}{
		{"www.campuscloud.io", "campuscloud.io", "campuscloud.io"},
		{"mail.exchange.campuscloud.io", "campuscloud.io", "campuscloud.io"},
		{"campuscloud.io", "campuscloud.io", "campuscloud.io"},
		{"example.co.uk", "example.co.uk", "example.co.uk"},
		{"www.example.co.uk", "example.co.uk", "example.co.uk"},
		{"", "campuscloud.io", "campuscloud.io"},
	}

	for _, tt := range tests {
		got := extractApex(tt.hostname, tt.target)
		if got != tt.want {
			t.Errorf("extractApex(%q, %q) = %q, want %q", tt.hostname, tt.target, got, tt.want)
		}
	}
}

func TestStageForTool(t *testing.T) {
	tests := []struct {
		tool string
		want string
	}{
		{"subfinder", "subdomain"},
		{"nmap", "port_scan"},
		{"httpx", "service_id"},
		{"nuclei", "vuln_scan"},
		{"katana", "web_recon"},
		{"unknown_tool", "unknown"},
	}

	for _, tt := range tests {
		got := stageForTool(tt.tool)
		if got != tt.want {
			t.Errorf("stageForTool(%q) = %q, want %q", tt.tool, got, tt.want)
		}
	}
}

func TestParseMetadata(t *testing.T) {
	// String map
	m := parseMetadata(`{"host":"example.com","type":"A"}`)
	if m["host"] != "example.com" {
		t.Errorf("expected host=example.com, got %s", m["host"])
	}

	// Mixed types
	m = parseMetadata(`{"status_code":200,"title":"Login"}`)
	if m["status_code"] != "200" {
		t.Errorf("expected status_code=200, got %s", m["status_code"])
	}
	if m["title"] != "Login" {
		t.Errorf("expected title=Login, got %s", m["title"])
	}

	// Empty
	m = parseMetadata("")
	if m != nil {
		t.Errorf("expected nil for empty metadata, got %v", m)
	}
}

func TestMapEndpoint_WithMetadata(t *testing.T) {
	meta := `{"status_code":"200","title":"OWA Login","content_type":"text/html","webserver":"Microsoft-IIS/10.0","content_length":"4096","tech":"[ASP.NET Microsoft IIS]"}`
	r := MapFinding("endpoint", "https://exchange.campuscloud.io/owa/auth/logon.aspx", "httpx", meta, "", "scan1", "campuscloud.io")

	var urlNode *NodeUpsert
	for i, n := range r.Nodes {
		if n.Label == LabelURL {
			urlNode = &r.Nodes[i]
			break
		}
	}
	if urlNode == nil {
		t.Fatal("missing URL node")
	}

	// Verify all metadata fields landed on the URL node properties.
	checks := map[string]interface{}{
		"status_code":    200,
		"title":          "OWA Login",
		"content_type":   "text/html",
		"webserver":      "Microsoft-IIS/10.0",
		"content_length": 4096,
		"detected_tech":  "[ASP.NET Microsoft IIS]",
	}
	for key, want := range checks {
		got, ok := urlNode.Properties[key]
		if !ok {
			t.Errorf("URL node missing property %q", key)
			continue
		}
		if got != want {
			t.Errorf("URL node property %q = %v (%T), want %v (%T)", key, got, got, want, want)
		}
	}
}

func TestMapFinding_OversizedValueSkipped(t *testing.T) {
	// Simulate the subscope bug: entire JSON blob stored as a "subdomain" value.
	blob := make([]byte, maxValueLen+1)
	for i := range blob {
		blob[i] = 'a'
	}

	r := MapFinding("subdomain", string(blob), "subscope", "", "", "scan1", "campuscloud.io")
	if !r.IsEmpty() {
		t.Errorf("expected empty result for oversized value (%d bytes), got %d nodes %d rels",
			len(blob), len(r.Nodes), len(r.Rels))
	}

	// Normal-length values should still work.
	r2 := MapFinding("subdomain", "mail.campuscloud.io", "subfinder", "", "", "scan1", "campuscloud.io")
	if r2.IsEmpty() {
		t.Error("normal subdomain value should produce graph operations")
	}
}
