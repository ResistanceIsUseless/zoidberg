package assetgraph

import (
	"strings"
	"testing"
)

var testCtx = EmitContext{
	ScanID:        "test-session",
	SessionTarget: "example.com",
	SourceTool:    "test-tool",
}

// ── Registry tests ────────────────────────────────────────────────────────

func TestDefaultRegistry(t *testing.T) {
	reg := DefaultRegistry()
	expected := []string{
		"subfinder", "dnsx", "naabu", "nmap", "httpx",
		"nuclei", "trufflehog", "katana", "waybackurls",
		"ffuf", "tlsx", "gowitness", "arjun",
	}
	names := reg.Names()
	if len(names) != len(expected) {
		t.Fatalf("DefaultRegistry has %d emitters, want %d", len(names), len(expected))
	}
	for _, name := range expected {
		if !reg.Has(name) {
			t.Errorf("DefaultRegistry missing emitter for %q", name)
		}
	}
}

func TestRegistryGet(t *testing.T) {
	reg := DefaultRegistry()
	em := reg.Get("subfinder")
	if em == nil {
		t.Fatal("Get(subfinder) returned nil")
	}
	if em.Name() != "subfinder" {
		t.Errorf("Name() = %q, want %q", em.Name(), "subfinder")
	}
	if reg.Get("nonexistent") != nil {
		t.Error("Get(nonexistent) should return nil")
	}
}

// ── Helper tests ──────────────────────────────────────────────────────────

func TestEmitDedup(t *testing.T) {
	result := &EmitResult{
		Nodes: []NodeUpsert{
			{Label: LabelSubdomain, Key: "name", KeyValue: "a.example.com"},
			{Label: LabelSubdomain, Key: "name", KeyValue: "a.example.com"},
			{Label: LabelSubdomain, Key: "name", KeyValue: "b.example.com"},
		},
		Rels: []RelUpsert{
			{Type: RelResolvesTo, FromLabel: LabelSubdomain, FromValue: "a.example.com", ToLabel: LabelHost, ToValue: "1.2.3.4"},
			{Type: RelResolvesTo, FromLabel: LabelSubdomain, FromValue: "a.example.com", ToLabel: LabelHost, ToValue: "1.2.3.4"},
		},
	}
	emitDedup(result)
	if len(result.Nodes) != 2 {
		t.Errorf("emitDedup nodes: got %d, want 2", len(result.Nodes))
	}
	if len(result.Rels) != 1 {
		t.Errorf("emitDedup rels: got %d, want 1", len(result.Rels))
	}
}

func TestEmitResult_Append(t *testing.T) {
	a := &EmitResult{
		Nodes: []NodeUpsert{{Label: "A"}},
	}
	b := &EmitResult{
		Nodes:            []NodeUpsert{{Label: "B"}},
		CyclicalTriggers: []CyclicalTrigger{{Trigger: "test"}},
	}
	a.Append(b)
	if len(a.Nodes) != 2 {
		t.Errorf("Append: got %d nodes, want 2", len(a.Nodes))
	}
	if len(a.CyclicalTriggers) != 1 {
		t.Error("Append: cyclical triggers not appended")
	}
	// Append nil should be safe.
	a.Append(nil)
	if len(a.Nodes) != 2 {
		t.Error("Append(nil) mutated result")
	}
}

func TestEmitResult_IsEmpty(t *testing.T) {
	if !((&EmitResult{}).IsEmpty()) {
		t.Error("empty EmitResult should report IsEmpty()")
	}
	r := &EmitResult{Nodes: []NodeUpsert{{Label: "X"}}}
	if r.IsEmpty() {
		t.Error("non-empty result reported IsEmpty()")
	}
}

func TestEmitSubdomainNodes(t *testing.T) {
	nodes, rels := emitSubdomainNodes("sub.example.com", "subfinder", "s1", "example.com")
	if len(nodes) < 1 {
		t.Fatal("no nodes created")
	}
	if nodes[0].Label != LabelSubdomain {
		t.Errorf("first node label = %q, want %q", nodes[0].Label, LabelSubdomain)
	}
	if nodes[0].KeyValue != "sub.example.com" {
		t.Errorf("subdomain keyvalue = %q", nodes[0].KeyValue)
	}
	// Should have Apex node + HAS_SUBDOMAIN rel.
	if len(nodes) < 2 {
		t.Fatal("expected apex node")
	}
	if nodes[1].Label != LabelApex {
		t.Errorf("second node = %q, want Apex", nodes[1].Label)
	}
	if len(rels) != 1 || rels[0].Type != RelHasSubdomain {
		t.Error("expected HAS_SUBDOMAIN relationship")
	}
}

func TestEmitSubdomainNodes_TrailingDot(t *testing.T) {
	nodes, _ := emitSubdomainNodes("sub.example.com.", "t", "s", "example.com")
	if len(nodes) == 0 {
		t.Fatal("no nodes")
	}
	if nodes[0].KeyValue != "sub.example.com" {
		t.Errorf("trailing dot not stripped: %q", nodes[0].KeyValue)
	}
}

func TestEmitSubdomainNodes_Empty(t *testing.T) {
	nodes, rels := emitSubdomainNodes("", "t", "s", "")
	if nodes != nil || rels != nil {
		t.Error("empty hostname should return nil")
	}
}

// ── Subfinder emitter ─────────────────────────────────────────────────────

func TestSubfinderEmitter(t *testing.T) {
	raw := `{"host":"api.example.com","source":"certspotter"}
{"host":"www.example.com","source":"wayback"}`

	em := &SubfinderEmitter{}
	result, err := em.Emit([]byte(raw), testCtx)
	if err != nil {
		t.Fatal(err)
	}
	// Should have subdomain + apex nodes for each host.
	subs := countNodesByLabel(result, LabelSubdomain)
	if subs != 2 {
		t.Errorf("subfinder subdomains = %d, want 2", subs)
	}
	apexes := countNodesByLabel(result, LabelApex)
	if apexes != 1 { // both share same apex
		t.Errorf("subfinder apexes = %d, want 1", apexes)
	}
}

func TestSubfinderEmitter_Empty(t *testing.T) {
	em := &SubfinderEmitter{}
	result, err := em.Emit([]byte(""), testCtx)
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsEmpty() {
		t.Error("empty input should produce empty result")
	}
}

// ── Dnsx emitter ──────────────────────────────────────────────────────────

func TestDnsxEmitter(t *testing.T) {
	raw := `{"host":"sub.example.com","a":["10.0.0.1","10.0.0.2"],"cname":["alias.example.com."],"ptr":["ptr.example.com"]}
{"host":"sub2.example.com","aaaa":["::1"],"mx":["mail.example.com."],"ns":["ns1.example.com."]}`

	em := &DnsxEmitter{}
	result, err := em.Emit([]byte(raw), testCtx)
	if err != nil {
		t.Fatal(err)
	}

	// Check subdomain nodes exist.
	subs := countNodesByLabel(result, LabelSubdomain)
	if subs < 2 {
		t.Errorf("dnsx subdomains = %d, want >= 2", subs)
	}

	// Check A record hosts.
	hosts := countNodesByLabel(result, LabelHost)
	if hosts < 2 { // 10.0.0.1 + 10.0.0.2 + ::1 = 3
		t.Errorf("dnsx hosts = %d, want >= 2", hosts)
	}

	// Check RESOLVES_TO relationships.
	resolvesTo := countRelsByType(result, RelResolvesTo)
	if resolvesTo < 2 { // 2 A records + 1 AAAA = 3
		t.Errorf("dnsx RESOLVES_TO = %d, want >= 2", resolvesTo)
	}

	// Check CNAME rel.
	cnames := countRelsByType(result, RelCNAME)
	if cnames != 1 {
		t.Errorf("dnsx CNAME = %d, want 1", cnames)
	}

	// PTR record → cyclical trigger.
	if len(result.CyclicalTriggers) == 0 {
		t.Fatal("dnsx: expected cyclical trigger for PTR record")
	}
	found := false
	for _, ct := range result.CyclicalTriggers {
		if ct.Trigger == "new_ptr_record" && ct.ToStage == "subdomain" {
			found = true
			if len(ct.Assets) != 1 || ct.Assets[0] != "ptr.example.com" {
				t.Errorf("PTR trigger assets = %v", ct.Assets)
			}
		}
	}
	if !found {
		t.Error("dnsx: missing new_ptr_record cyclical trigger")
	}
}

// ── Naabu emitter ─────────────────────────────────────────────────────────

func TestNaabuEmitter(t *testing.T) {
	raw := `{"ip":"10.0.0.1","port":80,"protocol":"tcp"}
{"ip":"10.0.0.1","port":443,"protocol":"tcp"}
{"host":"10.0.0.2","port":8080}`

	em := &NaabuEmitter{}
	result, err := em.Emit([]byte(raw), testCtx)
	if err != nil {
		t.Fatal(err)
	}

	hosts := countNodesByLabel(result, LabelHost)
	if hosts != 2 {
		t.Errorf("naabu hosts = %d, want 2", hosts)
	}

	ports := countNodesByLabel(result, LabelPort)
	if ports != 3 {
		t.Errorf("naabu ports = %d, want 3", ports)
	}

	exposes := countRelsByType(result, RelExposes)
	if exposes != 3 {
		t.Errorf("naabu EXPOSES = %d, want 3", exposes)
	}
}

func TestNaabuEmitter_InvalidPort(t *testing.T) {
	raw := `{"ip":"10.0.0.1","port":0}
{"ip":"10.0.0.1","port":99999}`
	em := &NaabuEmitter{}
	result, _ := em.Emit([]byte(raw), testCtx)
	if !result.IsEmpty() {
		t.Error("invalid ports should produce empty result")
	}
}

// ── Nmap emitter ──────────────────────────────────────────────────────────

func TestNmapEmitter(t *testing.T) {
	raw := `Starting Nmap 7.94 ( https://nmap.org ) at 2024-01-01 00:00 UTC
Nmap scan report for web.example.com (10.0.0.1)
Host is up (0.010s latency).
PORT     STATE SERVICE  VERSION
22/tcp   open  ssh      OpenSSH 8.9
80/tcp   open  http     nginx 1.24
443/tcp  open  https    nginx 1.24

Nmap scan report for 10.0.0.2
Host is up (0.020s latency).
PORT     STATE SERVICE
8080/tcp open  http-proxy`

	em := &NmapEmitter{}
	result, err := em.Emit([]byte(raw), testCtx)
	if err != nil {
		t.Fatal(err)
	}

	hosts := countNodesByLabel(result, LabelHost)
	if hosts < 2 {
		t.Errorf("nmap hosts = %d, want >= 2", hosts)
	}

	ports := countNodesByLabel(result, LabelPort)
	if ports != 4 { // 22, 80, 443 on 10.0.0.1 + 8080 on 10.0.0.2
		t.Errorf("nmap ports = %d, want 4", ports)
	}

	services := countNodesByLabel(result, LabelService)
	if services != 4 {
		t.Errorf("nmap services = %d, want 4", services)
	}

	// Check hostname → IP resolution.
	subdomains := countNodesByLabel(result, LabelSubdomain)
	if subdomains < 1 {
		t.Error("nmap: expected subdomain node for web.example.com")
	}

	resolvesTo := countRelsByType(result, RelResolvesTo)
	if resolvesTo < 1 {
		t.Error("nmap: expected RESOLVES_TO for web.example.com → 10.0.0.1")
	}
}

// ── Httpx emitter ─────────────────────────────────────────────────────────

func TestHttpxEmitter(t *testing.T) {
	raw := `{"url":"https://api.example.com","status_code":200,"title":"API Docs","webserver":"nginx","content_type":"text/html","tech":["nginx","jQuery"],"a":["10.0.0.1"],"header":{"server":"nginx","x-custom":"abc"}}
{"url":"https://www.example.com","status_code":301,"a":["10.0.0.2"],"header":{"server":"apache"}}`

	em := &HttpxEmitter{}
	result, err := em.Emit([]byte(raw), testCtx)
	if err != nil {
		t.Fatal(err)
	}

	urls := countNodesByLabel(result, LabelURL)
	if urls < 2 {
		t.Errorf("httpx URLs = %d, want >= 2", urls)
	}

	subs := countNodesByLabel(result, LabelSubdomain)
	if subs < 2 {
		t.Errorf("httpx subdomains = %d, want >= 2", subs)
	}

	hosts := countNodesByLabel(result, LabelHost)
	if hosts < 2 {
		t.Errorf("httpx hosts = %d, want >= 2", hosts)
	}

	// Check resolved IP rels.
	resolvesTo := countRelsByType(result, RelResolvesTo)
	if resolvesTo < 2 {
		t.Errorf("httpx RESOLVES_TO = %d, want >= 2", resolvesTo)
	}

	// Check URL node properties.
	for _, n := range result.Nodes {
		if n.Label == LabelURL && n.KeyValue == "https://api.example.com" {
			if n.Properties["title"] != "API Docs" {
				t.Error("httpx: missing title on URL node")
			}
			if n.Properties["webserver"] != "nginx" {
				t.Error("httpx: missing webserver on URL node")
			}
			if n.Properties["detected_tech"] != "nginx,jQuery" {
				t.Errorf("httpx: detected_tech = %v", n.Properties["detected_tech"])
			}
		}
	}
}

// ── Nuclei emitter ────────────────────────────────────────────────────────

func TestNucleiEmitter(t *testing.T) {
	raw := `{"template-id":"cve-2024-1234","matched-at":"https://api.example.com/login","info":{"name":"SQL Injection","severity":"high","description":"SQLi in login","tags":["sqli","cve"]},"ip":"10.0.0.1"}
{"template-id":"tech-detect","matched-at":"https://www.example.com","info":{"name":"WordPress","severity":"info"},"extracted-results":["https://hidden.example.com/wp-admin"]}`

	em := &NucleiEmitter{}
	result, err := em.Emit([]byte(raw), testCtx)
	if err != nil {
		t.Fatal(err)
	}

	findings := countNodesByLabel(result, LabelFinding)
	if findings != 2 {
		t.Errorf("nuclei findings = %d, want 2", findings)
	}

	// Check HAS_FINDING rels.
	hasFinding := countRelsByType(result, RelHasFinding)
	if hasFinding < 2 {
		t.Errorf("nuclei HAS_FINDING = %d, want >= 2", hasFinding)
	}

	// Check cyclical trigger from extracted-results.
	found := false
	for _, ct := range result.CyclicalTriggers {
		if ct.Trigger == "redirect_or_ssrf_reveals_host" {
			found = true
			if len(ct.Assets) == 0 || ct.Assets[0] != "hidden.example.com" {
				t.Errorf("nuclei cycle assets = %v", ct.Assets)
			}
		}
	}
	if !found {
		t.Error("nuclei: expected redirect_or_ssrf_reveals_host cyclical trigger")
	}
}

// ── Trufflehog emitter ────────────────────────────────────────────────────

func TestTrufflehogEmitter(t *testing.T) {
	raw := `{"DetectorName":"AWS","Raw":"AKIAIOSFODNN7EXAMPLE","Verified":"true","SourceMetadata":{"Data":{"Git":{"repository":"https://github.com/org/repo","file":"config.py"}}}}
{"DetectorName":"Generic","Raw":"password123","Verified":"false"}`

	em := &TrufflehogEmitter{}
	result, err := em.Emit([]byte(raw), testCtx)
	if err != nil {
		t.Fatal(err)
	}

	findings := countNodesByLabel(result, LabelFinding)
	if findings != 2 {
		t.Errorf("trufflehog findings = %d, want 2", findings)
	}

	// Check severity: verified=true → critical, verified=false → high.
	for _, n := range result.Nodes {
		if n.Label == LabelFinding {
			if v, ok := n.Properties["verified"].(bool); ok && v {
				if n.Properties["severity"] != "critical" {
					t.Errorf("verified secret should be critical, got %v", n.Properties["severity"])
				}
			}
		}
	}
}

// ── Katana emitter ────────────────────────────────────────────────────────

func TestKatanaEmitter(t *testing.T) {
	raw := `{"request":{"endpoint":"https://api.example.com/users","method":"GET","tag":"a","source":"https://example.com"}}
{"endpoint":"https://external.other.com/api"}
{"request":{"endpoint":"https://www.example.com/js/app.js"}}`

	em := &KatanaEmitter{}
	result, err := em.Emit([]byte(raw), testCtx)
	if err != nil {
		t.Fatal(err)
	}

	urls := countNodesByLabel(result, LabelURL)
	if urls != 3 {
		t.Errorf("katana URLs = %d, want 3", urls)
	}

	// Check cyclical trigger for external host.
	if len(result.CyclicalTriggers) == 0 {
		t.Fatal("katana: expected cyclical trigger for JS-referenced hosts")
	}
	ct := result.CyclicalTriggers[0]
	if ct.Trigger != "new_host_in_js_or_links" {
		t.Errorf("katana trigger = %q, want new_host_in_js_or_links", ct.Trigger)
	}
	// Should include all unique hosts: api.example.com, external.other.com, www.example.com
	if len(ct.Assets) < 2 {
		t.Errorf("katana cycle assets = %d, want >= 2", len(ct.Assets))
	}
}

// ── Waybackurls emitter ───────────────────────────────────────────────────

func TestWaybackurlsEmitter(t *testing.T) {
	raw := `https://api.example.com/old-page
https://www.example.com/app.js
not-a-url-line
https://example.com/assets/style.css`

	em := &WaybackurlsEmitter{}
	result, err := em.Emit([]byte(raw), testCtx)
	if err != nil {
		t.Fatal(err)
	}

	urls := countNodesByLabel(result, LabelURL)
	if urls != 3 {
		t.Errorf("waybackurls URLs = %d, want 3", urls)
	}

	// Check is_script property on .js URL.
	for _, n := range result.Nodes {
		if n.Label == LabelURL && strings.HasSuffix(n.KeyValue, ".js") {
			if n.Properties["is_script"] != true {
				t.Error("waybackurls: .js URL missing is_script property")
			}
		}
	}
}

// ── Ffuf emitter ──────────────────────────────────────────────────────────

func TestFfufEmitter(t *testing.T) {
	raw := `{"results":[{"url":"https://api.example.com/admin","status":200,"length":1234,"words":50},{"url":"https://api.example.com/config","status":403,"length":100,"words":5,"redirectlocation":"https://api.example.com/login"}]}`

	em := &FfufEmitter{}
	result, err := em.Emit([]byte(raw), testCtx)
	if err != nil {
		t.Fatal(err)
	}

	urls := countNodesByLabel(result, LabelURL)
	if urls < 2 {
		t.Errorf("ffuf URLs = %d, want >= 2", urls)
	}

	// Check redirect relationship.
	redirects := countRelsByType(result, RelRedirectTo)
	if redirects != 1 {
		t.Errorf("ffuf REDIRECT_TO = %d, want 1", redirects)
	}

	// Check properties.
	for _, n := range result.Nodes {
		if n.Label == LabelURL && n.KeyValue == "https://api.example.com/admin" {
			if n.Properties["status_code"] != 200 {
				t.Errorf("ffuf admin status = %v", n.Properties["status_code"])
			}
		}
	}
}

func TestFfufEmitter_NoResults(t *testing.T) {
	raw := `{"commandline":"ffuf -u ...","results":[]}`
	em := &FfufEmitter{}
	result, _ := em.Emit([]byte(raw), testCtx)
	if !result.IsEmpty() {
		t.Error("ffuf with empty results should produce empty result")
	}
}

// ── Tlsx emitter ──────────────────────────────────────────────────────────

func TestTlsxEmitter(t *testing.T) {
	raw := `{"host":"10.0.0.1:443","fingerprint_hash":{"sha256":"abc123"},"subject_cn":"api.example.com","issuer_cn":"Let's Encrypt","subject_an":["*.example.com","admin.example.com","10.0.0.5"],"not_before":"2024-01-01","not_after":"2025-01-01","tls_version":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"}`

	em := &TlsxEmitter{}
	result, err := em.Emit([]byte(raw), testCtx)
	if err != nil {
		t.Fatal(err)
	}

	certs := countNodesByLabel(result, LabelCertificate)
	if certs != 1 {
		t.Errorf("tlsx certificates = %d, want 1", certs)
	}

	// SAN → Subdomain nodes.
	subs := countNodesByLabel(result, LabelSubdomain)
	if subs < 1 { // *.example.com → example.com, admin.example.com
		t.Errorf("tlsx subdomains = %d, want >= 1", subs)
	}

	// SAN_REVEALED rels.
	sanRevealed := countRelsByType(result, RelSANRevealed)
	if sanRevealed < 1 {
		t.Errorf("tlsx SAN_REVEALED = %d, want >= 1", sanRevealed)
	}

	// Cyclical triggers: hostname SANs → subdomain, IP SAN → ip_host.
	var sanHostname, sanIP bool
	for _, ct := range result.CyclicalTriggers {
		if ct.Trigger == "new_san_hostname" {
			sanHostname = true
		}
		if ct.Trigger == "san_contains_ip" {
			sanIP = true
			if len(ct.Assets) != 1 || ct.Assets[0] != "10.0.0.5" {
				t.Errorf("san_contains_ip assets = %v", ct.Assets)
			}
		}
	}
	if !sanHostname {
		t.Error("tlsx: expected new_san_hostname cyclical trigger")
	}
	if !sanIP {
		t.Error("tlsx: expected san_contains_ip cyclical trigger")
	}

	// Host → PRESENTS → Certificate.
	presents := countRelsByType(result, RelPresents)
	if presents != 1 {
		t.Errorf("tlsx PRESENTS = %d, want 1", presents)
	}
}

// ── Gowitness emitter ─────────────────────────────────────────────────────

func TestGowitnessEmitter(t *testing.T) {
	raw := `{"url":"https://api.example.com","response_code":200,"title":"API","filename":"screenshot_1.png"}
{"final_url":"https://www.example.com","response_code":301,"title":"Redirect"}`

	em := &GowitnessEmitter{}
	result, err := em.Emit([]byte(raw), testCtx)
	if err != nil {
		t.Fatal(err)
	}

	urls := countNodesByLabel(result, LabelURL)
	if urls != 2 {
		t.Errorf("gowitness URLs = %d, want 2", urls)
	}

	// Check screenshot_path property.
	for _, n := range result.Nodes {
		if n.Label == LabelURL && n.KeyValue == "https://api.example.com" {
			if n.Properties["screenshot_path"] != "screenshot_1.png" {
				t.Error("gowitness: missing screenshot_path")
			}
		}
	}
}

// ── Arjun emitter ─────────────────────────────────────────────────────────

func TestArjunEmitter(t *testing.T) {
	raw := `{"https://api.example.com/search":["q","page","limit"],"https://api.example.com/users":{"params":["id","name"]}}`

	em := &ArjunEmitter{}
	result, err := em.Emit([]byte(raw), testCtx)
	if err != nil {
		t.Fatal(err)
	}

	urls := countNodesByLabel(result, LabelURL)
	if urls != 2 {
		t.Errorf("arjun URLs = %d, want 2", urls)
	}

	params := countNodesByLabel(result, LabelParameter)
	if params != 5 { // q, page, limit, id, name
		t.Errorf("arjun parameters = %d, want 5", params)
	}

	hasParam := countRelsByType(result, RelHasParameter)
	if hasParam != 5 {
		t.Errorf("arjun HAS_PARAMETER = %d, want 5", hasParam)
	}
}

// ── computeUniqueHeaders tests ────────────────────────────────────────────

func TestComputeUniqueHeaders_MultipleURLsSameHost(t *testing.T) {
	urls := []urlData{
		{URL: "https://example.com/a", Host: "example.com", Headers: map[string]string{"server": "nginx", "x-custom": "abc"}},
		{URL: "https://example.com/b", Host: "example.com", Headers: map[string]string{"server": "nginx", "x-custom": "def"}},
		{URL: "https://example.com/c", Host: "example.com", Headers: map[string]string{"server": "nginx", "x-custom": "abc"}},
	}

	results := computeUniqueHeaders(urls)
	if len(results) != 3 {
		t.Fatalf("computeUniqueHeaders results = %d, want 3", len(results))
	}

	// URL /b has x-custom=def which differs from baseline (abc appears 2x).
	for _, r := range results {
		if r.url == "https://example.com/b" {
			if !r.isUnique {
				t.Error("URL /b should be marked unique")
			}
		}
	}
}

func TestComputeUniqueHeaders_SingleURL(t *testing.T) {
	urls := []urlData{
		{URL: "https://example.com/a", Host: "example.com", Headers: map[string]string{"server": "nginx"}},
	}
	results := computeUniqueHeaders(urls)
	if len(results) != 1 {
		t.Fatalf("expected 1 result")
	}
	if results[0].isUnique {
		t.Error("single URL per host should not be marked unique")
	}
}

func TestComputeUniqueHeaders_Empty(t *testing.T) {
	results := computeUniqueHeaders(nil)
	if results != nil {
		t.Error("nil input should return nil")
	}
}

// ── Shared helper path navigation ─────────────────────────────────────────

func TestEmitGetStr(t *testing.T) {
	obj := map[string]interface{}{
		"host": "example.com",
		"info": map[string]interface{}{
			"severity": "high",
		},
		"port": float64(443),
	}
	if got := emitGetStr(obj, ".host"); got != "example.com" {
		t.Errorf("emitGetStr(.host) = %q", got)
	}
	if got := emitGetStr(obj, ".info.severity"); got != "high" {
		t.Errorf("emitGetStr(.info.severity) = %q", got)
	}
	if got := emitGetStr(obj, ".port"); got != "443" {
		t.Errorf("emitGetStr(.port) = %q", got)
	}
	if got := emitGetStr(obj, ".nonexistent"); got != "" {
		t.Errorf("emitGetStr(.nonexistent) = %q", got)
	}
}

func TestEmitGetInt(t *testing.T) {
	obj := map[string]interface{}{
		"port":   float64(443),
		"status": "200",
	}
	if v, ok := emitGetInt(obj, ".port"); !ok || v != 443 {
		t.Errorf("emitGetInt(.port) = %d, %v", v, ok)
	}
	if v, ok := emitGetInt(obj, ".status"); !ok || v != 200 {
		t.Errorf("emitGetInt(.status) = %d, %v", v, ok)
	}
	if _, ok := emitGetInt(obj, ".missing"); ok {
		t.Error("emitGetInt(.missing) should return false")
	}
}

func TestEmitGetStrSlice(t *testing.T) {
	obj := map[string]interface{}{
		"a":   []interface{}{"10.0.0.1", "10.0.0.2"},
		"bad": "not-a-slice",
	}
	got := emitGetStrSlice(obj, ".a")
	if len(got) != 2 {
		t.Errorf("emitGetStrSlice = %v", got)
	}
	if got := emitGetStrSlice(obj, ".bad"); got != nil {
		t.Errorf("non-slice should return nil, got %v", got)
	}
}

func TestEmitParseJSONL(t *testing.T) {
	raw := []byte(`{"a":"1"}
{"b":"2"}
not json
{"c":"3"}`)
	records := emitParseJSONL(raw)
	if len(records) != 3 {
		t.Errorf("emitParseJSONL = %d records, want 3", len(records))
	}
}

func TestEmitParseJSON_Array(t *testing.T) {
	raw := []byte(`[{"a":"1"},{"b":"2"}]`)
	records := emitParseJSON(raw)
	if len(records) != 2 {
		t.Errorf("emitParseJSON array = %d records, want 2", len(records))
	}
}

func TestEmitParseJSON_Object(t *testing.T) {
	raw := []byte(`{"results":[]}`)
	records := emitParseJSON(raw)
	if len(records) != 1 {
		t.Errorf("emitParseJSON object = %d records, want 1", len(records))
	}
}

func TestEmitLimitValue(t *testing.T) {
	if !emitLimitValue("short") {
		t.Error("short value should pass")
	}
	long := strings.Repeat("x", maxValueLen+1)
	if emitLimitValue(long) {
		t.Error("oversized value should fail")
	}
}

func TestEmitIsIP(t *testing.T) {
	if !emitIsIP("10.0.0.1") {
		t.Error("10.0.0.1 should be IP")
	}
	if !emitIsIP("::1") {
		t.Error("::1 should be IP")
	}
	if emitIsIP("example.com") {
		t.Error("example.com should not be IP")
	}
}

// ── Stage assignment checks ───────────────────────────────────────────────

func TestEmitterStageAssignment(t *testing.T) {
	tests := []struct {
		emitter GraphEmitter
		input   []byte
		stage   string
	}{
		{
			&SubfinderEmitter{},
			[]byte(`{"host":"sub.example.com"}`),
			"subdomain",
		},
		{
			&NaabuEmitter{},
			[]byte(`{"ip":"10.0.0.1","port":80}`),
			"ip_host",
		},
		{
			&NucleiEmitter{},
			[]byte(`{"template-id":"test","matched-at":"https://x.com","info":{"severity":"high"}}`),
			"web_vuln",
		},
		{
			&TrufflehogEmitter{},
			[]byte(`{"DetectorName":"AWS","Raw":"AKIA123","Verified":"false"}`),
			"cloud_supply_chain",
		},
	}

	for _, tt := range tests {
		t.Run(tt.emitter.Name(), func(t *testing.T) {
			result, err := tt.emitter.Emit(tt.input, testCtx)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Nodes) == 0 {
				t.Fatal("no nodes emitted")
			}
			// Find the primary node (not Apex/Host infrastructure).
			for _, n := range result.Nodes {
				if n.Label == LabelApex || n.Label == LabelHost {
					continue
				}
				if n.Stage != tt.stage {
					t.Errorf("%s: node %s stage = %q, want %q", tt.emitter.Name(), n.Label, n.Stage, tt.stage)
				}
				return
			}
		})
	}
}

// ── Test helpers ──────────────────────────────────────────────────────────

func countNodesByLabel(r *EmitResult, label string) int {
	n := 0
	for _, node := range r.Nodes {
		if node.Label == label {
			n++
		}
	}
	return n
}

func countRelsByType(r *EmitResult, relType string) int {
	n := 0
	for _, rel := range r.Rels {
		if rel.Type == relType {
			n++
		}
	}
	return n
}
