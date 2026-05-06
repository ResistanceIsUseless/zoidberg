package assetgraph

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// testStore creates a Store connected to a local Neo4j instance.
// Skips the test if NEO4J_URI is not set or the connection fails.
// Cleans up test data after each test.
func testStore(t *testing.T) *Store {
	t.Helper()

	uri := os.Getenv("NEO4J_URI")
	if uri == "" {
		uri = "bolt://localhost:7687"
	}
	user := os.Getenv("NEO4J_USER")
	if user == "" {
		user = "neo4j"
	}
	pass := os.Getenv("NEO4J_PASSWORD")
	if pass == "" {
		pass = "zoidberg_dev"
	}

	cfg := config.Neo4jConfig{
		URI:      uri,
		Username: user,
		Password: pass,
		Database: "", // default
	}

	s, err := New(cfg)
	if err != nil {
		t.Skipf("Neo4j not available: %v", err)
	}

	// Pre-test wipe: remove any leftovers from prior runs that were
	// killed before t.Cleanup could fire (Ctrl+C, panic, etc.).
	// Scoped to nodes carrying a `test-*` scan_id so non-test data is
	// untouched. Without this, unique-constraint violations from
	// orphaned ASN/etc. nodes break the suite on rerun.
	wipeTestNodes := func(stage string) {
		ctx := context.Background()
		sess := s.session(ctx, neo4j.AccessModeWrite)
		defer sess.Close(ctx)
		if _, err := sess.Run(ctx,
			`MATCH (n) WHERE n.scan_id STARTS WITH 'test-' DETACH DELETE n`,
			nil); err != nil {
			t.Logf("%s wipe failed (non-fatal, may cause downstream errors): %v", stage, err)
		}
	}
	wipeTestNodes("pre-test")

	t.Cleanup(func() {
		wipeTestNodes("post-test")
		s.Close()
	})

	return s
}

func TestUpsertNodeRoundTrip(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	scanID := fmt.Sprintf("test-%d", time.Now().UnixNano())

	// Upsert an apex node.
	err := s.UpsertNode(ctx, NodeUpsert{
		Label:    LabelApex,
		Key:      "name",
		KeyValue: "campuscloud.io",
		Properties: map[string]interface{}{
			"registrar": "namecheap",
		},
		Stage:  "seed",
		ScanID: scanID,
	})
	if err != nil {
		t.Fatalf("UpsertNode Apex: %v", err)
	}

	// Upsert a subdomain under that apex.
	err = s.UpsertNode(ctx, NodeUpsert{
		Label:    LabelSubdomain,
		Key:      "name",
		KeyValue: "exchange-alpha.campuscloud.io",
		Properties: map[string]interface{}{
			"apex": "campuscloud.io",
		},
		Stage:  "subdomain",
		ScanID: scanID,
	})
	if err != nil {
		t.Fatalf("UpsertNode Subdomain: %v", err)
	}

	// Create the relationship.
	err = s.UpsertRelationship(ctx, RelUpsert{
		FromLabel: LabelApex,
		FromKey:   "name",
		FromValue: "campuscloud.io",
		ToLabel:   LabelSubdomain,
		ToKey:     "name",
		ToValue:   "exchange-alpha.campuscloud.io",
		Type:      RelHasSubdomain,
	})
	if err != nil {
		t.Fatalf("UpsertRelationship: %v", err)
	}

	// Verify: query subdomains by apex.
	subs, err := s.GetSubdomainsByApex(ctx, "campuscloud.io", scanID)
	if err != nil {
		t.Fatalf("GetSubdomainsByApex: %v", err)
	}
	if len(subs) != 1 || subs[0] != "exchange-alpha.campuscloud.io" {
		t.Fatalf("expected [exchange-alpha.campuscloud.io], got %v", subs)
	}
}

func TestUpsertNodesBatch(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	scanID := fmt.Sprintf("test-%d", time.Now().UnixNano())

	nodes := []NodeUpsert{
		{Label: LabelSubdomain, Key: "name", KeyValue: "www.example.com", Properties: map[string]interface{}{"apex": "example.com"}, ScanID: scanID},
		{Label: LabelSubdomain, Key: "name", KeyValue: "api.example.com", Properties: map[string]interface{}{"apex": "example.com"}, ScanID: scanID},
		{Label: LabelSubdomain, Key: "name", KeyValue: "mail.example.com", Properties: map[string]interface{}{"apex": "example.com"}, ScanID: scanID},
	}

	err := s.UpsertNodes(ctx, nodes)
	if err != nil {
		t.Fatalf("UpsertNodes: %v", err)
	}

	// Upsert the apex and relationships for querying.
	s.UpsertNode(ctx, NodeUpsert{Label: LabelApex, Key: "name", KeyValue: "example.com", ScanID: scanID})
	for _, n := range nodes {
		s.UpsertRelationship(ctx, RelUpsert{
			FromLabel: LabelApex, FromKey: "name", FromValue: "example.com",
			ToLabel: LabelSubdomain, ToKey: "name", ToValue: n.KeyValue,
			Type: RelHasSubdomain,
		})
	}

	subs, err := s.GetSubdomainsByApex(ctx, "example.com", scanID)
	if err != nil {
		t.Fatalf("GetSubdomainsByApex: %v", err)
	}
	if len(subs) != 3 {
		t.Fatalf("expected 3 subdomains, got %d: %v", len(subs), subs)
	}
}

func TestHostSubtreeQuery(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	scanID := fmt.Sprintf("test-%d", time.Now().UnixNano())

	// Build a realistic host subtree: apex -> subdomain -> host -> port -> service -> URL
	nodes := []NodeUpsert{
		{Label: LabelApex, Key: "name", KeyValue: "campuscloud.io", ScanID: scanID},
		{Label: LabelSubdomain, Key: "name", KeyValue: "exchange-alpha.campuscloud.io",
			Properties: map[string]interface{}{"apex": "campuscloud.io"}, ScanID: scanID},
		{Label: LabelHost, Key: "ip", KeyValue: "203.0.113.45",
			Properties: map[string]interface{}{"os_fingerprint": "Windows Server 2019"}, ScanID: scanID},
		{Label: LabelPort, Key: "id", KeyValue: "203.0.113.45:443:tcp",
			Properties: map[string]interface{}{"host_ip": "203.0.113.45", "number": int64(443), "proto": "tcp"}, ScanID: scanID},
		{Label: LabelService, Key: "id", KeyValue: "203.0.113.45:443:https",
			Properties: map[string]interface{}{"name": "https", "product": "nginx", "version": "1.24.0"}, ScanID: scanID},
		{Label: LabelURL, Key: "full", KeyValue: "https://exchange-alpha.campuscloud.io/owa/auth/logon.aspx",
			Properties: map[string]interface{}{
				"path": "/owa/auth/logon.aspx", "status_code": int64(200),
				"title": "Outlook Web App sign-in", "port": int64(443),
				"host": "exchange-alpha.campuscloud.io",
			}, ScanID: scanID},
		{Label: LabelASN, Key: "number", KeyValue: "64500",
			Properties: map[string]interface{}{"org": "CAMPUSCLOUD-NET"}, ScanID: scanID},
	}
	if err := s.UpsertNodes(ctx, nodes); err != nil {
		t.Fatalf("UpsertNodes: %v", err)
	}

	// Create relationships.
	rels := []RelUpsert{
		{FromLabel: LabelApex, FromKey: "name", FromValue: "campuscloud.io",
			ToLabel: LabelSubdomain, ToKey: "name", ToValue: "exchange-alpha.campuscloud.io",
			Type: RelHasSubdomain},
		{FromLabel: LabelSubdomain, FromKey: "name", FromValue: "exchange-alpha.campuscloud.io",
			ToLabel: LabelHost, ToKey: "ip", ToValue: "203.0.113.45",
			Type: RelResolvesTo},
		{FromLabel: LabelHost, FromKey: "ip", FromValue: "203.0.113.45",
			ToLabel: LabelPort, ToKey: "id", ToValue: "203.0.113.45:443:tcp",
			Type: RelExposes},
		{FromLabel: LabelPort, FromKey: "id", FromValue: "203.0.113.45:443:tcp",
			ToLabel: LabelService, ToKey: "id", ToValue: "203.0.113.45:443:https",
			Type: RelRuns},
		{FromLabel: LabelService, FromKey: "id", FromValue: "203.0.113.45:443:https",
			ToLabel: LabelURL, ToKey: "full", ToValue: "https://exchange-alpha.campuscloud.io/owa/auth/logon.aspx",
			Type: RelServes},
		{FromLabel: LabelHost, FromKey: "ip", FromValue: "203.0.113.45",
			ToLabel: LabelASN, ToKey: "number", ToValue: "64500",
			Type: RelInASN},
	}
	if err := s.UpsertRelationships(ctx, rels); err != nil {
		t.Fatalf("UpsertRelationships: %v", err)
	}

	// Attach a finding.
	err := s.AttachFinding(ctx, LabelHost, "ip", "203.0.113.45", FindingInfo{
		ID:         "F-007",
		Severity:   "medium",
		Title:      "Exchange OWA exposes version banner",
		AttachedTo: "203.0.113.45",
		Validated:  true,
		ScanID:     scanID,
	})
	if err != nil {
		t.Fatalf("AttachFinding: %v", err)
	}

	// THE MONEY QUERY: Get the full host subtree.
	ht, err := s.GetHostSubtree(ctx, "exchange-alpha.campuscloud.io")
	if err != nil {
		t.Fatalf("GetHostSubtree: %v", err)
	}

	// Verify the subtree.
	if ht.Subdomain != "exchange-alpha.campuscloud.io" {
		t.Errorf("subdomain = %q, want exchange-alpha.campuscloud.io", ht.Subdomain)
	}
	if ht.IP != "203.0.113.45" {
		t.Errorf("ip = %q, want 203.0.113.45", ht.IP)
	}
	if ht.ASNNumber != 64500 {
		t.Errorf("asn_number = %d, want 64500", ht.ASNNumber)
	}
	if ht.ASNOrg != "CAMPUSCLOUD-NET" {
		t.Errorf("asn_org = %q, want CAMPUSCLOUD-NET", ht.ASNOrg)
	}
	if len(ht.Ports) != 1 {
		t.Fatalf("expected 1 port, got %d", len(ht.Ports))
	}
	if ht.Ports[0].Number != 443 {
		t.Errorf("port number = %d, want 443", ht.Ports[0].Number)
	}
	if ht.Ports[0].Product != "nginx" {
		t.Errorf("port product = %q, want nginx", ht.Ports[0].Product)
	}
	if len(ht.URLs) != 1 {
		t.Fatalf("expected 1 URL, got %d", len(ht.URLs))
	}
	if ht.URLs[0].Path != "/owa/auth/logon.aspx" {
		t.Errorf("url path = %q, want /owa/auth/logon.aspx", ht.URLs[0].Path)
	}
	if ht.URLs[0].StatusCode != 200 {
		t.Errorf("url status = %d, want 200", ht.URLs[0].StatusCode)
	}
	if len(ht.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(ht.Findings))
	}
	if ht.Findings[0].ID != "F-007" {
		t.Errorf("finding id = %q, want F-007", ht.Findings[0].ID)
	}
	if ht.Findings[0].Severity != "medium" {
		t.Errorf("finding severity = %q, want medium", ht.Findings[0].Severity)
	}
}

func TestAttachFinding(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	scanID := fmt.Sprintf("test-%d", time.Now().UnixNano())

	// Create a host.
	s.UpsertNode(ctx, NodeUpsert{
		Label: LabelHost, Key: "ip", KeyValue: "10.0.0.1", ScanID: scanID,
	})

	// Attach two findings.
	s.AttachFinding(ctx, LabelHost, "ip", "10.0.0.1", FindingInfo{
		ID: "F-001", Severity: "high", Title: "RCE via deserialization",
		ScanID: scanID,
	})
	s.AttachFinding(ctx, LabelHost, "ip", "10.0.0.1", FindingInfo{
		ID: "F-002", Severity: "low", Title: "Missing HSTS header",
		ScanID: scanID,
	})

	// Query validated findings.
	findings, err := s.GetValidatedFindings(ctx, scanID)
	if err != nil {
		t.Fatalf("GetValidatedFindings: %v", err)
	}
	// Neither finding is validated, so should be empty.
	if len(findings) != 0 {
		t.Errorf("expected 0 validated findings, got %d", len(findings))
	}

	// Now attach a validated finding.
	s.AttachFinding(ctx, LabelHost, "ip", "10.0.0.1", FindingInfo{
		ID: "F-003", Severity: "critical", Title: "Default admin creds",
		Validated: true,
		ScanID:    scanID,
	})

	findings, err = s.GetValidatedFindings(ctx, scanID)
	if err != nil {
		t.Fatalf("GetValidatedFindings: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 validated finding, got %d", len(findings))
	}
	if findings[0].ID != "F-003" {
		t.Errorf("finding id = %q, want F-003", findings[0].ID)
	}
}

func TestCyclicalEdges(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	scanID := fmt.Sprintf("test-%d", time.Now().UnixNano())

	// Create a certificate with SANs.
	s.UpsertNode(ctx, NodeUpsert{
		Label: LabelCertificate, Key: "sha256", KeyValue: "abc123",
		Properties: map[string]interface{}{
			"cn":   "*.campuscloud.io",
			"sans": []interface{}{"vpn.campuscloud.io", "staging.campuscloud.io"},
		},
		ScanID: scanID,
	})

	// Create subdomain nodes discovered from SANs.
	s.UpsertNode(ctx, NodeUpsert{
		Label: LabelSubdomain, Key: "name", KeyValue: "vpn.campuscloud.io",
		ScanID: scanID,
	})
	s.UpsertNode(ctx, NodeUpsert{
		Label: LabelSubdomain, Key: "name", KeyValue: "staging.campuscloud.io",
		ScanID: scanID,
	})

	// Create SAN_REVEALED cyclical edges.
	s.UpsertRelationship(ctx, RelUpsert{
		FromLabel: LabelCertificate, FromKey: "sha256", FromValue: "abc123",
		ToLabel: LabelSubdomain, ToKey: "name", ToValue: "vpn.campuscloud.io",
		Type: RelSANRevealed,
	})
	s.UpsertRelationship(ctx, RelUpsert{
		FromLabel: LabelCertificate, FromKey: "sha256", FromValue: "abc123",
		ToLabel: LabelSubdomain, ToKey: "name", ToValue: "staging.campuscloud.io",
		Type: RelSANRevealed,
	})

	// Verify: CertsWithUnprocessedSANs should NOT return this cert now.
	unprocessed, err := s.CertsWithUnprocessedSANs(ctx)
	if err != nil {
		t.Fatalf("CertsWithUnprocessedSANs: %v", err)
	}
	for _, sha := range unprocessed {
		if sha == "abc123" {
			t.Errorf("cert abc123 should not appear in unprocessed SANs (has SAN_REVEALED edges)")
		}
	}
}

func TestStageCoverage(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	scanID := fmt.Sprintf("test-%d", time.Now().UnixNano())

	// Create two hosts.
	s.UpsertNode(ctx, NodeUpsert{
		Label: LabelHost, Key: "ip", KeyValue: "10.0.0.1", ScanID: scanID,
	})
	s.UpsertNode(ctx, NodeUpsert{
		Label: LabelHost, Key: "ip", KeyValue: "10.0.0.2", ScanID: scanID,
	})

	// Mark one host as having completed ip_host stage.
	err := s.MarkStageComplete(ctx, LabelHost, "ip", "10.0.0.1", "ip_host")
	if err != nil {
		t.Fatalf("MarkStageComplete: %v", err)
	}

	// Check hosts without stage.
	ips, err := s.HostsWithoutStage(ctx, "ip_host", scanID)
	if err != nil {
		t.Fatalf("HostsWithoutStage: %v", err)
	}
	if len(ips) != 1 || ips[0] != "10.0.0.2" {
		t.Errorf("expected [10.0.0.2], got %v", ips)
	}

	// Mark both complete.
	s.MarkStageComplete(ctx, LabelHost, "ip", "10.0.0.2", "ip_host")

	ips, err = s.HostsWithoutStage(ctx, "ip_host", scanID)
	if err != nil {
		t.Fatalf("HostsWithoutStage: %v", err)
	}
	if len(ips) != 0 {
		t.Errorf("expected 0 hosts without stage, got %d: %v", len(ips), ips)
	}
}

func TestSubdomainsWithoutResolution(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	scanID := fmt.Sprintf("test-%d", time.Now().UnixNano())

	// Create subdomains — one resolved, one not.
	s.UpsertNode(ctx, NodeUpsert{
		Label: LabelSubdomain, Key: "name", KeyValue: "resolved.example.com", ScanID: scanID,
	})
	s.UpsertNode(ctx, NodeUpsert{
		Label: LabelSubdomain, Key: "name", KeyValue: "unresolved.example.com", ScanID: scanID,
	})
	s.UpsertNode(ctx, NodeUpsert{
		Label: LabelHost, Key: "ip", KeyValue: "1.2.3.4", ScanID: scanID,
	})
	s.UpsertRelationship(ctx, RelUpsert{
		FromLabel: LabelSubdomain, FromKey: "name", FromValue: "resolved.example.com",
		ToLabel: LabelHost, ToKey: "ip", ToValue: "1.2.3.4",
		Type: RelResolvesTo,
	})

	unresolved, err := s.SubdomainsWithoutResolution(ctx)
	if err != nil {
		t.Fatalf("SubdomainsWithoutResolution: %v", err)
	}

	found := false
	for _, name := range unresolved {
		if name == "unresolved.example.com" {
			found = true
		}
		if name == "resolved.example.com" {
			t.Errorf("resolved.example.com should NOT appear in unresolved list")
		}
	}
	if !found {
		t.Errorf("unresolved.example.com not found in unresolved list: %v", unresolved)
	}
}

func TestUpsertIdempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	scanID := fmt.Sprintf("test-%d", time.Now().UnixNano())

	// Upsert the same node twice — should not create duplicates.
	for i := 0; i < 3; i++ {
		err := s.UpsertNode(ctx, NodeUpsert{
			Label:    LabelHost,
			Key:      "ip",
			KeyValue: "192.168.1.1",
			Properties: map[string]interface{}{
				"iteration": i,
			},
			ScanID: scanID,
		})
		if err != nil {
			t.Fatalf("UpsertNode iteration %d: %v", i, err)
		}
	}

	// Verify only one Host node with this IP.
	sess := s.session(ctx, 0) // read
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, `
		MATCH (h:Host {ip: '192.168.1.1'})
		RETURN count(h) AS cnt, h.iteration AS iter
	`, nil)
	if err != nil {
		t.Fatalf("count query: %v", err)
	}
	if result.Next(ctx) {
		cnt, _ := result.Record().Get("cnt")
		if c, ok := cnt.(int64); ok && c != 1 {
			t.Errorf("expected 1 host node, got %d", c)
		}
		iter, _ := result.Record().Get("iter")
		if i, ok := iter.(int64); ok && i != 2 {
			t.Errorf("expected iteration=2 (last write), got %d", i)
		}
	}
}
