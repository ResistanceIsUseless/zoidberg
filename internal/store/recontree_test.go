package store

import (
	"strings"
	"testing"
)

// --- Recon Tree CRUD ---

func TestUpsertReconNode_InsertAndDedup(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	// Insert a new node.
	id1, err := s.UpsertReconNode(sid, "ip", "10.0.0.1", nil, "nmap", "{}")
	if err != nil {
		t.Fatalf("UpsertReconNode: %v", err)
	}
	if id1 == 0 {
		t.Fatal("expected non-zero ID")
	}

	// Inserting the same node returns the existing ID.
	id2, err := s.UpsertReconNode(sid, "ip", "10.0.0.1", nil, "nmap", "{}")
	if err != nil {
		t.Fatalf("UpsertReconNode (dup): %v", err)
	}
	if id1 != id2 {
		t.Errorf("expected same ID %d, got %d", id1, id2)
	}
}

func TestUpsertReconNode_WithParent(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	ipID, err := s.UpsertReconNode(sid, "ip", "10.0.0.1", nil, "nmap", "{}")
	if err != nil {
		t.Fatalf("UpsertReconNode (ip): %v", err)
	}

	portID, err := s.UpsertReconNode(sid, "port", "80/tcp", &ipID, "nmap", "{}")
	if err != nil {
		t.Fatalf("UpsertReconNode (port): %v", err)
	}

	// Verify parent-child relationship.
	children, err := s.GetChildNodes(ipID)
	if err != nil {
		t.Fatalf("GetChildNodes: %v", err)
	}
	if len(children) != 1 {
		t.Fatalf("expected 1 child, got %d", len(children))
	}
	if children[0].ID != portID {
		t.Errorf("child ID = %d, want %d", children[0].ID, portID)
	}
	if children[0].Value != "80/tcp" {
		t.Errorf("child value = %q, want %q", children[0].Value, "80/tcp")
	}
}

func TestMarkNodeExpanded(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	id, _ := s.UpsertReconNode(sid, "ip", "10.0.0.1", nil, "nmap", "{}")

	// Initially not expanded.
	node, err := s.GetReconNode(id)
	if err != nil {
		t.Fatalf("GetReconNode: %v", err)
	}
	if node.Expanded {
		t.Error("expected node to be unexpanded initially")
	}

	// Mark expanded.
	if err := s.MarkNodeExpanded(id, "nmap"); err != nil {
		t.Fatalf("MarkNodeExpanded: %v", err)
	}

	node, _ = s.GetReconNode(id)
	if !node.Expanded {
		t.Error("expected node to be expanded after MarkNodeExpanded")
	}
	if node.ExpandedBy != "nmap" {
		t.Errorf("ExpandedBy = %q, want %q", node.ExpandedBy, "nmap")
	}
}

func TestMarkNodeExpandedByValue(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	id, _ := s.UpsertReconNode(sid, "ip", "10.0.0.1", nil, "nmap", "{}")

	if err := s.MarkNodeExpandedByValue(sid, "ip", "10.0.0.1", "nmap"); err != nil {
		t.Fatalf("MarkNodeExpandedByValue: %v", err)
	}

	node, _ := s.GetReconNode(id)
	if !node.Expanded {
		t.Error("expected node to be expanded")
	}
}

func TestFindReconNode(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	s.UpsertReconNode(sid, "ip", "10.0.0.1", nil, "nmap", "{}")

	node, err := s.FindReconNode(sid, "ip", "10.0.0.1", nil)
	if err != nil {
		t.Fatalf("FindReconNode: %v", err)
	}
	if node.Value != "10.0.0.1" {
		t.Errorf("Value = %q, want %q", node.Value, "10.0.0.1")
	}
}

func TestGetRootNodes(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	s.UpsertReconNode(sid, "ip", "10.0.0.1", nil, "nmap", "{}")
	s.UpsertReconNode(sid, "domain", "example.com", nil, "subfinder", "{}")

	ipID, _ := s.FindReconNode(sid, "ip", "10.0.0.1", nil)
	s.UpsertReconNode(sid, "port", "80/tcp", &ipID.ID, "nmap", "{}") // child, not root

	roots, err := s.GetRootNodes(sid)
	if err != nil {
		t.Fatalf("GetRootNodes: %v", err)
	}
	if len(roots) != 2 {
		t.Fatalf("expected 2 root nodes, got %d", len(roots))
	}
}

// --- Tree queries ---

func TestGetReconTree(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	// Build: ip → port → service
	ipID, _ := s.UpsertReconNode(sid, "ip", "10.0.0.1", nil, "nmap", "{}")
	portID, _ := s.UpsertReconNode(sid, "port", "80/tcp", &ipID, "nmap", "{}")
	s.UpsertReconNode(sid, "service", "http", &portID, "nmap", `{"name":"http"}`)

	tree, err := s.GetReconTree(sid)
	if err != nil {
		t.Fatalf("GetReconTree: %v", err)
	}
	if len(tree) != 1 {
		t.Fatalf("expected 1 root, got %d", len(tree))
	}
	root := tree[0]
	if root.NodeType != "ip" || root.Value != "10.0.0.1" {
		t.Errorf("root = %s:%s, want ip:10.0.0.1", root.NodeType, root.Value)
	}
	if len(root.Children) != 1 {
		t.Fatalf("expected 1 child of root, got %d", len(root.Children))
	}
	port := root.Children[0]
	if port.NodeType != "port" || port.Value != "80/tcp" {
		t.Errorf("port = %s:%s, want port:80/tcp", port.NodeType, port.Value)
	}
	if len(port.Children) != 1 {
		t.Fatalf("expected 1 child of port, got %d", len(port.Children))
	}
	svc := port.Children[0]
	if svc.NodeType != "service" || svc.Value != "http" {
		t.Errorf("service = %s:%s, want service:http", svc.NodeType, svc.Value)
	}
}

func TestGetUnexpandedNodes(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	id1, _ := s.UpsertReconNode(sid, "ip", "10.0.0.1", nil, "nmap", "{}")
	s.UpsertReconNode(sid, "port", "80/tcp", &id1, "nmap", "{}")
	s.UpsertReconNode(sid, "port", "443/tcp", &id1, "nmap", "{}")

	// Mark IP expanded.
	s.MarkNodeExpanded(id1, "nmap")

	// All nodes.
	unexpanded, err := s.GetUnexpandedNodes(sid)
	if err != nil {
		t.Fatalf("GetUnexpandedNodes: %v", err)
	}
	if len(unexpanded) != 2 {
		t.Fatalf("expected 2 unexpanded, got %d", len(unexpanded))
	}

	// Filter by type.
	ports, err := s.GetUnexpandedNodes(sid, "port")
	if err != nil {
		t.Fatalf("GetUnexpandedNodes (port): %v", err)
	}
	if len(ports) != 2 {
		t.Errorf("expected 2 unexpanded ports, got %d", len(ports))
	}

	ips, err := s.GetUnexpandedNodes(sid, "ip")
	if err != nil {
		t.Fatalf("GetUnexpandedNodes (ip): %v", err)
	}
	if len(ips) != 0 {
		t.Errorf("expected 0 unexpanded IPs (it's expanded), got %d", len(ips))
	}
}

func TestGetNodeCounts(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	id1, _ := s.UpsertReconNode(sid, "ip", "10.0.0.1", nil, "nmap", "{}")
	s.UpsertReconNode(sid, "port", "80/tcp", &id1, "nmap", "{}")
	s.MarkNodeExpanded(id1, "nmap")

	total, expanded, unexpanded, err := s.GetNodeCounts(sid)
	if err != nil {
		t.Fatalf("GetNodeCounts: %v", err)
	}
	if total != 2 {
		t.Errorf("total = %d, want 2", total)
	}
	if expanded != 1 {
		t.Errorf("expanded = %d, want 1", expanded)
	}
	if unexpanded != 1 {
		t.Errorf("unexpanded = %d, want 1", unexpanded)
	}
}

func TestGetNodeTypeCounts(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	id1, _ := s.UpsertReconNode(sid, "ip", "10.0.0.1", nil, "nmap", "{}")
	s.UpsertReconNode(sid, "port", "80/tcp", &id1, "nmap", "{}")
	s.UpsertReconNode(sid, "port", "443/tcp", &id1, "nmap", "{}")
	s.MarkNodeExpanded(id1, "nmap")

	counts, err := s.GetNodeTypeCounts(sid)
	if err != nil {
		t.Fatalf("GetNodeTypeCounts: %v", err)
	}
	if len(counts) != 2 {
		t.Fatalf("expected 2 type entries, got %d", len(counts))
	}

	// Find ip counts.
	for _, c := range counts {
		if c.NodeType == "ip" {
			if c.Total != 1 || c.Expanded != 1 || c.Unexpanded != 0 {
				t.Errorf("ip counts: total=%d expanded=%d unexpanded=%d", c.Total, c.Expanded, c.Unexpanded)
			}
		}
		if c.NodeType == "port" {
			if c.Total != 2 || c.Expanded != 0 || c.Unexpanded != 2 {
				t.Errorf("port counts: total=%d expanded=%d unexpanded=%d", c.Total, c.Expanded, c.Unexpanded)
			}
		}
	}
}

// --- Ingestion from findings ---

func TestIngestFindingsToTree_IPAndPorts(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	findings := []Finding{
		{SessionID: sid, EntityType: "ip", Value: "10.0.0.1", SourceTool: "nmap"},
		{SessionID: sid, EntityType: "port", Value: "tcp:80", SourceTool: "nmap"},
		{SessionID: sid, EntityType: "port", Value: "tcp:443", SourceTool: "nmap"},
		{SessionID: sid, EntityType: "service", Value: "80:http", SourceTool: "nmap"},
		{SessionID: sid, EntityType: "service", Value: "443:https", SourceTool: "nmap"},
	}

	if err := s.IngestFindingsToTree(sid, findings, "nmap"); err != nil {
		t.Fatalf("IngestFindingsToTree: %v", err)
	}

	// Verify tree structure.
	tree, _ := s.GetReconTree(sid)
	if len(tree) != 1 {
		t.Fatalf("expected 1 root (ip), got %d", len(tree))
	}
	ip := tree[0]
	if ip.Value != "10.0.0.1" {
		t.Errorf("root value = %q, want %q", ip.Value, "10.0.0.1")
	}
	if len(ip.Children) != 2 {
		t.Fatalf("expected 2 ports under IP, got %d", len(ip.Children))
	}

	// Each port should have a service child.
	for _, port := range ip.Children {
		if len(port.Children) != 1 {
			t.Errorf("port %s: expected 1 service child, got %d", port.Value, len(port.Children))
		}
	}
}

func TestIngestFindingsToTree_DomainAndSubdomain(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	findings := []Finding{
		{SessionID: sid, EntityType: "domain", Value: "example.com", SourceTool: "subfinder"},
		{SessionID: sid, EntityType: "subdomain", Value: "api.example.com", SourceTool: "subfinder"},
		{SessionID: sid, EntityType: "subdomain", Value: "www.example.com", SourceTool: "subfinder"},
	}

	if err := s.IngestFindingsToTree(sid, findings, "subfinder"); err != nil {
		t.Fatalf("IngestFindingsToTree: %v", err)
	}

	tree, _ := s.GetReconTree(sid)
	if len(tree) != 1 {
		t.Fatalf("expected 1 root (domain), got %d", len(tree))
	}
	domain := tree[0]
	if domain.Value != "example.com" {
		t.Errorf("root = %q, want %q", domain.Value, "example.com")
	}
	if len(domain.Children) != 2 {
		t.Errorf("expected 2 subdomains, got %d", len(domain.Children))
	}
}

func TestIngestFindingsToTree_Idempotent(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	findings := []Finding{
		{SessionID: sid, EntityType: "ip", Value: "10.0.0.1", SourceTool: "nmap"},
		{SessionID: sid, EntityType: "port", Value: "tcp:80", SourceTool: "nmap"},
	}

	// Ingest twice — should be idempotent.
	s.IngestFindingsToTree(sid, findings, "nmap")
	s.IngestFindingsToTree(sid, findings, "nmap")

	total, _, _, _ := s.GetNodeCounts(sid)
	if total != 2 {
		t.Errorf("expected 2 nodes after double ingest, got %d", total)
	}
}

// --- Text rendering ---

func TestRenderTreeText(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	// Build tree.
	ipID, _ := s.UpsertReconNode(sid, "ip", "10.0.0.1", nil, "nmap", "{}")
	portID, _ := s.UpsertReconNode(sid, "port", "80/tcp", &ipID, "nmap", "{}")
	s.UpsertReconNode(sid, "service", "http", &portID, "nmap", "{}")
	s.MarkNodeExpanded(ipID, "nmap")

	text, err := s.RenderTreeText(sid, 60)
	if err != nil {
		t.Fatalf("RenderTreeText: %v", err)
	}
	if text == "" {
		t.Fatal("expected non-empty tree text")
	}

	// Expanded IP should have ✓ marker.
	if !strings.Contains(text, "✓ ip: 10.0.0.1") {
		t.Errorf("expected '✓ ip: 10.0.0.1' in output, got:\n%s", text)
	}
	// Unexpanded port should have ○ marker.
	if !strings.Contains(text, "○ port: 80/tcp") {
		t.Errorf("expected '○ port: 80/tcp' in output, got:\n%s", text)
	}
}

func TestRenderTreeText_Empty(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	text, err := s.RenderTreeText(sid, 60)
	if err != nil {
		t.Fatalf("RenderTreeText: %v", err)
	}
	if text != "" {
		t.Errorf("expected empty text for empty tree, got %q", text)
	}
}

func TestRenderTreeText_Truncation(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	// Create many nodes.
	ipID, _ := s.UpsertReconNode(sid, "ip", "10.0.0.1", nil, "nmap", "{}")
	for i := 0; i < 20; i++ {
		s.UpsertReconNode(sid, "port", strings.Replace("PORT/tcp", "PORT", string(rune('0'+i%10)), 1), &ipID, "nmap", "{}")
	}

	text, err := s.RenderTreeText(sid, 5)
	if err != nil {
		t.Fatalf("RenderTreeText: %v", err)
	}
	if !strings.Contains(text, "truncated") {
		t.Errorf("expected truncation marker, got:\n%s", text)
	}
}

// --- Parent expansion ---

func TestIngestFindingsToTree_MarksIPExpandedWhenPortsAdded(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	findings := []Finding{
		{SessionID: sid, EntityType: "ip", Value: "10.0.0.1", SourceTool: "nmap"},
		{SessionID: sid, EntityType: "port", Value: "tcp:80", SourceTool: "nmap"},
		{SessionID: sid, EntityType: "port", Value: "tcp:443", SourceTool: "nmap"},
	}

	if err := s.IngestFindingsToTree(sid, findings, "nmap"); err != nil {
		t.Fatalf("IngestFindingsToTree: %v", err)
	}

	// The IP node should be marked as expanded because ports were attached to it.
	ipNode, err := s.FindReconNode(sid, "ip", "10.0.0.1", nil)
	if err != nil {
		t.Fatalf("FindReconNode (ip): %v", err)
	}
	if !ipNode.Expanded {
		t.Error("expected IP node to be marked expanded when ports are attached")
	}
	if ipNode.ExpandedBy != "nmap" {
		t.Errorf("ExpandedBy = %q, want %q", ipNode.ExpandedBy, "nmap")
	}
}

func TestIngestFindingsToTree_MarksPortExpandedWhenServiceAdded(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	findings := []Finding{
		{SessionID: sid, EntityType: "ip", Value: "10.0.0.1", SourceTool: "nmap"},
		{SessionID: sid, EntityType: "port", Value: "tcp:80", SourceTool: "nmap"},
		{SessionID: sid, EntityType: "service", Value: "80:http", SourceTool: "nmap"},
	}

	if err := s.IngestFindingsToTree(sid, findings, "nmap"); err != nil {
		t.Fatalf("IngestFindingsToTree: %v", err)
	}

	// The port node should be marked expanded because a service was attached to it.
	portNode := s.findNodeByTypePrefix(sid, "port", "80/")
	if portNode == nil {
		t.Fatal("expected port node to exist")
	}
	if !portNode.Expanded {
		t.Error("expected port node to be marked expanded when service is attached")
	}
	if portNode.ExpandedBy != "nmap" {
		t.Errorf("ExpandedBy = %q, want %q", portNode.ExpandedBy, "nmap")
	}
}

func TestIngestFindingsToTree_MarksDomainExpandedWhenSubdomainsAdded(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	findings := []Finding{
		{SessionID: sid, EntityType: "domain", Value: "example.com", SourceTool: "subfinder"},
		{SessionID: sid, EntityType: "subdomain", Value: "api.example.com", SourceTool: "subfinder"},
		{SessionID: sid, EntityType: "subdomain", Value: "www.example.com", SourceTool: "subfinder"},
	}

	if err := s.IngestFindingsToTree(sid, findings, "subfinder"); err != nil {
		t.Fatalf("IngestFindingsToTree: %v", err)
	}

	// The domain node should be marked expanded because subdomains were attached.
	domainNode, err := s.FindReconNode(sid, "domain", "example.com", nil)
	if err != nil {
		t.Fatalf("FindReconNode (domain): %v", err)
	}
	if !domainNode.Expanded {
		t.Error("expected domain node to be marked expanded when subdomains are attached")
	}
	if domainNode.ExpandedBy != "subfinder" {
		t.Errorf("ExpandedBy = %q, want %q", domainNode.ExpandedBy, "subfinder")
	}
}

func TestIngestFindingsToTree_RootOnlyNodesNotExpanded(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	// Ingest only an IP with no children — it should NOT be marked expanded.
	findings := []Finding{
		{SessionID: sid, EntityType: "ip", Value: "10.0.0.1", SourceTool: "nmap"},
	}

	if err := s.IngestFindingsToTree(sid, findings, "nmap"); err != nil {
		t.Fatalf("IngestFindingsToTree: %v", err)
	}

	ipNode, err := s.FindReconNode(sid, "ip", "10.0.0.1", nil)
	if err != nil {
		t.Fatalf("FindReconNode: %v", err)
	}
	if ipNode.Expanded {
		t.Error("expected root-only IP node to NOT be expanded (no children were added)")
	}
}

func TestIngestFindingsToTree_MarksServiceExpandedWhenTechAdded(t *testing.T) {
	s := newTestStore(t)
	sid := createTestSession(t, s)

	findings := []Finding{
		{SessionID: sid, EntityType: "ip", Value: "10.0.0.1", SourceTool: "nmap"},
		{SessionID: sid, EntityType: "port", Value: "tcp:80", SourceTool: "nmap"},
		{SessionID: sid, EntityType: "service", Value: "80:http", SourceTool: "nmap"},
		{SessionID: sid, EntityType: "technology", Value: "http:Apache:2.4.41", SourceTool: "nmap"},
	}

	if err := s.IngestFindingsToTree(sid, findings, "nmap"); err != nil {
		t.Fatalf("IngestFindingsToTree: %v", err)
	}

	// The service "http" should be expanded because technology was attached to it.
	serviceNode := s.findNodeByTypeValue(sid, "service", "http")
	if serviceNode == nil {
		t.Fatal("expected service node to exist")
	}
	if !serviceNode.Expanded {
		t.Error("expected service node to be marked expanded when technology is attached")
	}
}

// --- Helper ---

func createTestSession(t *testing.T, s *Store) string {
	t.Helper()
	id, err := s.CreateSession("10.0.0.1", "recon", "test")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return id
}
