package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"
)

// ── Recon Tree ─────────────────────────────────────────────────────────────
//
// The recon tree is a hierarchical overlay on top of the flat findings table.
// It models the attack surface as a tree of discoverable entities:
//
//   domain → subdomain → ip → port → service
//                                   → url
//                                   → technology
//
// Each node has an "expanded" flag indicating whether tools have been run
// against it to discover child entities. This drives the entity-driven tool
// selection: sub-agents look for unexpanded nodes and probe them.
//
// The tree is populated incrementally as findings come in from tool runs.
// It does NOT replace the flat findings table — both coexist.

// ReconNode represents a single node in the hierarchical recon tree.
type ReconNode struct {
	ID         int64     `json:"id"`
	SessionID  string    `json:"session_id"`
	NodeType   string    `json:"node_type"`   // domain, subdomain, ip, port, service, url, technology
	Value      string    `json:"value"`       // the actual value (e.g., "93.184.216.34", "443/tcp")
	ParentID   *int64    `json:"parent_id"`   // NULL for root nodes
	Expanded   bool      `json:"expanded"`    // true if tools have probed this node
	ExpandedAt *string   `json:"expanded_at"` // when it was probed
	ExpandedBy string    `json:"expanded_by"` // tool that probed it
	Metadata   string    `json:"metadata"`    // JSON blob (product, version, tls, etc.)
	SourceTool string    `json:"source_tool"` // tool that discovered this node
	CreatedAt  time.Time `json:"created_at"`
}

// ReconTreeNode is a node with its children, used for JSON serialization
// of the full tree.
type ReconTreeNode struct {
	ID         int64            `json:"id"`
	NodeType   string           `json:"node_type"`
	Value      string           `json:"value"`
	Expanded   bool             `json:"expanded"`
	ExpandedBy string           `json:"expanded_by,omitempty"`
	Metadata   json.RawMessage  `json:"metadata,omitempty"`
	SourceTool string           `json:"source_tool,omitempty"`
	Children   []*ReconTreeNode `json:"children,omitempty"`
}

// UnexpandedNode is a node that hasn't been probed yet, returned by
// GetUnexpandedNodes for the sub-agent to decide what to investigate next.
type UnexpandedNode struct {
	ID       int64  `json:"id"`
	NodeType string `json:"node_type"`
	Value    string `json:"value"`
	ParentID *int64 `json:"parent_id"`
	// ParentType and ParentValue provide context about where this node sits.
	ParentType  string `json:"parent_type,omitempty"`
	ParentValue string `json:"parent_value,omitempty"`
}

// ---------------------------------------------------------------------------
// CRUD operations
// ---------------------------------------------------------------------------

// UpsertReconNode inserts or updates a recon node. Returns the node ID.
// If a node with the same (session_id, node_type, value, parent_id) exists,
// it returns the existing ID without modifying it.
func (s *Store) UpsertReconNode(sessionID, nodeType, value string, parentID *int64, sourceTool string, metadata string) (int64, error) {
	if metadata == "" {
		metadata = "{}"
	}

	// Coalesce parent_id for the unique constraint.
	var pid int64
	if parentID != nil {
		pid = *parentID
	}

	// Try insert first.
	res, err := s.db.Exec(
		`INSERT OR IGNORE INTO recon_nodes (session_id, node_type, value, parent_id, source_tool, metadata)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		sessionID, nodeType, value, parentID, sourceTool, metadata,
	)
	if err != nil {
		return 0, fmt.Errorf("insert recon node: %w", err)
	}

	// Check if inserted.
	n, _ := res.RowsAffected()
	if n > 0 {
		id, _ := res.LastInsertId()
		return id, nil
	}

	// Already exists — fetch the ID.
	var id int64
	err = s.db.QueryRow(
		`SELECT id FROM recon_nodes
		 WHERE session_id = ? AND node_type = ? AND value = ? AND COALESCE(parent_id, 0) = ?`,
		sessionID, nodeType, value, pid,
	).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("fetch existing recon node: %w", err)
	}
	return id, nil
}

// MarkNodeExpanded marks a recon node as expanded (probed by a tool).
func (s *Store) MarkNodeExpanded(nodeID int64, expandedBy string) error {
	_, err := s.db.Exec(
		`UPDATE recon_nodes SET expanded = 1, expanded_at = CURRENT_TIMESTAMP, expanded_by = ?
		 WHERE id = ?`,
		expandedBy, nodeID,
	)
	return err
}

// MarkNodeExpandedByValue marks a recon node as expanded by matching on value.
// Useful when the caller doesn't have the node ID but knows the session+type+value.
func (s *Store) MarkNodeExpandedByValue(sessionID, nodeType, value, expandedBy string) error {
	_, err := s.db.Exec(
		`UPDATE recon_nodes SET expanded = 1, expanded_at = CURRENT_TIMESTAMP, expanded_by = ?
		 WHERE session_id = ? AND node_type = ? AND value = ?`,
		expandedBy, sessionID, nodeType, value,
	)
	return err
}

// GetReconNode retrieves a single recon node by ID.
func (s *Store) GetReconNode(nodeID int64) (*ReconNode, error) {
	row := s.db.QueryRow(
		`SELECT id, session_id, node_type, value, parent_id, expanded, expanded_at,
		        expanded_by, metadata, source_tool, created_at
		 FROM recon_nodes WHERE id = ?`, nodeID,
	)
	return scanReconNode(row)
}

// FindReconNode looks up a node by session, type, value, and optional parent.
func (s *Store) FindReconNode(sessionID, nodeType, value string, parentID *int64) (*ReconNode, error) {
	var pid int64
	if parentID != nil {
		pid = *parentID
	}
	row := s.db.QueryRow(
		`SELECT id, session_id, node_type, value, parent_id, expanded, expanded_at,
		        expanded_by, metadata, source_tool, created_at
		 FROM recon_nodes
		 WHERE session_id = ? AND node_type = ? AND value = ? AND COALESCE(parent_id, 0) = ?`,
		sessionID, nodeType, value, pid,
	)
	return scanReconNode(row)
}

// GetChildNodes returns all child nodes of a given parent.
func (s *Store) GetChildNodes(parentID int64) ([]ReconNode, error) {
	rows, err := s.db.Query(
		`SELECT id, session_id, node_type, value, parent_id, expanded, expanded_at,
		        expanded_by, metadata, source_tool, created_at
		 FROM recon_nodes WHERE parent_id = ? ORDER BY node_type, value`, parentID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanReconNodes(rows)
}

// GetRootNodes returns all root nodes (parent_id IS NULL) for a session.
func (s *Store) GetRootNodes(sessionID string) ([]ReconNode, error) {
	rows, err := s.db.Query(
		`SELECT id, session_id, node_type, value, parent_id, expanded, expanded_at,
		        expanded_by, metadata, source_tool, created_at
		 FROM recon_nodes WHERE session_id = ? AND parent_id IS NULL
		 ORDER BY node_type, value`, sessionID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanReconNodes(rows)
}

// ---------------------------------------------------------------------------
// Tree queries
// ---------------------------------------------------------------------------

// GetReconTree builds the full hierarchical tree for a session.
// Returns root nodes with all children recursively populated.
func (s *Store) GetReconTree(sessionID string) ([]*ReconTreeNode, error) {
	// Load all nodes for the session in one query.
	rows, err := s.db.Query(
		`SELECT id, session_id, node_type, value, parent_id, expanded, expanded_at,
		        expanded_by, metadata, source_tool, created_at
		 FROM recon_nodes WHERE session_id = ? ORDER BY created_at`, sessionID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	allNodes, err := scanReconNodes(rows)
	if err != nil {
		return nil, err
	}

	// Build lookup maps.
	nodeMap := make(map[int64]*ReconTreeNode, len(allNodes))
	childrenMap := make(map[int64][]*ReconTreeNode) // parentID → children
	var roots []*ReconTreeNode

	for _, n := range allNodes {
		tn := &ReconTreeNode{
			ID:         n.ID,
			NodeType:   n.NodeType,
			Value:      n.Value,
			Expanded:   n.Expanded,
			ExpandedBy: n.ExpandedBy,
			Metadata:   json.RawMessage(n.Metadata),
			SourceTool: n.SourceTool,
		}
		nodeMap[n.ID] = tn

		if n.ParentID == nil {
			roots = append(roots, tn)
		} else {
			childrenMap[*n.ParentID] = append(childrenMap[*n.ParentID], tn)
		}
	}

	// Wire children.
	for id, tn := range nodeMap {
		if kids, ok := childrenMap[id]; ok {
			tn.Children = kids
		}
	}

	return roots, nil
}

// GetUnexpandedNodes returns all nodes that haven't been probed yet.
// Optionally filter by node_type (e.g., "port", "service").
// Results include parent context for the sub-agent to understand what to probe.
func (s *Store) GetUnexpandedNodes(sessionID string, nodeTypes ...string) ([]UnexpandedNode, error) {
	var query strings.Builder
	var args []interface{}

	query.WriteString(
		`SELECT n.id, n.node_type, n.value, n.parent_id,
		        COALESCE(p.node_type, ''), COALESCE(p.value, '')
		 FROM recon_nodes n
		 LEFT JOIN recon_nodes p ON n.parent_id = p.id
		 WHERE n.session_id = ? AND n.expanded = 0`)
	args = append(args, sessionID)

	if len(nodeTypes) > 0 {
		placeholders := make([]string, len(nodeTypes))
		for i, nt := range nodeTypes {
			placeholders[i] = "?"
			args = append(args, nt)
		}
		query.WriteString(fmt.Sprintf(" AND n.node_type IN (%s)", strings.Join(placeholders, ",")))
	}

	query.WriteString(" ORDER BY n.created_at")

	rows, err := s.db.Query(query.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var nodes []UnexpandedNode
	for rows.Next() {
		var n UnexpandedNode
		if err := rows.Scan(&n.ID, &n.NodeType, &n.Value, &n.ParentID,
			&n.ParentType, &n.ParentValue); err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

// GetNodeCounts returns counts of nodes grouped by type and expanded status.
func (s *Store) GetNodeCounts(sessionID string) (total, expanded, unexpanded int, err error) {
	err = s.db.QueryRow(
		`SELECT COUNT(*), COALESCE(SUM(expanded), 0), COALESCE(SUM(CASE WHEN expanded = 0 THEN 1 ELSE 0 END), 0)
		 FROM recon_nodes WHERE session_id = ?`, sessionID,
	).Scan(&total, &expanded, &unexpanded)
	return
}

// GetNodeTypeCounts returns per-type counts for the tree.
type NodeTypeCount struct {
	NodeType   string `json:"node_type"`
	Total      int    `json:"total"`
	Expanded   int    `json:"expanded"`
	Unexpanded int    `json:"unexpanded"`
}

func (s *Store) GetNodeTypeCounts(sessionID string) ([]NodeTypeCount, error) {
	rows, err := s.db.Query(
		`SELECT node_type, COUNT(*) as total,
		        COALESCE(SUM(expanded), 0) as expanded,
		        COALESCE(SUM(CASE WHEN expanded = 0 THEN 1 ELSE 0 END), 0) as unexpanded
		 FROM recon_nodes WHERE session_id = ?
		 GROUP BY node_type ORDER BY node_type`, sessionID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var counts []NodeTypeCount
	for rows.Next() {
		var c NodeTypeCount
		if err := rows.Scan(&c.NodeType, &c.Total, &c.Expanded, &c.Unexpanded); err != nil {
			return nil, err
		}
		counts = append(counts, c)
	}
	return counts, rows.Err()
}

// ---------------------------------------------------------------------------
// Tree building from findings
// ---------------------------------------------------------------------------

// IngestFindingsToTree processes a batch of flat findings and populates the
// recon tree. It interprets entity types and values to create the correct
// parent-child relationships.
//
// This is the bridge between the flat findings world and the hierarchical
// recon tree. Called after SaveFindings() to keep the tree in sync.
func (s *Store) IngestFindingsToTree(sessionID string, findings []Finding, sourceTool string) error {
	// Track parent node IDs that had children attached during this ingestion.
	// After processing all findings, these parents are marked as expanded
	// because the source tool effectively "probed" them to discover the children.
	parentsExpanded := make(map[int64]bool)

	for _, f := range findings {
		switch f.EntityType {
		case "ip":
			_, err := s.UpsertReconNode(sessionID, "ip", f.Value, nil, sourceTool, "{}")
			if err != nil {
				return fmt.Errorf("upsert ip node %s: %w", f.Value, err)
			}

		case "domain":
			_, err := s.UpsertReconNode(sessionID, "domain", f.Value, nil, sourceTool, "{}")
			if err != nil {
				return fmt.Errorf("upsert domain node %s: %w", f.Value, err)
			}

		case "port":
			if pid := s.ingestPort(sessionID, f.Value, sourceTool, f.Metadata); pid != 0 {
				parentsExpanded[pid] = true
			}

		case "service":
			if pid := s.ingestService(sessionID, f.Value, sourceTool, f.Metadata); pid != 0 {
				parentsExpanded[pid] = true
			}

		case "technology":
			if pid := s.ingestTechnology(sessionID, f.Value, sourceTool, f.Metadata); pid != 0 {
				parentsExpanded[pid] = true
			}

		case "endpoint":
			s.ingestEndpoint(sessionID, f.Value, sourceTool)

		case "subdomain":
			if pid := s.ingestSubdomain(sessionID, f.Value, sourceTool); pid != 0 {
				parentsExpanded[pid] = true
			}

		case "vulnerability":
			s.ingestVulnerability(sessionID, f.Value, sourceTool, f.Metadata)

		case "tls_endpoint":
			if pid := s.ingestTLSEndpoint(sessionID, f.Value, sourceTool, f.Metadata); pid != 0 {
				parentsExpanded[pid] = true
			}
		}
	}

	// Mark all parent nodes that had children added as expanded.
	for parentID := range parentsExpanded {
		s.MarkNodeExpanded(parentID, sourceTool)
	}

	return nil
}

// ---------------------------------------------------------------------------
// Ingestion helpers
// ---------------------------------------------------------------------------

// ingestPort parses a port finding and attaches it to an IP parent.
// Returns the parent node ID if attached, 0 otherwise.
//
// Accepted formats:
//
//	"tcp:80", "udp:53"         → protocol:port (from nmap)
//	"80", "443"                → bare port (from naabu)
//	"10.0.0.1:2379"            → IP:port (from nmap/intelligence, naabu/intelligence)
//	"10.0.0.1:2379 (filtered)" → IP:port with annotation
//	"10.0.0.1:3389-3398,5900"  → IP:multi-port (stored as single node)
//	"2379/tcp, 6443/tcp, ..."   → comma-separated port list (stored as single node)
func (s *Store) ingestPort(sessionID, portVal, sourceTool, metadata string) int64 {
	// Reject comma-separated port lists (e.g., "2379/tcp, 6443/tcp, ...").
	// These are aggregate findings, not individual port discoveries.
	if strings.Contains(portVal, ",") && strings.Contains(portVal, "/") {
		return 0
	}

	// Detect IP-qualified format: "IP:port..." where left side is an IP address.
	// Protocols (tcp, udp) never contain dots, so checking for '.' distinguishes them.
	var targetIP string // non-empty when the finding specifies which IP the port belongs to
	protocol := "tcp"
	port := portVal

	if parts := strings.SplitN(portVal, ":", 2); len(parts) == 2 {
		left := parts[0]
		right := parts[1]

		if net.ParseIP(left) != nil {
			// IP-qualified: "20.231.251.159:2379" or "20.231.251.159:2379 (filtered)"
			targetIP = left
			port = right
		} else {
			// Protocol-qualified: "tcp:80", "udp:53"
			protocol = left
			port = right
		}
	}

	// Build the node value. For IP-qualified ports, preserve the IP in the
	// value so the node is self-documenting (e.g., "2379/20.231.251.159").
	// For protocol-qualified or bare ports, use "port/protocol".
	var nodeValue string
	if targetIP != "" {
		nodeValue = fmt.Sprintf("%s/%s", port, targetIP)
	} else {
		nodeValue = fmt.Sprintf("%s/%s", port, protocol)
	}

	// Find the correct IP parent node.
	if targetIP != "" {
		// We know which IP this port belongs to — find that specific node.
		ipNode := s.findNodeByTypeValue(sessionID, "ip", targetIP)
		if ipNode != nil {
			s.UpsertReconNode(sessionID, "port", nodeValue, &ipNode.ID, sourceTool, metadata)
			return ipNode.ID
		}
		// IP node doesn't exist yet — create it, then attach port.
		ipID, err := s.UpsertReconNode(sessionID, "ip", targetIP, nil, sourceTool, "{}")
		if err == nil && ipID != 0 {
			s.UpsertReconNode(sessionID, "port", nodeValue, &ipID, sourceTool, metadata)
			return ipID
		}
	}

	// No specific IP — attach to the first IP node (works for single-target sub-agents).
	ipNodes, _ := s.GetRootNodes(sessionID)
	for _, ip := range ipNodes {
		if ip.NodeType == "ip" {
			s.UpsertReconNode(sessionID, "port", nodeValue, &ip.ID, sourceTool, metadata)
			return ip.ID
		}
	}

	// No IP found — create as root (will be reparented later if IP appears).
	s.UpsertReconNode(sessionID, "port", nodeValue, nil, sourceTool, metadata)
	return 0
}

// ingestService parses a service finding and attaches it to a port parent.
// Returns the parent node ID if attached, 0 otherwise.
func (s *Store) ingestService(sessionID, serviceVal, sourceTool, metadata string) int64 {
	// Parse "80:http" or "443:https".
	parts := strings.SplitN(serviceVal, ":", 2)
	if len(parts) != 2 {
		return 0
	}

	left := parts[0]
	right := parts[1]

	// Detect mislabeled IP-qualified port findings like "104.42.232.188:3389".
	// If the left side is an IP address, delegate to ingestPort instead.
	if net.ParseIP(left) != nil {
		return s.ingestPort(sessionID, serviceVal, sourceTool, metadata)
	}

	port := left
	serviceName := right

	// Find the parent port node.
	portNode := s.findNodeByTypePrefix(sessionID, "port", port+"/")
	if portNode == nil {
		// Port not in tree yet — ingest port first, then retry.
		s.ingestPort(sessionID, "tcp:"+port, sourceTool, "{}")
		portNode = s.findNodeByTypePrefix(sessionID, "port", port+"/")
	}

	metaBytes, _ := json.Marshal(map[string]string{"name": serviceName})
	meta := string(metaBytes)
	if metadata != "" && metadata != "{}" {
		meta = metadata
	}

	if portNode != nil {
		s.UpsertReconNode(sessionID, "service", serviceName, &portNode.ID, sourceTool, meta)
		return portNode.ID
	}
	s.UpsertReconNode(sessionID, "service", serviceVal, nil, sourceTool, meta)
	return 0
}

// ingestTLSEndpoint attaches a tls_endpoint (host:port) to a service parent.
// Returns the parent node ID if attached, 0 otherwise.
func (s *Store) ingestTLSEndpoint(sessionID, tlsVal, sourceTool, metadata string) int64 {
	// TLS endpoint values are "host:port" (e.g., "10.0.0.1:443", "example.com:8443").
	// Try to attach under the service node for that port.
	parts := strings.SplitN(tlsVal, ":", 2)
	if len(parts) != 2 {
		s.UpsertReconNode(sessionID, "tls_endpoint", tlsVal, nil, sourceTool, metadata)
		return 0
	}
	port := parts[1]

	// Look for a service node on the matching port.
	// Service nodes from ingestService are named by service name (e.g., "https"),
	// but their parent port node has the port number. Try finding the port node
	// and then attaching under it — TLS is a property of the port/service.
	portNode := s.findNodeByTypePrefix(sessionID, "port", port+"/")
	if portNode != nil {
		s.UpsertReconNode(sessionID, "tls_endpoint", tlsVal, &portNode.ID, sourceTool, metadata)
		return portNode.ID
	}

	// No port node found — try attaching under IP node.
	host := parts[0]
	ipNode := s.findNodeByTypeValue(sessionID, "ip", host)
	if ipNode != nil {
		s.UpsertReconNode(sessionID, "tls_endpoint", tlsVal, &ipNode.ID, sourceTool, metadata)
		return ipNode.ID
	}

	// No parent found — attach as root.
	s.UpsertReconNode(sessionID, "tls_endpoint", tlsVal, nil, sourceTool, metadata)
	return 0
}

// ingestTechnology parses a technology finding and attaches it to a service parent.
// Returns the parent node ID if attached, 0 otherwise.
func (s *Store) ingestTechnology(sessionID, techVal, sourceTool, metadata string) int64 {
	// Technology values like "http:Apache:2.4.41" or "OpenSSH:9.6".
	// Try to attach to a service or port node.
	parts := strings.SplitN(techVal, ":", 3)
	if len(parts) >= 2 {
		// Try to find a service node matching the first part.
		serviceNode := s.findNodeByTypeValue(sessionID, "service", parts[0])
		if serviceNode != nil {
			s.UpsertReconNode(sessionID, "technology", techVal, &serviceNode.ID, sourceTool, metadata)
			return serviceNode.ID
		}
	}

	// No parent found — attach as root.
	s.UpsertReconNode(sessionID, "technology", techVal, nil, sourceTool, metadata)
	return 0
}

func (s *Store) ingestEndpoint(sessionID, url, sourceTool string) {
	// URLs like "https://www.example.com:8443/admin/dashboard".
	// For now, just add as root — refinement can come later.
	s.UpsertReconNode(sessionID, "url", url, nil, sourceTool, "{}")
}

// ingestSubdomain attaches a subdomain to its parent domain.
// Returns the parent node ID if attached, 0 otherwise.
func (s *Store) ingestSubdomain(sessionID, subdomain, sourceTool string) int64 {
	// Try to find a parent domain.
	parts := strings.SplitN(subdomain, ".", 2)
	if len(parts) == 2 {
		parentDomain := parts[1]
		domainNode := s.findNodeByTypeValue(sessionID, "domain", parentDomain)
		if domainNode != nil {
			s.UpsertReconNode(sessionID, "subdomain", subdomain, &domainNode.ID, sourceTool, "{}")
			return domainNode.ID
		}
	}
	// No parent domain — add as root.
	s.UpsertReconNode(sessionID, "subdomain", subdomain, nil, sourceTool, "{}")
	return 0
}

func (s *Store) ingestVulnerability(sessionID, vulnVal, sourceTool, metadata string) {
	// Vulnerabilities don't have a natural parent unless metadata provides one.
	s.UpsertReconNode(sessionID, "vulnerability", vulnVal, nil, sourceTool, metadata)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

// findNodeByTypePrefix finds a node where value starts with the given prefix.
func (s *Store) findNodeByTypePrefix(sessionID, nodeType, prefix string) *ReconNode {
	row := s.db.QueryRow(
		`SELECT id, session_id, node_type, value, parent_id, expanded, expanded_at,
		        expanded_by, metadata, source_tool, created_at
		 FROM recon_nodes
		 WHERE session_id = ? AND node_type = ? AND value LIKE ?
		 LIMIT 1`,
		sessionID, nodeType, prefix+"%",
	)
	node, err := scanReconNode(row)
	if err != nil {
		return nil
	}
	return node
}

// findNodeByTypeValue finds a node with exact type and value match.
func (s *Store) findNodeByTypeValue(sessionID, nodeType, value string) *ReconNode {
	row := s.db.QueryRow(
		`SELECT id, session_id, node_type, value, parent_id, expanded, expanded_at,
		        expanded_by, metadata, source_tool, created_at
		 FROM recon_nodes
		 WHERE session_id = ? AND node_type = ? AND value = ?
		 LIMIT 1`,
		sessionID, nodeType, value,
	)
	node, err := scanReconNode(row)
	if err != nil {
		return nil
	}
	return node
}

// ---------------------------------------------------------------------------
// Text rendering for LLM context
// ---------------------------------------------------------------------------

// RenderTreeText returns a compact text representation of the recon tree
// suitable for LLM context injection. Uses ✓ for expanded and ○ for
// unexpanded nodes so the LLM can identify investigation gaps.
//
// Example output:
//
//	✓ ip: 93.184.216.34 (nmap)
//	  ✓ port: 80/tcp (nmap)
//	    ✓ service: http (nmap)
//	      ○ technology: http:nginx:1.25.3
//	  ○ port: 443/tcp
//	○ domain: example.com
func (s *Store) RenderTreeText(sessionID string, maxNodes int) (string, error) {
	tree, err := s.GetReconTree(sessionID)
	if err != nil {
		return "", err
	}
	if len(tree) == 0 {
		return "", nil
	}

	if maxNodes <= 0 {
		maxNodes = 60 // reasonable default for token budget
	}

	var sb strings.Builder
	nodeCount := 0
	for _, root := range tree {
		renderNode(&sb, root, 0, &nodeCount, maxNodes)
		if nodeCount >= maxNodes {
			sb.WriteString("  ... (truncated)\n")
			break
		}
	}

	return sb.String(), nil
}

// renderNode recursively renders a tree node with indentation.
func renderNode(sb *strings.Builder, node *ReconTreeNode, depth int, count *int, max int) {
	if *count >= max {
		return
	}
	*count++

	indent := strings.Repeat("  ", depth)
	marker := "○"
	if node.Expanded {
		marker = "✓"
	}

	source := ""
	if node.SourceTool != "" {
		source = fmt.Sprintf(" (%s)", node.SourceTool)
	}

	fmt.Fprintf(sb, "%s%s %s: %s%s\n", indent, marker, node.NodeType, node.Value, source)

	for _, child := range node.Children {
		renderNode(sb, child, depth+1, count, max)
	}
}

// scanReconNode scans a single row into a ReconNode.
func scanReconNode(row interface{ Scan(...interface{}) error }) (*ReconNode, error) {
	var n ReconNode
	var expandedAt sql.NullString
	var parentID sql.NullInt64
	err := row.Scan(
		&n.ID, &n.SessionID, &n.NodeType, &n.Value, &parentID,
		&n.Expanded, &expandedAt, &n.ExpandedBy, &n.Metadata,
		&n.SourceTool, &n.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	if parentID.Valid {
		n.ParentID = &parentID.Int64
	}
	if expandedAt.Valid {
		n.ExpandedAt = &expandedAt.String
	}
	return &n, nil
}

// scanReconNodes scans multiple rows into a ReconNode slice.
func scanReconNodes(rows *sql.Rows) ([]ReconNode, error) {
	var nodes []ReconNode
	for rows.Next() {
		var n ReconNode
		var expandedAt sql.NullString
		var parentID sql.NullInt64
		err := rows.Scan(
			&n.ID, &n.SessionID, &n.NodeType, &n.Value, &parentID,
			&n.Expanded, &expandedAt, &n.ExpandedBy, &n.Metadata,
			&n.SourceTool, &n.CreatedAt,
		)
		if err != nil {
			return nil, err
		}
		if parentID.Valid {
			n.ParentID = &parentID.Int64
		}
		if expandedAt.Valid {
			n.ExpandedAt = &expandedAt.String
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}
