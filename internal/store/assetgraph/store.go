package assetgraph

import (
	"context"
	_ "embed"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

//go:embed schema.cypher
var schemaCypher string

// Store is the Neo4j-backed asset graph store.
// It manages the attack surface graph: apex -> subdomain -> host -> port ->
// service -> URL -> finding, plus cyclical back-edges.
//
// This is separate from the EntityStore used by the agent loop. EntityStore
// serves generic entity CRUD; this store serves domain-specific ASM queries
// optimized for hierarchical reports and pipeline coverage tracking.
type Store struct {
	driver neo4j.DriverWithContext
	dbName string
}

// New creates a new asset graph store connected to Neo4j.
// It verifies connectivity and applies the schema (constraints + indexes).
func New(cfg config.Neo4jConfig) (*Store, error) {
	if cfg.URI == "" {
		return nil, fmt.Errorf("assetgraph: Neo4j URI is required (e.g. bolt://localhost:7687)")
	}

	auth := neo4j.NoAuth()
	if cfg.Username != "" {
		auth = neo4j.BasicAuth(cfg.Username, cfg.Password, "")
	}

	driver, err := neo4j.NewDriverWithContext(cfg.URI, auth)
	if err != nil {
		return nil, fmt.Errorf("assetgraph: create driver: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := driver.VerifyConnectivity(ctx); err != nil {
		driver.Close(ctx)
		return nil, fmt.Errorf("assetgraph: failed to connect to %s: %w", cfg.URI, err)
	}

	s := &Store{driver: driver, dbName: cfg.Database}

	if err := s.initSchema(ctx); err != nil {
		driver.Close(ctx)
		return nil, fmt.Errorf("assetgraph: schema init: %w", err)
	}

	return s, nil
}

// Close releases the Neo4j driver.
func (s *Store) Close() error {
	if s.driver != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return s.driver.Close(ctx)
	}
	return nil
}

// initSchema applies constraints and indexes from schema.cypher.
// Each statement is executed independently; failures on "already exists" are ignored.
func (s *Store) initSchema(ctx context.Context) error {
	sess := s.session(ctx, neo4j.AccessModeWrite)
	defer sess.Close(ctx)

	// Split on semicolons, skip comments and blank lines.
	for _, raw := range strings.Split(schemaCypher, ";") {
		stmt := strings.TrimSpace(raw)
		if stmt == "" || strings.HasPrefix(stmt, "//") {
			continue
		}
		// Strip leading comment lines within a statement.
		lines := strings.Split(stmt, "\n")
		var cleaned []string
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" && !strings.HasPrefix(trimmed, "//") {
				cleaned = append(cleaned, line)
			}
		}
		stmt = strings.Join(cleaned, "\n")
		if stmt == "" {
			continue
		}

		if _, err := sess.Run(ctx, stmt, nil); err != nil {
			// Constraints/indexes may already exist; log and continue.
			log.Printf("[assetgraph] schema statement warning: %v", err)
		}
	}
	return nil
}

// session opens a new Neo4j session.
func (s *Store) session(ctx context.Context, mode neo4j.AccessMode) neo4j.SessionWithContext {
	cfg := neo4j.SessionConfig{AccessMode: mode}
	if s.dbName != "" {
		cfg.DatabaseName = s.dbName
	}
	return s.driver.NewSession(ctx, cfg)
}

// ── Upsert operations (called by parsers via writer) ──────────────────────

// UpsertNode creates or updates a single graph node.
// MERGE is keyed on (label, key=keyValue). Additional properties are merged.
func (s *Store) UpsertNode(ctx context.Context, n NodeUpsert) error {
	sess := s.session(ctx, neo4j.AccessModeWrite)
	defer sess.Close(ctx)

	now := time.Now().UTC()
	props := make(map[string]interface{})
	for k, v := range n.Properties {
		// Skip the merge-key field: MERGE already sets it from KeyValue
		// (which is always a string). Letting props overwrite it can
		// install a different-typed value (e.g. int64) under the same
		// key, breaking subsequent string-keyed MATCH lookups for
		// relationships and unique-constraint upserts on rerun.
		if k == n.Key {
			continue
		}
		props[k] = v
	}
	if n.ScanID != "" {
		props["scan_id"] = n.ScanID
	}
	if n.Stage != "" {
		props["last_stage"] = n.Stage
	}

	cypher := fmt.Sprintf(`
		MERGE (n:%s {%s: $key})
		ON CREATE SET n += $props, n.first_seen = $now, n.last_seen = $now
		ON MATCH SET n += $props, n.last_seen = $now
	`, n.Label, n.Key)

	_, err := sess.Run(ctx, cypher, map[string]interface{}{
		"key":   n.KeyValue,
		"props": props,
		"now":   now,
	})
	if err != nil {
		return fmt.Errorf("UpsertNode %s(%s=%s): %w", n.Label, n.Key, n.KeyValue, err)
	}
	return nil
}

// UpsertNodes batch-upserts nodes using UNWIND for performance.
func (s *Store) UpsertNodes(ctx context.Context, nodes []NodeUpsert) error {
	if len(nodes) == 0 {
		return nil
	}

	// Group by label+key for efficient batching.
	type batchKey struct {
		label string
		key   string
	}
	batches := make(map[batchKey][]NodeUpsert)
	for _, n := range nodes {
		k := batchKey{n.Label, n.Key}
		batches[k] = append(batches[k], n)
	}

	sess := s.session(ctx, neo4j.AccessModeWrite)
	defer sess.Close(ctx)
	now := time.Now().UTC()

	for bk, batch := range batches {
		items := make([]map[string]interface{}, len(batch))
		for i, n := range batch {
			props := make(map[string]interface{})
			for k, v := range n.Properties {
				// See UpsertNode for why the merge-key is excluded.
				if k == n.Key {
					continue
				}
				props[k] = v
			}
			if n.ScanID != "" {
				props["scan_id"] = n.ScanID
			}
			if n.Stage != "" {
				props["last_stage"] = n.Stage
			}
			items[i] = map[string]interface{}{
				"keyval": n.KeyValue,
				"props":  props,
			}
		}

		cypher := fmt.Sprintf(`
			UNWIND $items AS item
			MERGE (n:%s {%s: item.keyval})
			ON CREATE SET n += item.props, n.first_seen = $now, n.last_seen = $now
			ON MATCH SET n += item.props, n.last_seen = $now
		`, bk.label, bk.key)

		if _, err := sess.Run(ctx, cypher, map[string]interface{}{
			"items": items,
			"now":   now,
		}); err != nil {
			return fmt.Errorf("UpsertNodes batch %s.%s: %w", bk.label, bk.key, err)
		}
	}
	return nil
}

// UpsertRelationship creates or updates a single relationship.
func (s *Store) UpsertRelationship(ctx context.Context, r RelUpsert) error {
	sess := s.session(ctx, neo4j.AccessModeWrite)
	defer sess.Close(ctx)

	props := r.Props
	if props == nil {
		props = map[string]interface{}{}
	}

	cypher := fmt.Sprintf(`
		MATCH (a:%s {%s: $fval})
		MATCH (b:%s {%s: $tval})
		MERGE (a)-[r:%s]->(b)
		SET r += $props
	`, r.FromLabel, r.FromKey, r.ToLabel, r.ToKey, r.Type)

	_, err := sess.Run(ctx, cypher, map[string]interface{}{
		"fval":  r.FromValue,
		"tval":  r.ToValue,
		"props": props,
	})
	if err != nil {
		return fmt.Errorf("UpsertRelationship %s->%s->%s: %w", r.FromLabel, r.Type, r.ToLabel, err)
	}
	return nil
}

// UpsertRelationships batch-upserts relationships.
func (s *Store) UpsertRelationships(ctx context.Context, rels []RelUpsert) error {
	for _, r := range rels {
		if err := s.UpsertRelationship(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

// AttachFinding creates a Finding node and links it to a target node.
func (s *Store) AttachFinding(ctx context.Context, targetLabel, targetKey, targetValue string, f FindingInfo) error {
	sess := s.session(ctx, neo4j.AccessModeWrite)
	defer sess.Close(ctx)

	now := time.Now().UTC()

	cypher := fmt.Sprintf(`
		MATCH (t:%s {%s: $tval})
		MERGE (f:Finding {id: $fid})
		ON CREATE SET f.severity = $sev, f.title = $title, f.attached_to = $attached,
		              f.validated = $validated, f.details = $details,
		              f.scan_id = $scan_id,
		              f.first_seen = $now, f.last_seen = $now
		ON MATCH SET f.last_seen = $now,
		             f.scan_id = CASE WHEN $scan_id <> '' THEN $scan_id ELSE f.scan_id END
		MERGE (t)-[:HAS_FINDING]->(f)
	`, targetLabel, targetKey)

	_, err := sess.Run(ctx, cypher, map[string]interface{}{
		"tval":      targetValue,
		"fid":       f.ID,
		"sev":       f.Severity,
		"title":     f.Title,
		"attached":  f.AttachedTo,
		"validated": f.Validated,
		"details":   f.Details,
		"scan_id":   f.ScanID,
		"now":       now,
	})
	return err
}

// ── Report queries ────────────────────────────────────────────────────────

// GetApexes returns all Apex nodes for a scan.
func (s *Store) GetApexes(ctx context.Context, scanID string) ([]string, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, `
		MATCH (a:Apex)
		WHERE a.scan_id = $scanID OR $scanID = ''
		RETURN a.name AS name ORDER BY a.name
	`, map[string]interface{}{"scanID": scanID})
	if err != nil {
		return nil, fmt.Errorf("GetApexes: %w", err)
	}

	var names []string
	for result.Next(ctx) {
		name, _ := result.Record().Get("name")
		if s, ok := name.(string); ok {
			names = append(names, s)
		}
	}
	return names, result.Err()
}

// GetSubdomainsByApex returns all subdomains under an apex for a scan.
func (s *Store) GetSubdomainsByApex(ctx context.Context, apex, scanID string) ([]string, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, `
		MATCH (a:Apex {name: $apex})-[:HAS_SUBDOMAIN]->(s:Subdomain)
		WHERE s.scan_id = $scanID OR $scanID = ''
		RETURN s.name AS name ORDER BY s.name
	`, map[string]interface{}{"apex": apex, "scanID": scanID})
	if err != nil {
		return nil, fmt.Errorf("GetSubdomainsByApex: %w", err)
	}

	var names []string
	for result.Next(ctx) {
		name, _ := result.Record().Get("name")
		if s, ok := name.(string); ok {
			names = append(names, s)
		}
	}
	return names, result.Err()
}

// GetHostSubtree is the "money query" — returns all data needed to render
// one per-host report block in the exchange-alpha format.
// One round trip, report-ready shape.
func (s *Store) GetHostSubtree(ctx context.Context, subdomain string) (*HostSubtree, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, `
		MATCH (sub:Subdomain {name: $subdomain})-[:RESOLVES_TO]->(h:Host)
		OPTIONAL MATCH (h)-[:IN_ASN]->(asn:ASN)
		OPTIONAL MATCH (h)-[:PRESENTS]->(cert:Certificate)
		OPTIONAL MATCH (sub)-[:CNAME*1..5]->(cname_target:Subdomain)
		OPTIONAL MATCH (other_sub:Subdomain)-[:RESOLVES_TO]->(h)
		  WHERE other_sub.name <> sub.name
		OPTIONAL MATCH (h)-[:EXPOSES]->(p:Port)-[:RUNS]->(svc:Service)
		OPTIONAL MATCH (svc)-[:SERVES]->(u:URL)
		OPTIONAL MATCH (h)-[:HAS_FINDING]->(hf:Finding)
		OPTIONAL MATCH (svc)-[:HAS_FINDING]->(sf:Finding)
		OPTIONAL MATCH (u)-[:HAS_FINDING]->(uf:Finding)
		WITH h, asn, cert, sub,
		     collect(DISTINCT cname_target.name) AS cname_chain,
		     collect(DISTINCT other_sub.name) AS also_resolves,
		     collect(DISTINCT {
		       number: p.number, proto: p.proto,
		       service_name: svc.name, product: svc.product,
		       version: svc.version, banner: svc.banner,
		       extra_info: svc.extra_info
		     }) AS ports,
		     collect(DISTINCT {
		       path: u.path, full: u.full,
		       status: u.status_code, title: u.title,
		       headers: u.response_headers,
		       unique_headers: u.unique_headers,
		       unique_details: u.unique_header_details,
		       port: u.port, tech: u.detected_tech
		     }) AS urls,
		     collect(DISTINCT hf) + collect(DISTINCT sf) + collect(DISTINCT uf) AS raw_findings
		RETURN
		  h.ip AS ip, h.hostnames AS hostnames,
		  h.first_seen AS first_seen, h.last_seen AS last_seen,
		  h.tags AS tags, h.os_fingerprint AS os,
		  asn.number AS asn_number, asn.org AS asn_org,
		  cert,
		  cname_chain, also_resolves, ports, urls,
		  [f IN raw_findings WHERE f IS NOT NULL | {
		    id: f.id, severity: f.severity, title: f.title,
		    attached_to: f.attached_to, validated: f.validated,
		    details: f.details
		  }] AS findings
	`, map[string]interface{}{"subdomain": subdomain})
	if err != nil {
		return nil, fmt.Errorf("GetHostSubtree(%s): %w", subdomain, err)
	}

	if !result.Next(ctx) {
		return nil, fmt.Errorf("GetHostSubtree(%s): no host found", subdomain)
	}

	rec := result.Record()
	ht := &HostSubtree{
		Subdomain: subdomain,
	}

	// Scalar fields
	ht.IP = recString(rec, "ip")
	ht.OSFingerprint = recString(rec, "os")

	// Hostnames
	if v, ok := rec.Get("hostnames"); ok && v != nil {
		ht.Hostnames = toStringSlice(v)
	}

	// Tags
	if v, ok := rec.Get("tags"); ok && v != nil {
		ht.Tags = toStringSlice(v)
	}

	// Timestamps
	if v, ok := rec.Get("first_seen"); ok && v != nil {
		if t, ok := v.(time.Time); ok {
			ht.FirstSeen = t
		}
	}
	if v, ok := rec.Get("last_seen"); ok && v != nil {
		if t, ok := v.(time.Time); ok {
			ht.LastSeen = t
		}
	}

	// ASN
	if v, ok := rec.Get("asn_number"); ok && v != nil {
		ht.ASNNumber = parseASN(v)
	}
	ht.ASNOrg = recString(rec, "asn_org")

	// CNAME chain
	if v, ok := rec.Get("cname_chain"); ok && v != nil {
		ht.CNAMEChain = toStringSlice(v)
	}

	// Also resolves
	if v, ok := rec.Get("also_resolves"); ok && v != nil {
		ht.AlsoResolves = toStringSlice(v)
	}

	// Certificate
	if v, ok := rec.Get("cert"); ok && v != nil {
		if node, ok := v.(neo4j.Node); ok {
			ht.Certificate = parseCertNode(node)
		}
	}

	// Ports
	if v, ok := rec.Get("ports"); ok && v != nil {
		ht.Ports = parsePortList(v)
	}

	// URLs
	if v, ok := rec.Get("urls"); ok && v != nil {
		ht.URLs = parseURLList(v)
	}

	// Findings
	if v, ok := rec.Get("findings"); ok && v != nil {
		ht.Findings = parseFindingList(v)
	}

	return ht, result.Err()
}

// GetAllHostSubtrees returns host subtrees for ALL subdomains that resolve to
// a host in the given scan. This is the batch version of GetHostSubtree —
// one round trip instead of N+1 for the full report.
func (s *Store) GetAllHostSubtrees(ctx context.Context, scanID string) ([]*HostSubtree, error) {
	// Step 1: Get all subdomains that have a RESOLVES_TO edge.
	subs, err := s.getResolvedSubdomains(ctx, scanID)
	if err != nil {
		return nil, err
	}

	// Step 2: Fetch each host subtree. Could be batched into one Cypher query
	// but individual calls are simpler and the count is typically < 100.
	var trees []*HostSubtree
	for _, sub := range subs {
		ht, err := s.GetHostSubtree(ctx, sub)
		if err != nil {
			log.Printf("[assetgraph] GetAllHostSubtrees: skip %s: %v", sub, err)
			continue
		}
		trees = append(trees, ht)
	}
	return trees, nil
}

// getResolvedSubdomains returns subdomains that have at least one RESOLVES_TO edge.
func (s *Store) getResolvedSubdomains(ctx context.Context, scanID string) ([]string, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, `
		MATCH (sub:Subdomain)-[:RESOLVES_TO]->(h:Host)
		WHERE sub.scan_id = $scanID OR $scanID = ''
		RETURN DISTINCT sub.name AS name ORDER BY sub.name
	`, map[string]interface{}{"scanID": scanID})
	if err != nil {
		return nil, fmt.Errorf("getResolvedSubdomains: %w", err)
	}

	var names []string
	for result.Next(ctx) {
		name, _ := result.Record().Get("name")
		if s, ok := name.(string); ok {
			names = append(names, s)
		}
	}
	return names, result.Err()
}

// GetUnresolvedSubdomains returns subdomains that have NO RESOLVES_TO edge.
// These appear in the report as "unresolved" hosts.
func (s *Store) GetUnresolvedSubdomains(ctx context.Context, scanID string) ([]string, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, `
		MATCH (sub:Subdomain)
		WHERE (sub.scan_id = $scanID OR $scanID = '')
		  AND NOT (sub)-[:RESOLVES_TO]->(:Host)
		RETURN sub.name AS name ORDER BY sub.name
	`, map[string]interface{}{"scanID": scanID})
	if err != nil {
		return nil, fmt.Errorf("GetUnresolvedSubdomains: %w", err)
	}

	var names []string
	for result.Next(ctx) {
		name, _ := result.Record().Get("name")
		if s, ok := name.(string); ok {
			names = append(names, s)
		}
	}
	return names, result.Err()
}

// GetOrphanHosts returns hosts (IPs) that have NO subdomain resolving to them
// but DO exist in the graph (e.g. from direct IP scans).
func (s *Store) GetOrphanHosts(ctx context.Context, scanID string) ([]string, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, `
		MATCH (h:Host)
		WHERE (h.scan_id = $scanID OR $scanID = '')
		  AND NOT (:Subdomain)-[:RESOLVES_TO]->(h)
		RETURN h.ip AS ip ORDER BY h.ip
	`, map[string]interface{}{"scanID": scanID})
	if err != nil {
		return nil, fmt.Errorf("GetOrphanHosts: %w", err)
	}

	var ips []string
	for result.Next(ctx) {
		ip, _ := result.Record().Get("ip")
		if s, ok := ip.(string); ok {
			ips = append(ips, s)
		}
	}
	return ips, result.Err()
}

// GetHostSubtreeByIP builds a HostSubtree for an orphan host (no subdomain).
// Used for hosts discovered via direct IP scans or where the DNS mapping is missing.
func (s *Store) GetHostSubtreeByIP(ctx context.Context, ip string) (*HostSubtree, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, `
		MATCH (h:Host {ip: $ip})
		OPTIONAL MATCH (h)-[:IN_ASN]->(asn:ASN)
		OPTIONAL MATCH (h)-[:PRESENTS]->(cert:Certificate)
		OPTIONAL MATCH (h)-[:EXPOSES]->(p:Port)-[:RUNS]->(svc:Service)
		OPTIONAL MATCH (svc)-[:SERVES]->(u:URL)
		OPTIONAL MATCH (h)-[:HAS_FINDING]->(hf:Finding)
		OPTIONAL MATCH (svc)-[:HAS_FINDING]->(sf:Finding)
		OPTIONAL MATCH (u)-[:HAS_FINDING]->(uf:Finding)
		WITH h, asn, cert,
		     collect(DISTINCT {
		       number: p.number, proto: p.proto,
		       service_name: svc.name, product: svc.product,
		       version: svc.version, banner: svc.banner,
		       extra_info: svc.extra_info
		     }) AS ports,
		     collect(DISTINCT {
		       path: u.path, full: u.full,
		       status: u.status_code, title: u.title,
		       headers: u.response_headers,
		       unique_headers: u.unique_headers,
		       unique_details: u.unique_header_details,
		       port: u.port, tech: u.detected_tech
		     }) AS urls,
		     collect(DISTINCT hf) + collect(DISTINCT sf) + collect(DISTINCT uf) AS raw_findings
		RETURN
		  h.ip AS ip, h.hostnames AS hostnames,
		  h.first_seen AS first_seen, h.last_seen AS last_seen,
		  h.tags AS tags, h.os_fingerprint AS os,
		  asn.number AS asn_number, asn.org AS asn_org,
		  cert, ports, urls,
		  [f IN raw_findings WHERE f IS NOT NULL | {
		    id: f.id, severity: f.severity, title: f.title,
		    attached_to: f.attached_to, validated: f.validated,
		    details: f.details
		  }] AS findings
	`, map[string]interface{}{"ip": ip})
	if err != nil {
		return nil, fmt.Errorf("GetHostSubtreeByIP(%s): %w", ip, err)
	}

	if !result.Next(ctx) {
		return nil, fmt.Errorf("GetHostSubtreeByIP(%s): no host found", ip)
	}

	rec := result.Record()
	ht := &HostSubtree{
		Subdomain: ip, // Use IP as the heading when no subdomain exists.
		IP:        recString(rec, "ip"),
	}

	ht.OSFingerprint = recString(rec, "os")

	if v, ok := rec.Get("hostnames"); ok && v != nil {
		ht.Hostnames = toStringSlice(v)
	}
	if v, ok := rec.Get("tags"); ok && v != nil {
		ht.Tags = toStringSlice(v)
	}
	if v, ok := rec.Get("first_seen"); ok && v != nil {
		if t, ok := v.(time.Time); ok {
			ht.FirstSeen = t
		}
	}
	if v, ok := rec.Get("last_seen"); ok && v != nil {
		if t, ok := v.(time.Time); ok {
			ht.LastSeen = t
		}
	}
	if v, ok := rec.Get("asn_number"); ok && v != nil {
		if n, ok := v.(int64); ok {
			ht.ASNNumber = int(n)
		}
	}
	ht.ASNOrg = recString(rec, "asn_org")

	if v, ok := rec.Get("cert"); ok && v != nil {
		if node, ok := v.(neo4j.Node); ok {
			ht.Certificate = parseCertNode(node)
		}
	}
	if v, ok := rec.Get("ports"); ok && v != nil {
		ht.Ports = parsePortList(v)
	}
	if v, ok := rec.Get("urls"); ok && v != nil {
		ht.URLs = parseURLList(v)
	}
	if v, ok := rec.Get("findings"); ok && v != nil {
		ht.Findings = parseFindingList(v)
	}

	return ht, result.Err()
}

// GetValidatedFindings returns all validated findings for a scan.
func (s *Store) GetValidatedFindings(ctx context.Context, scanID string) ([]FindingInfo, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, `
		MATCH (f:Finding)
		WHERE (f.scan_id = $scanID OR $scanID = '') AND f.validated = true
		RETURN f ORDER BY
		  CASE f.severity
		    WHEN 'critical' THEN 0 WHEN 'high' THEN 1
		    WHEN 'medium' THEN 2 WHEN 'low' THEN 3
		    ELSE 4
		  END
	`, map[string]interface{}{"scanID": scanID})
	if err != nil {
		return nil, fmt.Errorf("GetValidatedFindings: %w", err)
	}

	var findings []FindingInfo
	for result.Next(ctx) {
		raw, _ := result.Record().Get("f")
		if node, ok := raw.(neo4j.Node); ok {
			findings = append(findings, parseFindingNode(node))
		}
	}
	return findings, result.Err()
}

// GetNewAssetsSince returns nodes first seen after the given time.
func (s *Store) GetNewAssetsSince(ctx context.Context, since time.Time) ([]NodeRef, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, `
		MATCH (n)
		WHERE n.first_seen >= $since AND labels(n)[0] IN
		  ['Apex','Subdomain','Host','Port','Service','URL','Certificate','Finding']
		RETURN labels(n)[0] AS label, n.name AS name,
		       COALESCE(n.name, n.ip, n.full, n.id) AS val
		ORDER BY n.first_seen
	`, map[string]interface{}{"since": since})
	if err != nil {
		return nil, fmt.Errorf("GetNewAssetsSince: %w", err)
	}

	var refs []NodeRef
	for result.Next(ctx) {
		rec := result.Record()
		label, _ := rec.Get("label")
		val, _ := rec.Get("val")
		refs = append(refs, NodeRef{
			Label: fmt.Sprint(label),
			Value: fmt.Sprint(val),
		})
	}
	return refs, result.Err()
}

// ── Gap / coverage queries (for pipeline engine) ──────────────────────────

// HostsWithoutStage returns hosts that haven't completed a given pipeline stage.
func (s *Store) HostsWithoutStage(ctx context.Context, stageID, scanID string) ([]string, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, `
		MATCH (h:Host)
		WHERE (h.scan_id = $scanID OR $scanID = '')
		  AND NOT $stageID IN coalesce(h.completed_stages, [])
		RETURN h.ip AS ip
	`, map[string]interface{}{"stageID": stageID, "scanID": scanID})
	if err != nil {
		return nil, fmt.Errorf("HostsWithoutStage: %w", err)
	}

	var ips []string
	for result.Next(ctx) {
		ip, _ := result.Record().Get("ip")
		if s, ok := ip.(string); ok {
			ips = append(ips, s)
		}
	}
	return ips, result.Err()
}

// SubdomainsWithoutResolution returns subdomains with no RESOLVES_TO edge.
func (s *Store) SubdomainsWithoutResolution(ctx context.Context) ([]string, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, `
		MATCH (s:Subdomain)
		WHERE NOT (s)-[:RESOLVES_TO]->(:Host)
		RETURN s.name AS name
	`, nil)
	if err != nil {
		return nil, fmt.Errorf("SubdomainsWithoutResolution: %w", err)
	}

	var names []string
	for result.Next(ctx) {
		name, _ := result.Record().Get("name")
		if s, ok := name.(string); ok {
			names = append(names, s)
		}
	}
	return names, result.Err()
}

// CertsWithUnprocessedSANs returns certificates whose SANs haven't been
// fed back into subdomain enumeration (no SAN_REVEALED edge).
func (s *Store) CertsWithUnprocessedSANs(ctx context.Context) ([]string, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, `
		MATCH (c:Certificate)
		WHERE size(coalesce(c.sans, [])) > 0
		  AND NOT (c)-[:SAN_REVEALED]->(:Subdomain)
		RETURN c.sha256 AS sha
	`, nil)
	if err != nil {
		return nil, fmt.Errorf("CertsWithUnprocessedSANs: %w", err)
	}

	var shas []string
	for result.Next(ctx) {
		sha, _ := result.Record().Get("sha")
		if s, ok := sha.(string); ok {
			shas = append(shas, s)
		}
	}
	return shas, result.Err()
}

// StageCoverage returns per-stage completion percentage for a scan.
func (s *Store) StageCoverage(ctx context.Context, scanID string) ([]StageCoverage, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	// Query all nodes that track completed_stages, group by stage.
	result, err := sess.Run(ctx, `
		MATCH (n)
		WHERE (n.scan_id = $scanID OR $scanID = '')
		  AND n.completed_stages IS NOT NULL
		UNWIND n.completed_stages AS stage
		WITH stage, count(n) AS completed
		RETURN stage AS stage_id, completed
		ORDER BY stage
	`, map[string]interface{}{"scanID": scanID})
	if err != nil {
		return nil, fmt.Errorf("StageCoverage: %w", err)
	}

	var coverage []StageCoverage
	for result.Next(ctx) {
		rec := result.Record()
		stageID, _ := rec.Get("stage_id")
		completed, _ := rec.Get("completed")
		sc := StageCoverage{
			StageID:   fmt.Sprint(stageID),
			Completed: int(completed.(int64)),
		}
		coverage = append(coverage, sc)
	}
	return coverage, result.Err()
}

// MarkStageComplete marks a pipeline stage as completed for a node.
func (s *Store) MarkStageComplete(ctx context.Context, label, key, value, stageID string) error {
	sess := s.session(ctx, neo4j.AccessModeWrite)
	defer sess.Close(ctx)

	cypher := fmt.Sprintf(`
		MATCH (n:%s {%s: $val})
		SET n.completed_stages = CASE
		  WHEN n.completed_stages IS NULL THEN [$stage]
		  WHEN NOT $stage IN n.completed_stages THEN n.completed_stages + $stage
		  ELSE n.completed_stages
		END
	`, label, key)

	_, err := sess.Run(ctx, cypher, map[string]interface{}{
		"val":   value,
		"stage": stageID,
	})
	return err
}

// NodesWithoutStage returns nodes of a given label that haven't completed
// a given pipeline stage. Returns AssetRef-compatible tuples (label, key, value).
// This is the generic version of HostsWithoutStage for arbitrary node types.
func (s *Store) NodesWithoutStage(ctx context.Context, label, key, stageID, scanID string) ([]NodeRef, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	cypher := fmt.Sprintf(`
		MATCH (n:%s)
		WHERE (n.scan_id = $scanID OR $scanID = '')
		  AND NOT $stageID IN coalesce(n.completed_stages, [])
		RETURN n.%s AS val
	`, label, key)

	result, err := sess.Run(ctx, cypher, map[string]interface{}{
		"stageID": stageID,
		"scanID":  scanID,
	})
	if err != nil {
		return nil, fmt.Errorf("NodesWithoutStage %s/%s: %w", label, stageID, err)
	}

	var refs []NodeRef
	for result.Next(ctx) {
		v, _ := result.Record().Get("val")
		if s, ok := v.(string); ok && s != "" {
			refs = append(refs, NodeRef{Label: label, Key: key, Value: s})
		}
	}
	return refs, result.Err()
}

// CountStageCoverage returns (total, completed) counts for nodes of a given
// label and a specific pipeline stage. Used by the stage tracker to compute
// coverage percentages.
func (s *Store) CountStageCoverage(ctx context.Context, label, key, stageID, scanID string) (int, int, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	cypher := fmt.Sprintf(`
		MATCH (n:%s)
		WHERE (n.scan_id = $scanID OR $scanID = '')
		WITH count(n) AS total,
		     sum(CASE WHEN $stageID IN coalesce(n.completed_stages, []) THEN 1 ELSE 0 END) AS completed
		RETURN total, completed
	`, label)

	result, err := sess.Run(ctx, cypher, map[string]interface{}{
		"stageID": stageID,
		"scanID":  scanID,
	})
	if err != nil {
		return 0, 0, fmt.Errorf("CountStageCoverage %s/%s: %w", label, stageID, err)
	}

	if result.Next(ctx) {
		rec := result.Record()
		total, _ := rec.Get("total")
		completed, _ := rec.Get("completed")
		return int(total.(int64)), int(completed.(int64)), nil
	}
	return 0, 0, result.Err()
}

// ── Helpers ───────────────────────────────────────────────────────────────

// parseASN coerces a Neo4j-returned ASN number into a Go int. Accepts
// int64 (the schema's intended type) or numeric string (a fallback for
// nodes whose `number` property was set by MERGE from a string KeyValue
// before UpsertNode learned to skip merge-key fields in the props
// overlay). Returns 0 for non-numeric or unrecognised types.
func parseASN(v interface{}) int {
	switch n := v.(type) {
	case int64:
		return int(n)
	case int:
		return n
	case float64:
		return int(n)
	case string:
		if i, err := strconv.Atoi(n); err == nil {
			return i
		}
	}
	return 0
}

func recString(rec *neo4j.Record, key string) string {
	v, ok := rec.Get(key)
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func toStringSlice(v interface{}) []string {
	switch val := v.(type) {
	case []interface{}:
		result := make([]string, 0, len(val))
		for _, item := range val {
			if s, ok := item.(string); ok && s != "" {
				result = append(result, s)
			}
		}
		return result
	case []string:
		return val
	}
	return nil
}

func parseCertNode(node neo4j.Node) *CertInfo {
	p := node.Props
	ci := &CertInfo{
		SHA256: propStr(p, "sha256"),
		CN:     propStr(p, "cn"),
		Issuer: propStr(p, "issuer"),
	}
	if v, ok := p["sans"]; ok {
		ci.SANs = toStringSlice(v)
	}
	if v, ok := p["not_before"]; ok {
		if t, ok := v.(time.Time); ok {
			ci.NotBefore = t
		}
	}
	if v, ok := p["not_after"]; ok {
		if t, ok := v.(time.Time); ok {
			ci.NotAfter = t
		}
	}
	return ci
}

func parsePortList(v interface{}) []PortInfo {
	items, ok := v.([]interface{})
	if !ok {
		return nil
	}
	var ports []PortInfo
	for _, item := range items {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		pi := PortInfo{
			Protocol:    mapStr(m, "proto"),
			ServiceName: mapStr(m, "service_name"),
			Product:     mapStr(m, "product"),
			Version:     mapStr(m, "version"),
			Banner:      mapStr(m, "banner"),
			ExtraInfo:   mapStr(m, "extra_info"),
		}
		if n, ok := m["number"]; ok {
			switch num := n.(type) {
			case int64:
				pi.Number = int(num)
			case float64:
				pi.Number = int(num)
			}
		}
		if pi.Number > 0 { // skip null port entries from OPTIONAL MATCH
			ports = append(ports, pi)
		}
	}
	return ports
}

func parseURLList(v interface{}) []URLInfo {
	items, ok := v.([]interface{})
	if !ok {
		return nil
	}
	var urls []URLInfo
	for _, item := range items {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		ui := URLInfo{
			Path:          mapStr(m, "path"),
			Full:          mapStr(m, "full"),
			Title:         mapStr(m, "title"),
			UniqueHeaders: mapBool(m, "unique_headers"),
		}
		if n, ok := m["status"]; ok {
			switch num := n.(type) {
			case int64:
				ui.StatusCode = int(num)
			case float64:
				ui.StatusCode = int(num)
			}
		}
		if n, ok := m["port"]; ok {
			switch num := n.(type) {
			case int64:
				ui.Port = int(num)
			case float64:
				ui.Port = int(num)
			}
		}
		if v, ok := m["tech"]; ok {
			ui.DetectedTech = toStringSlice(v)
		}
		if v, ok := m["unique_details"]; ok {
			ui.UniqueDetails = toStringSlice(v)
		}
		// Parse headers map
		if v, ok := m["headers"]; ok {
			if hm, ok := v.(map[string]interface{}); ok {
				ui.Headers = make(map[string]string, len(hm))
				for k, val := range hm {
					ui.Headers[k] = fmt.Sprint(val)
				}
			}
		}
		if ui.Full != "" { // skip null URL entries from OPTIONAL MATCH
			urls = append(urls, ui)
		}
	}
	return urls
}

func parseFindingList(v interface{}) []FindingInfo {
	items, ok := v.([]interface{})
	if !ok {
		return nil
	}
	seen := make(map[string]bool) // dedup by ID
	var findings []FindingInfo
	for _, item := range items {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		id := mapStr(m, "id")
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		findings = append(findings, FindingInfo{
			ID:         id,
			Severity:   mapStr(m, "severity"),
			Title:      mapStr(m, "title"),
			AttachedTo: mapStr(m, "attached_to"),
			Validated:  mapBool(m, "validated"),
			Details:    mapStr(m, "details"),
		})
	}
	return findings
}

func parseFindingNode(node neo4j.Node) FindingInfo {
	p := node.Props
	return FindingInfo{
		ID:         propStr(p, "id"),
		Severity:   propStr(p, "severity"),
		Title:      propStr(p, "title"),
		AttachedTo: propStr(p, "attached_to"),
		Validated:  propBoolVal(p, "validated"),
		Details:    propStr(p, "details"),
	}
}

func propStr(props map[string]interface{}, key string) string {
	if v, ok := props[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func propBoolVal(props map[string]interface{}, key string) bool {
	if v, ok := props[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func mapStr(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok && v != nil {
		if s, ok := v.(string); ok {
			return s
		}
		return fmt.Sprint(v)
	}
	return ""
}

func mapBool(m map[string]interface{}, key string) bool {
	if v, ok := m[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

// ── Raw query support (CLI graph subcommand) ─────────────────────────────

// RawQuery executes a Cypher query and returns the results as a slice of
// maps (one per record) plus the column names. This is used by the CLI
// `graph` subcommand to run ad-hoc queries.
func (s *Store) RawQuery(ctx context.Context, cypher string) ([]map[string]interface{}, []string, error) {
	sess := s.session(ctx, neo4j.AccessModeRead)
	defer sess.Close(ctx)

	result, err := sess.Run(ctx, cypher, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("RawQuery: %w", err)
	}

	keys, err := result.Keys()
	if err != nil {
		return nil, nil, fmt.Errorf("RawQuery keys: %w", err)
	}

	var records []map[string]interface{}
	for result.Next(ctx) {
		rec := result.Record()
		row := make(map[string]interface{}, len(keys))
		for _, k := range keys {
			v, _ := rec.Get(k)
			row[k] = neoToGo(v)
		}
		records = append(records, row)
	}
	if err := result.Err(); err != nil {
		return nil, nil, fmt.Errorf("RawQuery iteration: %w", err)
	}

	return records, keys, nil
}

// neoToGo converts Neo4j driver types to plain Go types for JSON/table output.
func neoToGo(v interface{}) interface{} {
	if v == nil {
		return nil
	}
	switch val := v.(type) {
	case neo4j.Node:
		// Flatten node to its properties plus labels.
		m := make(map[string]interface{}, len(val.Props)+1)
		m["_labels"] = val.Labels
		for k, v := range val.Props {
			m[k] = neoToGo(v)
		}
		return m
	case neo4j.Relationship:
		m := make(map[string]interface{}, len(val.Props)+1)
		m["_type"] = val.Type
		for k, v := range val.Props {
			m[k] = neoToGo(v)
		}
		return m
	case []interface{}:
		out := make([]interface{}, len(val))
		for i, item := range val {
			out[i] = neoToGo(item)
		}
		return out
	default:
		return v
	}
}
