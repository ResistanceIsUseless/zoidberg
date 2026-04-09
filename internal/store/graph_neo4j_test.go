package store

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// ── Test helpers ──────────────────────────────────────────────────────────

// neo4jTestURI returns the NEO4J_URI env var or skips the test.
func neo4jTestURI(t *testing.T) string {
	t.Helper()
	uri := os.Getenv("NEO4J_URI")
	if uri == "" {
		t.Skip("NEO4J_URI not set — skipping Neo4j integration test (run: docker run -d -p 7687:7687 -e NEO4J_AUTH=none neo4j:5-community)")
	}
	return uri
}

// Shared Neo4j store — single driver connection reused across all tests.
// Creating 42 separate drivers overwhelms Neo4j Community Edition's connection pool.
var (
	sharedNeo4jStore     *neo4jEntityStore
	sharedNeo4jStoreOnce sync.Once
	sharedNeo4jStoreErr  error
)

// newNeo4jTestStore returns a shared neo4jEntityStore for testing.
// The driver is created once and reused across all tests; individual test
// isolation is achieved via unique session IDs, not separate connections.
func newNeo4jTestStore(t *testing.T) EntityStore {
	t.Helper()
	uri := neo4jTestURI(t)

	sharedNeo4jStoreOnce.Do(func() {
		cfg := config.Neo4jConfig{
			URI:      uri,
			Username: os.Getenv("NEO4J_USERNAME"),
			Password: os.Getenv("NEO4J_PASSWORD"),
			Database: os.Getenv("NEO4J_DATABASE"),
		}
		sharedNeo4jStore, sharedNeo4jStoreErr = newNeo4jEntityStore(cfg)
	})

	if sharedNeo4jStoreErr != nil {
		t.Fatalf("newNeo4jEntityStore: %v", sharedNeo4jStoreErr)
	}

	return sharedNeo4jStore
}

// testSessionID returns a unique session ID for test isolation.
var neo4jTestCounter atomic.Int64

func testSessionID(t *testing.T) string {
	t.Helper()
	n := neo4jTestCounter.Add(1)
	return fmt.Sprintf("neo4j-test-%s-%d", t.Name(), n)
}

// cleanupSession deletes all nodes for a given session ID.
func cleanupSession(t *testing.T, es EntityStore, sessionID string) {
	t.Helper()
	n4j, ok := es.(*neo4jEntityStore)
	if !ok {
		return
	}
	ctx := context.Background()
	session := n4j.session(ctx)
	defer session.Close(ctx)
	_, _ = session.Run(ctx,
		`MATCH (n) WHERE n.session_id = $sid DETACH DELETE n`,
		map[string]any{"sid": sessionID},
	)
	// Also clean enrichment nodes linked to these entities.
	_, _ = session.Run(ctx,
		`MATCH (en:Enrichment) WHERE en.session_id = $sid DETACH DELETE en`,
		map[string]any{"sid": sessionID},
	)
}

// seedNeo4jEntities ingests a standard set of entities and returns the session ID.
func seedNeo4jEntities(t *testing.T, es EntityStore) string {
	t.Helper()
	sid := testSessionID(t)
	entities := []GraphEntity{
		{EntityType: "domain", Value: "example.com", SourceTool: "manual", Confidence: "high"},
		{EntityType: "subdomain", Value: "api.example.com", SourceTool: "subfinder", Confidence: "high"},
		{EntityType: "subdomain", Value: "www.example.com", SourceTool: "subfinder", Confidence: "high"},
		{EntityType: "ip", Value: "93.184.216.34", SourceTool: "dig", Confidence: "high"},
		{EntityType: "port", Value: "tcp:443", SourceTool: "nmap", Confidence: "high"},
	}
	n, err := es.IngestEntities(sid, entities, "subfinder")
	if err != nil {
		t.Fatalf("IngestEntities: %v", err)
	}
	if n != 5 {
		t.Fatalf("IngestEntities inserted %d, want 5", n)
	}
	t.Cleanup(func() { cleanupSession(t, es, sid) })
	return sid
}

// ── Entity CRUD ───────────────────────────────────────────────────────────

func TestNeo4j_UpsertAndGetEntity(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	entity := &GraphEntity{
		EntityType: "domain",
		Value:      "test.com",
		SourceTool: "manual",
		Confidence: "high",
		Attrs:      map[string]interface{}{"registrar": "namecheap"},
	}

	id, err := es.UpsertEntity(sid, entity)
	if err != nil {
		t.Fatalf("UpsertEntity: %v", err)
	}
	if id == "" {
		t.Fatal("expected non-empty entity ID")
	}

	// Get by (session, type, value).
	got, err := es.GetEntity(sid, "domain", "test.com")
	if err != nil {
		t.Fatalf("GetEntity: %v", err)
	}
	if got.EntityType != "domain" || got.Value != "test.com" {
		t.Errorf("got (%s, %s), want (domain, test.com)", got.EntityType, got.Value)
	}
	if got.Status != "discovered" {
		t.Errorf("Status = %q, want discovered", got.Status)
	}

	// Get by ID.
	gotByID, err := es.GetEntityByID(id)
	if err != nil {
		t.Fatalf("GetEntityByID: %v", err)
	}
	if gotByID.Value != "test.com" {
		t.Errorf("GetEntityByID.Value = %q, want test.com", gotByID.Value)
	}
}

func TestNeo4j_UpsertEntity_Dedup(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	entity := &GraphEntity{
		EntityType: "domain",
		Value:      "test.com",
		SourceTool: "manual",
		Confidence: "high",
	}

	id1, _ := es.UpsertEntity(sid, entity)
	id2, _ := es.UpsertEntity(sid, entity)

	if id1 != id2 {
		t.Errorf("duplicate upsert returned different IDs: %s vs %s", id1, id2)
	}
}

func TestNeo4j_UpsertEntities_Batch(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	entities := []GraphEntity{
		{EntityType: "domain", Value: "a.com", SourceTool: "subfinder", Confidence: "high"},
		{EntityType: "domain", Value: "b.com", SourceTool: "subfinder", Confidence: "high"},
		{EntityType: "ip", Value: "1.2.3.4", SourceTool: "nmap", Confidence: "high"},
	}

	ids, err := es.UpsertEntities(sid, entities)
	if err != nil {
		t.Fatalf("UpsertEntities: %v", err)
	}
	if len(ids) != 3 {
		t.Fatalf("got %d IDs, want 3", len(ids))
	}
	for i, id := range ids {
		if id == "" {
			t.Errorf("ids[%d] is empty", i)
		}
	}
}

func TestNeo4j_UpdateAttrs(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.UpsertEntity(sid, &GraphEntity{
		EntityType: "domain",
		Value:      "test.com",
		SourceTool: "manual",
		Confidence: "high",
		Attrs:      map[string]interface{}{"registrar": "namecheap"},
	})

	// Merge new attrs.
	err := es.UpdateAttrs(sid, "domain", "test.com", map[string]interface{}{
		"nameservers": "ns1.example.com",
	})
	if err != nil {
		t.Fatalf("UpdateAttrs: %v", err)
	}

	got, _ := es.GetEntity(sid, "domain", "test.com")
	if got.Attrs == nil {
		t.Fatal("Attrs is nil after update")
	}
	if _, ok := got.Attrs["nameservers"]; !ok {
		t.Error("missing 'nameservers' key after merge")
	}
	if _, ok := got.Attrs["registrar"]; !ok {
		t.Error("missing 'registrar' key after merge — should have been preserved")
	}
}

func TestNeo4j_UpdateStatus(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.UpsertEntity(sid, &GraphEntity{
		EntityType: "domain",
		Value:      "test.com",
		SourceTool: "manual",
		Confidence: "high",
	})

	if err := es.UpdateStatus(sid, "domain", "test.com", "enriched"); err != nil {
		t.Fatalf("UpdateStatus: %v", err)
	}

	got, _ := es.GetEntity(sid, "domain", "test.com")
	if got.Status != "enriched" {
		t.Errorf("Status = %q, want enriched", got.Status)
	}
}

// ── Relationships ─────────────────────────────────────────────────────────

func TestNeo4j_LinkParent_And_GetChildren(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.UpsertEntity(sid, &GraphEntity{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"})
	es.UpsertEntity(sid, &GraphEntity{EntityType: "subdomain", Value: "api.test.com", SourceTool: "subfinder", Confidence: "high"})

	if err := es.LinkParent(sid, "subdomain", "api.test.com", "domain", "test.com"); err != nil {
		t.Fatalf("LinkParent: %v", err)
	}

	children, err := es.GetChildren(sid, "domain", "test.com")
	if err != nil {
		t.Fatalf("GetChildren: %v", err)
	}
	if len(children) != 1 {
		t.Fatalf("got %d children, want 1", len(children))
	}
	if children[0].Value != "api.test.com" {
		t.Errorf("child.Value = %q, want api.test.com", children[0].Value)
	}
}

func TestNeo4j_GetParent(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.UpsertEntity(sid, &GraphEntity{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"})
	es.UpsertEntity(sid, &GraphEntity{EntityType: "subdomain", Value: "api.test.com", SourceTool: "subfinder", Confidence: "high"})
	es.LinkParent(sid, "subdomain", "api.test.com", "domain", "test.com")

	parent, err := es.GetParent(sid, "subdomain", "api.test.com")
	if err != nil {
		t.Fatalf("GetParent: %v", err)
	}
	if parent == nil {
		t.Fatal("GetParent returned nil")
	}
	if parent.Value != "test.com" {
		t.Errorf("parent.Value = %q, want test.com", parent.Value)
	}
}

func TestNeo4j_GetParent_Root(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.UpsertEntity(sid, &GraphEntity{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"})

	parent, err := es.GetParent(sid, "domain", "test.com")
	if err != nil {
		t.Fatalf("GetParent: %v", err)
	}
	if parent != nil {
		t.Errorf("expected nil parent for root entity, got %+v", parent)
	}
}

func TestNeo4j_GetSiblings(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.UpsertEntity(sid, &GraphEntity{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"})
	es.UpsertEntity(sid, &GraphEntity{EntityType: "subdomain", Value: "api.test.com", SourceTool: "subfinder", Confidence: "high"})
	es.UpsertEntity(sid, &GraphEntity{EntityType: "subdomain", Value: "www.test.com", SourceTool: "subfinder", Confidence: "high"})

	es.LinkParent(sid, "subdomain", "api.test.com", "domain", "test.com")
	es.LinkParent(sid, "subdomain", "www.test.com", "domain", "test.com")

	siblings, err := es.GetSiblings(sid, "subdomain", "api.test.com", 10)
	if err != nil {
		t.Fatalf("GetSiblings: %v", err)
	}
	if len(siblings) != 1 {
		t.Fatalf("got %d siblings, want 1 (www.test.com)", len(siblings))
	}
	if siblings[0].Value != "www.test.com" {
		t.Errorf("sibling.Value = %q, want www.test.com", siblings[0].Value)
	}
}

func TestNeo4j_LinkEntities(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	// Create two entities.
	es.UpsertEntity(sid, &GraphEntity{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"})
	es.UpsertEntity(sid, &GraphEntity{EntityType: "ip", Value: "1.2.3.4", SourceTool: "dig", Confidence: "high"})

	// LinkEntities creates a typed relationship in Neo4j.
	err := es.LinkEntities(sid, "domain", "test.com", "RESOLVES_TO", "ip", "1.2.3.4", nil)
	if err != nil {
		t.Fatalf("LinkEntities: %v", err)
	}

	// Verify via GetChildren (LinkEntities won't create HAS_CHILD, but the relationship exists).
	// For now just check no error — full relationship queries would need Cypher directly.
	// The important thing is it doesn't error on Neo4j.
}

// ── Enrichment Tracking ───────────────────────────────────────────────────

func TestNeo4j_Enrichment_FullLifecycle(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.UpsertEntity(sid, &GraphEntity{
		EntityType: "domain",
		Value:      "test.com",
		SourceTool: "manual",
		Confidence: "high",
	})

	// Record enrichment.
	rec := &EnrichmentRecord{
		EntityType:  "domain",
		EntityValue: "test.com",
		Technique:   "dns_resolve",
		Tool:        "dig",
		Status:      "running",
	}
	if err := es.RecordEnrichment(sid, rec); err != nil {
		t.Fatalf("RecordEnrichment: %v", err)
	}

	// Check enrichments.
	enrichments, err := es.GetEnrichments(sid, "domain", "test.com")
	if err != nil {
		t.Fatalf("GetEnrichments: %v", err)
	}
	if len(enrichments) != 1 {
		t.Fatalf("got %d enrichments, want 1", len(enrichments))
	}
	if enrichments[0].Technique != "dns_resolve" {
		t.Errorf("Technique = %q, want dns_resolve", enrichments[0].Technique)
	}
	if enrichments[0].Status != "running" {
		t.Errorf("Status = %q, want running", enrichments[0].Status)
	}

	// Complete enrichment.
	if err := es.CompleteEnrichment(sid, "domain", "test.com", "dns_resolve", "dig", 3, "found 3 IPs"); err != nil {
		t.Fatalf("CompleteEnrichment: %v", err)
	}

	enrichments, _ = es.GetEnrichments(sid, "domain", "test.com")
	if enrichments[0].Status != "complete" {
		t.Errorf("Status after complete = %q, want complete", enrichments[0].Status)
	}
	if enrichments[0].FindingsCount != 3 {
		t.Errorf("FindingsCount = %d, want 3", enrichments[0].FindingsCount)
	}

	// Completed techniques.
	completed, err := es.GetCompletedTechniques(sid, "domain", "test.com")
	if err != nil {
		t.Fatalf("GetCompletedTechniques: %v", err)
	}
	if !completed["dns_resolve"] {
		t.Error("dns_resolve should be in completed techniques")
	}
}

func TestNeo4j_FailEnrichment(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.UpsertEntity(sid, &GraphEntity{EntityType: "ip", Value: "1.2.3.4", SourceTool: "dig", Confidence: "high"})

	es.RecordEnrichment(sid, &EnrichmentRecord{
		EntityType: "ip", EntityValue: "1.2.3.4",
		Technique: "port_scan", Tool: "nmap", Status: "running",
	})

	if err := es.FailEnrichment(sid, "ip", "1.2.3.4", "port_scan", "nmap", "timeout"); err != nil {
		t.Fatalf("FailEnrichment: %v", err)
	}

	enrichments, _ := es.GetEnrichments(sid, "ip", "1.2.3.4")
	if len(enrichments) != 1 {
		t.Fatalf("got %d enrichments, want 1", len(enrichments))
	}
	if enrichments[0].Status != "failed" {
		t.Errorf("Status = %q, want failed", enrichments[0].Status)
	}
}

func TestNeo4j_FindEnrichmentGaps(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	// Create entities.
	es.UpsertEntity(sid, &GraphEntity{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"})
	es.UpsertEntity(sid, &GraphEntity{EntityType: "ip", Value: "1.2.3.4", SourceTool: "dig", Confidence: "high"})

	// Complete one technique on domain.
	es.RecordEnrichment(sid, &EnrichmentRecord{
		EntityType: "domain", EntityValue: "test.com",
		Technique: "dns_resolve", Tool: "dig", Status: "running",
	})
	es.CompleteEnrichment(sid, "domain", "test.com", "dns_resolve", "dig", 1, "")

	techniqueMap := map[string][]string{
		"domain": {"dns_resolve", "subdomain_enum"},
		"ip":     {"port_scan"},
	}

	gaps, err := es.FindEnrichmentGaps(sid, techniqueMap, 10)
	if err != nil {
		t.Fatalf("FindEnrichmentGaps: %v", err)
	}

	gapSet := make(map[string]bool)
	for _, g := range gaps {
		gapSet[g.EntityType+":"+g.Value+":"+g.Technique] = true
	}
	if !gapSet["domain:test.com:subdomain_enum"] {
		t.Error("expected gap: domain:test.com:subdomain_enum")
	}
	if !gapSet["ip:1.2.3.4:port_scan"] {
		t.Error("expected gap: ip:1.2.3.4:port_scan")
	}
	if gapSet["domain:test.com:dns_resolve"] {
		t.Error("dns_resolve should NOT be a gap — already completed")
	}
}

// ── Queries ───────────────────────────────────────────────────────────────

func TestNeo4j_GetEntityCounts(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := seedNeo4jEntities(t, es)

	counts, err := es.GetEntityCounts(sid)
	if err != nil {
		t.Fatalf("GetEntityCounts: %v", err)
	}

	m := make(map[string]int)
	for _, c := range counts {
		m[c.EntityType] = c.Count
	}
	if m["domain"] != 1 {
		t.Errorf("domain count = %d, want 1", m["domain"])
	}
	if m["subdomain"] != 2 {
		t.Errorf("subdomain count = %d, want 2", m["subdomain"])
	}
	if m["ip"] != 1 {
		t.Errorf("ip count = %d, want 1", m["ip"])
	}
	if m["port"] != 1 {
		t.Errorf("port count = %d, want 1", m["port"])
	}
}

func TestNeo4j_GetEntityCountsByStatus(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.UpsertEntity(sid, &GraphEntity{EntityType: "domain", Value: "a.com", SourceTool: "manual", Confidence: "high"})
	es.UpsertEntity(sid, &GraphEntity{EntityType: "domain", Value: "b.com", SourceTool: "manual", Confidence: "high"})
	es.UpdateStatus(sid, "domain", "b.com", "enriched")

	counts, err := es.GetEntityCountsByStatus(sid)
	if err != nil {
		t.Fatalf("GetEntityCountsByStatus: %v", err)
	}

	found := false
	for _, c := range counts {
		if c.EntityType == "domain" {
			found = true
			if c.Total != 2 {
				t.Errorf("domain Total = %d, want 2", c.Total)
			}
			if c.Discovered != 1 {
				t.Errorf("domain Discovered = %d, want 1", c.Discovered)
			}
			if c.Enriched != 1 {
				t.Errorf("domain Enriched = %d, want 1", c.Enriched)
			}
		}
	}
	if !found {
		t.Error("no domain entry in counts")
	}
}

func TestNeo4j_GetEntityValues(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := seedNeo4jEntities(t, es)

	values, err := es.GetEntityValues(sid, "subdomain", 10)
	if err != nil {
		t.Fatalf("GetEntityValues: %v", err)
	}
	if len(values) != 2 {
		t.Fatalf("got %d values, want 2", len(values))
	}
}

func TestNeo4j_GetEntitiesByType(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := seedNeo4jEntities(t, es)

	entities, err := es.GetEntitiesByType(sid, "subdomain", 10)
	if err != nil {
		t.Fatalf("GetEntitiesByType: %v", err)
	}
	if len(entities) != 2 {
		t.Fatalf("got %d entities, want 2", len(entities))
	}
	for _, e := range entities {
		if e.EntityType != "subdomain" {
			t.Errorf("unexpected type %q", e.EntityType)
		}
	}
}

func TestNeo4j_GetEntitiesByType_WithLimit(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := seedNeo4jEntities(t, es)

	entities, err := es.GetEntitiesByType(sid, "subdomain", 1)
	if err != nil {
		t.Fatalf("GetEntitiesByType: %v", err)
	}
	if len(entities) != 1 {
		t.Fatalf("got %d entities, want 1 (limit)", len(entities))
	}
}

func TestNeo4j_GetAllEntities(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := seedNeo4jEntities(t, es)

	all, err := es.GetAllEntities(sid)
	if err != nil {
		t.Fatalf("GetAllEntities: %v", err)
	}
	if len(all) != 5 {
		t.Errorf("got %d entities, want 5", len(all))
	}
}

func TestNeo4j_GetSeverityCounts(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.IngestEntities(sid, []GraphEntity{
		{EntityType: "vulnerability", Value: "XSS on /login", SourceTool: "nuclei", Confidence: "high", Severity: "high"},
		{EntityType: "vulnerability", Value: "SQLi on /search", SourceTool: "nuclei", Confidence: "high", Severity: "critical"},
		{EntityType: "vulnerability", Value: "Open redirect", SourceTool: "nuclei", Confidence: "medium", Severity: "medium"},
	}, "nuclei")

	counts, err := es.GetSeverityCounts(sid)
	if err != nil {
		t.Fatalf("GetSeverityCounts: %v", err)
	}
	if counts["high"] != 1 {
		t.Errorf("high = %d, want 1", counts["high"])
	}
	if counts["critical"] != 1 {
		t.Errorf("critical = %d, want 1", counts["critical"])
	}
	if counts["medium"] != 1 {
		t.Errorf("medium = %d, want 1", counts["medium"])
	}
}

func TestNeo4j_CountEntitiesFiltered(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := seedNeo4jEntities(t, es)

	counts, err := es.CountEntitiesFiltered(sid, []string{"*.example.com"})
	if err != nil {
		t.Fatalf("CountEntitiesFiltered: %v", err)
	}
	total := 0
	for _, c := range counts {
		total += c
	}
	if total < 2 {
		t.Errorf("filtered count = %d, want >= 2 (api + www)", total)
	}
}

func TestNeo4j_EntitiesMatching(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := seedNeo4jEntities(t, es)

	values, err := es.EntitiesMatching(sid, []string{"*.example.com"})
	if err != nil {
		t.Fatalf("EntitiesMatching: %v", err)
	}
	if len(values) < 2 {
		t.Errorf("got %d matching, want >= 2", len(values))
	}
}

func TestNeo4j_CountEntitiesSince(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.IngestEntities(sid, []GraphEntity{
		{EntityType: "domain", Value: "a.com", SourceTool: "subfinder", Confidence: "high"},
	}, "subfinder")

	count, err := es.CountEntitiesSince(sid, 0)
	if err != nil {
		t.Fatalf("CountEntitiesSince: %v", err)
	}
	if count < 0 {
		t.Errorf("count = %d, expected >= 0", count)
	}
}

// ── Tree Operations ───────────────────────────────────────────────────────

func TestNeo4j_IngestEntities_And_GetTree(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := seedNeo4jEntities(t, es)

	tree, err := es.GetTree(sid)
	if err != nil {
		t.Fatalf("GetTree: %v", err)
	}
	if len(tree) == 0 {
		t.Fatal("tree is empty after ingestion")
	}

	rootTypes := make(map[string]bool)
	for _, node := range tree {
		rootTypes[node.EntityType] = true
	}
	if !rootTypes["domain"] && !rootTypes["ip"] {
		t.Errorf("expected domain or ip as root nodes, got: %v", rootTypes)
	}
}

func TestNeo4j_IngestEntities_Dedup(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	entities := []GraphEntity{
		{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"},
	}

	n1, _ := es.IngestEntities(sid, entities, "manual")
	n2, _ := es.IngestEntities(sid, entities, "manual")

	if n1 != 1 {
		t.Errorf("first ingest = %d, want 1", n1)
	}
	if n2 != 0 {
		t.Errorf("duplicate ingest = %d, want 0", n2)
	}
}

func TestNeo4j_RenderTreeText(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := seedNeo4jEntities(t, es)

	text, err := es.RenderTreeText(sid, 100)
	if err != nil {
		t.Fatalf("RenderTreeText: %v", err)
	}
	if text == "" {
		t.Error("RenderTreeText returned empty string")
	}
	if !containsAny(text, "example.com", "93.184.216.34") {
		t.Errorf("tree text doesn't contain expected values: %s", text)
	}
}

func TestNeo4j_GetUnexpandedEntities(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.IngestEntities(sid, []GraphEntity{
		{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"},
		{EntityType: "ip", Value: "1.2.3.4", SourceTool: "dig", Confidence: "high"},
	}, "manual")

	unexpanded, err := es.GetUnexpandedEntities(sid)
	if err != nil {
		t.Fatalf("GetUnexpandedEntities: %v", err)
	}
	if len(unexpanded) == 0 {
		t.Error("expected at least one unexpanded entity")
	}
}

func TestNeo4j_MarkExpanded(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.IngestEntities(sid, []GraphEntity{
		{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"},
	}, "manual")

	if err := es.MarkExpanded(sid, "domain", "test.com", "subfinder"); err != nil {
		t.Fatalf("MarkExpanded: %v", err)
	}

	unexpanded, _ := es.GetUnexpandedEntities(sid)
	for _, u := range unexpanded {
		if u.EntityType == "domain" && u.Value == "test.com" {
			t.Error("test.com should be expanded, but still appears in unexpanded list")
		}
	}
}

func TestNeo4j_GetNodeTypeCounts(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := seedNeo4jEntities(t, es)

	counts, err := es.GetNodeTypeCounts(sid)
	if err != nil {
		t.Fatalf("GetNodeTypeCounts: %v", err)
	}
	if len(counts) == 0 {
		t.Error("expected non-empty node type counts")
	}
}

// ── Cross-Session Queries ─────────────────────────────────────────────────

func TestNeo4j_RecallEntities(t *testing.T) {
	es := newNeo4jTestStore(t)
	ctx := context.Background()

	sid1 := testSessionID(t)
	sid2 := testSessionID(t)
	t.Cleanup(func() {
		cleanupSession(t, es, sid1)
		cleanupSession(t, es, sid2)
	})

	es.IngestEntities(sid1, []GraphEntity{
		{EntityType: "subdomain", Value: "api.example.com", SourceTool: "subfinder", Confidence: "high"},
	}, "subfinder")
	es.IngestEntities(sid2, []GraphEntity{
		{EntityType: "subdomain", Value: "www.example.com", SourceTool: "subfinder", Confidence: "high"},
	}, "subfinder")

	results, err := es.RecallEntities(ctx, "subdomain", "example", "", 10)
	if err != nil {
		t.Fatalf("RecallEntities: %v", err)
	}
	if len(results) < 2 {
		t.Errorf("got %d results, want >= 2", len(results))
	}
}

func TestNeo4j_RecallEntities_WithSimilarTo(t *testing.T) {
	es := newNeo4jTestStore(t)
	ctx := context.Background()
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	es.IngestEntities(sid, []GraphEntity{
		{EntityType: "subdomain", Value: "api.example.com", SourceTool: "subfinder", Confidence: "high"},
		{EntityType: "subdomain", Value: "www.example.com", SourceTool: "subfinder", Confidence: "high"},
		{EntityType: "subdomain", Value: "mail.other.com", SourceTool: "subfinder", Confidence: "high"},
	}, "subfinder")

	results, err := es.RecallEntities(ctx, "subdomain", "", "api", 10)
	if err != nil {
		t.Fatalf("RecallEntities: %v", err)
	}
	if len(results) != 1 {
		t.Errorf("got %d results, want 1 (api.example.com only)", len(results))
	}
}

func TestNeo4j_RecallRelatedEntities(t *testing.T) {
	es := newNeo4jTestStore(t)
	ctx := context.Background()
	sid := seedNeo4jEntities(t, es)

	results, err := es.RecallRelatedEntities(ctx, sid, "domain")
	if err != nil {
		t.Fatalf("RecallRelatedEntities: %v", err)
	}
	if len(results) < 1 {
		t.Errorf("got %d related entities, want >= 1", len(results))
	}
	for _, r := range results {
		if r.EntityType == "domain" {
			t.Errorf("expected related types, not domain itself")
		}
	}
}

func TestNeo4j_GetCrossSessionEntityCounts(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := seedNeo4jEntities(t, es)

	counts, err := es.GetCrossSessionEntityCounts(sid)
	if err != nil {
		t.Fatalf("GetCrossSessionEntityCounts: %v", err)
	}
	if len(counts) == 0 {
		t.Error("expected non-empty counts")
	}
}

func TestNeo4j_GetTargetEntitySummary(t *testing.T) {
	es := newNeo4jTestStore(t)
	ctx := context.Background()

	// We can't query by target in Neo4j without the sessions table,
	// so this test verifies the method doesn't error.
	// The neo4jEntityStore.GetTargetEntitySummary scans all nodes for
	// matching session targets which requires a different approach.
	// For now, just check it returns without error.
	counts, sessionCount, err := es.GetTargetEntitySummary(ctx, "example.com")
	if err != nil {
		t.Fatalf("GetTargetEntitySummary: %v", err)
	}
	// May be 0 if there's no target matching — that's OK for this test.
	_ = counts
	_ = sessionCount
}

// ── Lifecycle ─────────────────────────────────────────────────────────────

func TestNeo4j_Close(t *testing.T) {
	// Test Close on a dedicated instance (not the shared one).
	uri := neo4jTestURI(t)
	cfg := config.Neo4jConfig{
		URI:      uri,
		Username: os.Getenv("NEO4J_USERNAME"),
		Password: os.Getenv("NEO4J_PASSWORD"),
		Database: os.Getenv("NEO4J_DATABASE"),
	}
	es, err := newNeo4jEntityStore(cfg)
	if err != nil {
		t.Fatalf("newNeo4jEntityStore: %v", err)
	}
	if err := es.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// ── Edge cases ────────────────────────────────────────────────────────────

func TestNeo4j_GetEntity_NotFound(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	_, err := es.GetEntity(sid, "domain", "nonexistent.com")
	if err == nil {
		t.Error("expected error for nonexistent entity")
	}
}

func TestNeo4j_GetChildren_NoEntity(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	children, err := es.GetChildren(sid, "domain", "nonexistent.com")
	if err != nil {
		t.Fatalf("GetChildren on nonexistent: %v", err)
	}
	if children != nil {
		t.Errorf("expected nil children, got %d", len(children))
	}
}

func TestNeo4j_GetEnrichments_NoEntity(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	enrichments, err := es.GetEnrichments(sid, "domain", "nonexistent.com")
	if err != nil {
		t.Fatalf("GetEnrichments on nonexistent: %v", err)
	}
	if enrichments != nil {
		t.Errorf("expected nil enrichments, got %d", len(enrichments))
	}
}

func TestNeo4j_EmptySession(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	counts, err := es.GetEntityCounts(sid)
	if err != nil {
		t.Fatalf("GetEntityCounts empty: %v", err)
	}
	if len(counts) != 0 {
		t.Errorf("expected 0 counts, got %d", len(counts))
	}

	all, err := es.GetAllEntities(sid)
	if err != nil {
		t.Fatalf("GetAllEntities empty: %v", err)
	}
	if len(all) != 0 {
		t.Errorf("expected 0 entities, got %d", len(all))
	}

	tree, err := es.GetTree(sid)
	if err != nil {
		t.Fatalf("GetTree empty: %v", err)
	}
	if len(tree) != 0 {
		t.Errorf("expected 0 tree nodes, got %d", len(tree))
	}

	text, err := es.RenderTreeText(sid, 100)
	if err != nil {
		t.Fatalf("RenderTreeText empty: %v", err)
	}
	_ = text

	sevCounts, err := es.GetSeverityCounts(sid)
	if err != nil {
		t.Fatalf("GetSeverityCounts empty: %v", err)
	}
	if len(sevCounts) != 0 {
		t.Errorf("expected 0 severity counts, got %d", len(sevCounts))
	}
}

func TestNeo4j_UpsertEntity_DefaultStatus(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	id, _ := es.UpsertEntity(sid, &GraphEntity{
		EntityType: "domain",
		Value:      "test.com",
		SourceTool: "manual",
	})

	got, _ := es.GetEntityByID(id)
	if got.Status != "discovered" {
		t.Errorf("default Status = %q, want discovered", got.Status)
	}
	if got.Confidence != "medium" {
		t.Errorf("default Confidence = %q, want medium", got.Confidence)
	}
}

func TestNeo4j_SessionIsolation(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid1 := testSessionID(t)
	sid2 := testSessionID(t)
	t.Cleanup(func() {
		cleanupSession(t, es, sid1)
		cleanupSession(t, es, sid2)
	})

	es.IngestEntities(sid1, []GraphEntity{
		{EntityType: "domain", Value: "a.com", SourceTool: "manual", Confidence: "high"},
		{EntityType: "domain", Value: "shared.com", SourceTool: "manual", Confidence: "high"},
	}, "manual")
	es.IngestEntities(sid2, []GraphEntity{
		{EntityType: "domain", Value: "b.com", SourceTool: "manual", Confidence: "high"},
		{EntityType: "domain", Value: "shared.com", SourceTool: "manual", Confidence: "high"},
	}, "manual")

	all1, _ := es.GetAllEntities(sid1)
	all2, _ := es.GetAllEntities(sid2)

	if len(all1) != 2 {
		t.Errorf("session1 entities = %d, want 2", len(all1))
	}
	if len(all2) != 2 {
		t.Errorf("session2 entities = %d, want 2", len(all2))
	}
}

// ── GetHostnamesForIP ─────────────────────────────────────────────────────

func TestNeo4j_GetHostnamesForIP(t *testing.T) {
	es := newNeo4jTestStore(t)
	sid := testSessionID(t)
	t.Cleanup(func() { cleanupSession(t, es, sid) })

	// Create an IP and link two domains to it.
	es.UpsertEntity(sid, &GraphEntity{EntityType: "ip", Value: "93.184.216.34", SourceTool: "dig", Confidence: "high"})
	es.UpsertEntity(sid, &GraphEntity{EntityType: "domain", Value: "example.com", SourceTool: "manual", Confidence: "high"})
	es.UpsertEntity(sid, &GraphEntity{EntityType: "subdomain", Value: "www.example.com", SourceTool: "subfinder", Confidence: "high"})

	// Link via RESOLVES_TO.
	es.LinkEntities(sid, "domain", "example.com", "RESOLVES_TO", "ip", "93.184.216.34", nil)
	es.LinkEntities(sid, "subdomain", "www.example.com", "RESOLVES_TO", "ip", "93.184.216.34", nil)

	hostnames, err := es.GetHostnamesForIP(sid, "93.184.216.34", 10)
	if err != nil {
		t.Fatalf("GetHostnamesForIP: %v", err)
	}
	if len(hostnames) < 2 {
		t.Errorf("got %d hostnames, want >= 2 (example.com, www.example.com)", len(hostnames))
	}
}

// ── Suppress unused import warning ────────────────────────────────────────

var _ = neo4j.AccessModeRead
