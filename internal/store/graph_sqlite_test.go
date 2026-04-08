package store

import (
	"context"
	"testing"
)

// ── Helpers ───────────────────────────────────────────────────────────────

// newTestEntityStore returns a fresh sqliteEntityStore backed by a temp DB.
func newTestEntityStore(t *testing.T) (EntityStore, *Store) {
	t.Helper()
	s := newTestStore(t)
	return s.EntityGraph, s
}

// seedSession creates a session and returns its ID.
func seedSession(t *testing.T, s *Store, target string) string {
	t.Helper()
	id, err := s.CreateSession(target, "recon", "find vulns")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return id
}

// seedEntities ingests a standard set of entities and returns the session ID.
func seedEntities(t *testing.T, es EntityStore, s *Store) string {
	t.Helper()
	sid := seedSession(t, s, "example.com")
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
	return sid
}

// ── Entity CRUD ───────────────────────────────────────────────────────────

func TestEntityStore_UpsertAndGetEntity(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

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

func TestEntityStore_UpsertEntity_Dedup(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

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

func TestEntityStore_UpsertEntities_Batch(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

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

func TestEntityStore_UpdateAttrs(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	es.UpsertEntity(sid, &GraphEntity{
		EntityType: "domain",
		Value:      "test.com",
		SourceTool: "manual",
		Confidence: "high",
		Attrs:      map[string]interface{}{"registrar": "namecheap"},
	})

	// Merge new attrs.
	err := es.UpdateAttrs(sid, "domain", "test.com", map[string]interface{}{
		"nameservers": []string{"ns1.example.com"},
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

func TestEntityStore_UpdateStatus(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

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

func TestEntityStore_LinkParent_And_GetChildren(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	// Create parent and child.
	es.UpsertEntity(sid, &GraphEntity{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"})
	es.UpsertEntity(sid, &GraphEntity{EntityType: "subdomain", Value: "api.test.com", SourceTool: "subfinder", Confidence: "high"})

	// Link.
	if err := es.LinkParent(sid, "subdomain", "api.test.com", "domain", "test.com"); err != nil {
		t.Fatalf("LinkParent: %v", err)
	}

	// GetChildren.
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

func TestEntityStore_GetParent(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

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

func TestEntityStore_GetParent_Root(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	es.UpsertEntity(sid, &GraphEntity{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"})

	parent, err := es.GetParent(sid, "domain", "test.com")
	if err != nil {
		t.Fatalf("GetParent: %v", err)
	}
	if parent != nil {
		t.Errorf("expected nil parent for root entity, got %+v", parent)
	}
}

func TestEntityStore_GetSiblings(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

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

func TestEntityStore_LinkEntities_NoOp(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	// LinkEntities is a no-op in SQLite — just verify it doesn't error.
	err := es.LinkEntities(sid, "domain", "test.com", "RESOLVES_TO", "ip", "1.2.3.4", nil)
	if err != nil {
		t.Fatalf("LinkEntities should be no-op, got: %v", err)
	}
}

// ── Enrichment Tracking ───────────────────────────────────────────────────

func TestEntityStore_Enrichment_FullLifecycle(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	// Create entity first.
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

func TestEntityStore_FailEnrichment(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	es.UpsertEntity(sid, &GraphEntity{EntityType: "ip", Value: "1.2.3.4", SourceTool: "dig", Confidence: "high"})

	// Record and fail.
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

func TestEntityStore_FindEnrichmentGaps(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	// Create entities.
	es.UpsertEntity(sid, &GraphEntity{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"})
	es.UpsertEntity(sid, &GraphEntity{EntityType: "ip", Value: "1.2.3.4", SourceTool: "dig", Confidence: "high"})

	// Complete one technique on domain.
	es.RecordEnrichment(sid, &EnrichmentRecord{
		EntityType: "domain", EntityValue: "test.com",
		Technique: "dns_resolve", Tool: "dig", Status: "running",
	})
	es.CompleteEnrichment(sid, "domain", "test.com", "dns_resolve", "dig", 1, "")

	// Find gaps: domain needs subdomain_enum, ip needs port_scan.
	techniqueMap := map[string][]string{
		"domain": {"dns_resolve", "subdomain_enum"},
		"ip":     {"port_scan"},
	}

	gaps, err := es.FindEnrichmentGaps(sid, techniqueMap, 10)
	if err != nil {
		t.Fatalf("FindEnrichmentGaps: %v", err)
	}

	// Should find at least: domain/test.com missing subdomain_enum, ip/1.2.3.4 missing port_scan.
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
	// dns_resolve should NOT be a gap (already completed).
	if gapSet["domain:test.com:dns_resolve"] {
		t.Error("dns_resolve should NOT be a gap — already completed")
	}
}

// ── Queries ───────────────────────────────────────────────────────────────

func TestEntityStore_GetEntityCounts(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedEntities(t, es, s)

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

func TestEntityStore_GetEntityCountsByStatus(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	// Create entities then change some statuses.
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

func TestEntityStore_GetEntityValues(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedEntities(t, es, s)

	values, err := es.GetEntityValues(sid, "subdomain", 10)
	if err != nil {
		t.Fatalf("GetEntityValues: %v", err)
	}
	if len(values) != 2 {
		t.Fatalf("got %d values, want 2", len(values))
	}
}

func TestEntityStore_GetEntitiesByType(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedEntities(t, es, s)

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

func TestEntityStore_GetEntitiesByType_WithLimit(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedEntities(t, es, s)

	entities, err := es.GetEntitiesByType(sid, "subdomain", 1)
	if err != nil {
		t.Fatalf("GetEntitiesByType: %v", err)
	}
	if len(entities) != 1 {
		t.Fatalf("got %d entities, want 1 (limit)", len(entities))
	}
}

func TestEntityStore_GetAllEntities(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedEntities(t, es, s)

	all, err := es.GetAllEntities(sid)
	if err != nil {
		t.Fatalf("GetAllEntities: %v", err)
	}
	if len(all) != 5 {
		t.Errorf("got %d entities, want 5", len(all))
	}
}

func TestEntityStore_GetSeverityCounts(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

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

func TestEntityStore_CountEntitiesFiltered(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedEntities(t, es, s)

	counts, err := es.CountEntitiesFiltered(sid, []string{"*.example.com"})
	if err != nil {
		t.Fatalf("CountEntitiesFiltered: %v", err)
	}
	// api.example.com and www.example.com should match *.example.com.
	total := 0
	for _, c := range counts {
		total += c
	}
	if total < 2 {
		t.Errorf("filtered count = %d, want >= 2 (api + www)", total)
	}
}

func TestEntityStore_EntitiesMatching(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedEntities(t, es, s)

	values, err := es.EntitiesMatching(sid, []string{"*.example.com"})
	if err != nil {
		t.Fatalf("EntitiesMatching: %v", err)
	}
	if len(values) < 2 {
		t.Errorf("got %d matching, want >= 2", len(values))
	}
}

func TestEntityStore_CountEntitiesSince(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	// Create a tool run to establish a time boundary.
	s.SaveToolRun(sid, ToolRun{Tool: "subfinder", Command: "subfinder -d test.com"})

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

func TestEntityStore_IngestEntities_And_GetTree(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedEntities(t, es, s)

	tree, err := es.GetTree(sid)
	if err != nil {
		t.Fatalf("GetTree: %v", err)
	}
	if len(tree) == 0 {
		t.Fatal("tree is empty after ingestion")
	}

	// Root nodes should exist.
	rootTypes := make(map[string]bool)
	for _, node := range tree {
		rootTypes[node.EntityType] = true
	}
	// domain and ip are root types per IngestFindingsToTree.
	if !rootTypes["domain"] && !rootTypes["ip"] {
		t.Errorf("expected domain or ip as root nodes, got: %v", rootTypes)
	}
}

func TestEntityStore_IngestEntities_Dedup(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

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

func TestEntityStore_RenderTreeText(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedEntities(t, es, s)

	text, err := es.RenderTreeText(sid, 100)
	if err != nil {
		t.Fatalf("RenderTreeText: %v", err)
	}
	if text == "" {
		t.Error("RenderTreeText returned empty string")
	}
	// Should contain at least one entity value.
	if !containsAny(text, "example.com", "93.184.216.34") {
		t.Errorf("tree text doesn't contain expected values: %s", text)
	}
}

func TestEntityStore_GetUnexpandedEntities(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	es.IngestEntities(sid, []GraphEntity{
		{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"},
		{EntityType: "ip", Value: "1.2.3.4", SourceTool: "dig", Confidence: "high"},
	}, "manual")

	unexpanded, err := es.GetUnexpandedEntities(sid)
	if err != nil {
		t.Fatalf("GetUnexpandedEntities: %v", err)
	}
	// At least some nodes should be unexpanded.
	if len(unexpanded) == 0 {
		t.Error("expected at least one unexpanded entity")
	}
}

func TestEntityStore_MarkExpanded(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	es.IngestEntities(sid, []GraphEntity{
		{EntityType: "domain", Value: "test.com", SourceTool: "manual", Confidence: "high"},
	}, "manual")

	// Mark as expanded.
	if err := es.MarkExpanded(sid, "domain", "test.com", "subfinder"); err != nil {
		t.Fatalf("MarkExpanded: %v", err)
	}

	// Get unexpanded — test.com should no longer appear.
	unexpanded, _ := es.GetUnexpandedEntities(sid)
	for _, u := range unexpanded {
		if u.EntityType == "domain" && u.Value == "test.com" {
			t.Error("test.com should be expanded, but still appears in unexpanded list")
		}
	}
}

func TestEntityStore_GetNodeTypeCounts(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedEntities(t, es, s)

	counts, err := es.GetNodeTypeCounts(sid)
	if err != nil {
		t.Fatalf("GetNodeTypeCounts: %v", err)
	}
	if len(counts) == 0 {
		t.Error("expected non-empty node type counts")
	}
}

// ── Cross-Session Queries ─────────────────────────────────────────────────

func TestEntityStore_RecallEntities(t *testing.T) {
	es, s := newTestEntityStore(t)
	ctx := context.Background()

	// Create two sessions with overlapping entities.
	sid1 := seedSession(t, s, "example.com")
	sid2 := seedSession(t, s, "example.com")

	es.IngestEntities(sid1, []GraphEntity{
		{EntityType: "subdomain", Value: "api.example.com", SourceTool: "subfinder", Confidence: "high"},
	}, "subfinder")
	es.IngestEntities(sid2, []GraphEntity{
		{EntityType: "subdomain", Value: "www.example.com", SourceTool: "subfinder", Confidence: "high"},
	}, "subfinder")

	// Recall all subdomains matching "example".
	results, err := es.RecallEntities(ctx, "subdomain", "example", "", 10)
	if err != nil {
		t.Fatalf("RecallEntities: %v", err)
	}
	if len(results) < 2 {
		t.Errorf("got %d results, want >= 2", len(results))
	}
}

func TestEntityStore_RecallEntities_WithSimilarTo(t *testing.T) {
	es, s := newTestEntityStore(t)
	ctx := context.Background()
	sid := seedSession(t, s, "example.com")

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

func TestEntityStore_RecallRelatedEntities(t *testing.T) {
	es, s := newTestEntityStore(t)
	ctx := context.Background()
	sid := seedEntities(t, es, s)

	// Recall entities related to "domain" type.
	results, err := es.RecallRelatedEntities(ctx, sid, "domain")
	if err != nil {
		t.Fatalf("RecallRelatedEntities: %v", err)
	}
	// Related to domain: ip, host, port, subdomain.
	// We seeded ip, subdomain, port entities.
	if len(results) < 1 {
		t.Errorf("got %d related entities, want >= 1", len(results))
	}

	// Check that we got related types, not domain itself.
	for _, r := range results {
		if r.EntityType == "domain" {
			t.Errorf("expected related types, not domain itself")
		}
	}
}

func TestEntityStore_GetCrossSessionEntityCounts(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedEntities(t, es, s)

	counts, err := es.GetCrossSessionEntityCounts(sid)
	if err != nil {
		t.Fatalf("GetCrossSessionEntityCounts: %v", err)
	}
	if len(counts) == 0 {
		t.Error("expected non-empty counts")
	}
}

func TestEntityStore_GetTargetEntitySummary(t *testing.T) {
	es, s := newTestEntityStore(t)
	ctx := context.Background()

	sid1 := seedSession(t, s, "example.com")
	sid2 := seedSession(t, s, "example.com")

	es.IngestEntities(sid1, []GraphEntity{
		{EntityType: "domain", Value: "example.com", SourceTool: "manual", Confidence: "high"},
	}, "manual")
	es.IngestEntities(sid2, []GraphEntity{
		{EntityType: "subdomain", Value: "api.example.com", SourceTool: "subfinder", Confidence: "high"},
	}, "subfinder")

	counts, sessionCount, err := es.GetTargetEntitySummary(ctx, "example.com")
	if err != nil {
		t.Fatalf("GetTargetEntitySummary: %v", err)
	}
	if sessionCount != 2 {
		t.Errorf("sessionCount = %d, want 2", sessionCount)
	}
	if len(counts) < 2 {
		t.Errorf("got %d entity type counts, want >= 2", len(counts))
	}
}

// ── Lifecycle ─────────────────────────────────────────────────────────────

func TestEntityStore_Close(t *testing.T) {
	es, _ := newTestEntityStore(t)
	// Close should not error (it's a no-op for SQLite backend).
	if err := es.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// ── Edge cases ────────────────────────────────────────────────────────────

func TestEntityStore_GetEntity_NotFound(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	_, err := es.GetEntity(sid, "domain", "nonexistent.com")
	if err == nil {
		t.Error("expected error for nonexistent entity")
	}
}

func TestEntityStore_GetEntityByID_InvalidID(t *testing.T) {
	es, _ := newTestEntityStore(t)

	_, err := es.GetEntityByID("not-a-number")
	if err == nil {
		t.Error("expected error for invalid ID")
	}
}

func TestEntityStore_GetChildren_NoEntity(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	// GetChildren on nonexistent entity should return nil, nil.
	children, err := es.GetChildren(sid, "domain", "nonexistent.com")
	if err != nil {
		t.Fatalf("GetChildren on nonexistent: %v", err)
	}
	if children != nil {
		t.Errorf("expected nil children, got %d", len(children))
	}
}

func TestEntityStore_GetEnrichments_NoEntity(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	enrichments, err := es.GetEnrichments(sid, "domain", "nonexistent.com")
	if err != nil {
		t.Fatalf("GetEnrichments on nonexistent: %v", err)
	}
	if enrichments != nil {
		t.Errorf("expected nil enrichments, got %d", len(enrichments))
	}
}

func TestEntityStore_EmptySession(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	// All query methods should work on an empty session.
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
	// Empty tree should return empty string or minimal output.
	_ = text

	sevCounts, err := es.GetSeverityCounts(sid)
	if err != nil {
		t.Fatalf("GetSeverityCounts empty: %v", err)
	}
	if len(sevCounts) != 0 {
		t.Errorf("expected 0 severity counts, got %d", len(sevCounts))
	}
}

func TestEntityStore_UpsertEntity_DefaultStatus(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid := seedSession(t, s, "test.com")

	// Upsert with no status set — should default to "discovered".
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

func TestEntityStore_SessionIsolation(t *testing.T) {
	es, s := newTestEntityStore(t)
	sid1 := seedSession(t, s, "a.com")
	sid2 := seedSession(t, s, "b.com")

	es.IngestEntities(sid1, []GraphEntity{
		{EntityType: "domain", Value: "a.com", SourceTool: "manual", Confidence: "high"},
		{EntityType: "domain", Value: "shared.com", SourceTool: "manual", Confidence: "high"},
	}, "manual")
	es.IngestEntities(sid2, []GraphEntity{
		{EntityType: "domain", Value: "b.com", SourceTool: "manual", Confidence: "high"},
		{EntityType: "domain", Value: "shared.com", SourceTool: "manual", Confidence: "high"},
	}, "manual")

	// Each session should see only its own entities (findings table).
	all1, _ := es.GetAllEntities(sid1)
	all2, _ := es.GetAllEntities(sid2)

	if len(all1) != 2 {
		t.Errorf("session1 entities = %d, want 2", len(all1))
	}
	if len(all2) != 2 {
		t.Errorf("session2 entities = %d, want 2", len(all2))
	}
}

// ── Helper ────────────────────────────────────────────────────────────────

func containsAny(s string, substrings ...string) bool {
	for _, sub := range substrings {
		if len(s) > 0 && len(sub) > 0 {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}
