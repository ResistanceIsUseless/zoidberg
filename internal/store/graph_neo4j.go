package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// neo4jEntityStore implements EntityStore using Neo4j as the graph backend.
// Requires a running Neo4j 5.x instance (Docker: neo4j:5-community).
//
// Graph model:
//   - Entity nodes use typed labels (:Domain, :Subdomain, :IP, :Port, etc.)
//   - All nodes carry session_id, entity_type, value as properties
//   - Hierarchy via :HAS_CHILD relationships
//   - Typed relationships via :RELATED_TO with rel_type property, or named rels
//   - Enrichments stored as :Enrichment nodes linked via :ENRICHED_BY
//   - "Expanded" tracking for tree operations stored as node property
type neo4jEntityStore struct {
	driver neo4j.DriverWithContext
	dbName string // Neo4j database name (empty = default)
}

// ── Label mapping ─────────────────────────────────────────────────────────

// neo4jLabel returns the Neo4j node label for a given entity type.
// Known types get a PascalCase label; unknowns get :Entity.
var neo4jLabelMap = map[string]string{
	"domain":           "Domain",
	"subdomain":        "Subdomain",
	"ip":               "IP",
	"port":             "Port",
	"url":              "URL",
	"service":          "Service",
	"endpoint":         "Endpoint",
	"technology":       "Technology",
	"tls_endpoint":     "TLSEndpoint",
	"vulnerability":    "Vulnerability",
	"secret":           "Secret",
	"misconfiguration": "Misconfiguration",
	"info_disclosure":  "InfoDisclosure",
	"infrastructure":   "Infrastructure",
	"config_leak":      "ConfigLeak",
	"fingerprint":      "Fingerprint",
	"source_file":      "SourceFile",
	"dependency":       "Dependency",
	"other":            "Entity",
}

func neo4jLabel(entityType string) string {
	if l, ok := neo4jLabelMap[entityType]; ok {
		return l
	}
	return "Entity"
}

// ── Constructor ───────────────────────────────────────────────────────────

// newNeo4jEntityStore creates a new Neo4j-backed EntityStore.
// Connects to the Neo4j instance and creates constraints/indexes.
func newNeo4jEntityStore(cfg config.Neo4jConfig) (*neo4jEntityStore, error) {
	if cfg.URI == "" {
		return nil, fmt.Errorf("neo4j: URI is required (e.g. bolt://localhost:7687)")
	}

	auth := neo4j.NoAuth()
	if cfg.Username != "" {
		auth = neo4j.BasicAuth(cfg.Username, cfg.Password, "")
	}

	driver, err := neo4j.NewDriverWithContext(cfg.URI, auth)
	if err != nil {
		return nil, fmt.Errorf("neo4j: create driver: %w", err)
	}

	// Verify connectivity.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := driver.VerifyConnectivity(ctx); err != nil {
		driver.Close(ctx)
		return nil, fmt.Errorf("neo4j: failed to connect to %s: %w", cfg.URI, err)
	}

	store := &neo4jEntityStore{
		driver: driver,
		dbName: cfg.Database,
	}

	// Create schema constraints and indexes.
	if err := store.initSchema(ctx); err != nil {
		driver.Close(ctx)
		return nil, fmt.Errorf("neo4j: schema init: %w", err)
	}

	return store, nil
}

// initSchema creates uniqueness constraints and indexes.
func (n *neo4jEntityStore) initSchema(ctx context.Context) error {
	session := n.session(ctx)
	defer session.Close(ctx)

	// Uniqueness constraint per label on (session_id, value).
	constraintLabels := []string{
		"Domain", "Subdomain", "IP", "Port", "URL", "Service",
		"Endpoint", "Technology", "TLSEndpoint", "Vulnerability",
		"Secret", "Misconfiguration", "InfoDisclosure", "Infrastructure",
		"ConfigLeak", "Fingerprint", "SourceFile", "Dependency", "Entity",
	}
	for _, label := range constraintLabels {
		cypher := fmt.Sprintf(
			`CREATE CONSTRAINT IF NOT EXISTS FOR (n:%s) REQUIRE (n.session_id, n.value) IS UNIQUE`,
			label,
		)
		if _, err := session.Run(ctx, cypher, nil); err != nil {
			return fmt.Errorf("constraint %s: %w", label, err)
		}
	}

	// Index on session_id for fast session-scoped queries.
	// We create a range index on each label's session_id.
	for _, label := range constraintLabels {
		cypher := fmt.Sprintf(
			`CREATE INDEX IF NOT EXISTS FOR (n:%s) ON (n.session_id)`,
			label,
		)
		if _, err := session.Run(ctx, cypher, nil); err != nil {
			// Non-fatal — index may already exist.
			_ = err
		}
	}

	// Enrichment node constraint.
	_, err := session.Run(ctx,
		`CREATE CONSTRAINT IF NOT EXISTS FOR (en:Enrichment) REQUIRE (en.entity_id, en.technique, en.tool) IS UNIQUE`,
		nil,
	)
	return err
}

// session opens a new Neo4j session with the configured database.
func (n *neo4jEntityStore) session(ctx context.Context) neo4j.SessionWithContext {
	cfg := neo4j.SessionConfig{
		AccessMode: neo4j.AccessModeWrite,
	}
	if n.dbName != "" {
		cfg.DatabaseName = n.dbName
	}
	return n.driver.NewSession(ctx, cfg)
}

// ── Helpers ───────────────────────────────────────────────────────────────

// nodeToGraphEntity converts a Neo4j node record to a GraphEntity.
func nodeToGraphEntity(record *neo4j.Record, nodeKey string) (*GraphEntity, error) {
	raw, found := record.Get(nodeKey)
	if !found || raw == nil {
		return nil, fmt.Errorf("node key %q not in record", nodeKey)
	}
	node, ok := raw.(neo4j.Node)
	if !ok {
		return nil, fmt.Errorf("expected Node for key %q, got %T", nodeKey, raw)
	}
	return nodePropsToGraphEntity(node), nil
}

func nodePropsToGraphEntity(node neo4j.Node) *GraphEntity {
	props := node.Props
	ge := &GraphEntity{
		ID:         node.ElementId,
		SessionID:  propString(props, "session_id"),
		EntityType: propString(props, "entity_type"),
		Value:      propString(props, "value"),
		SourceTool: propString(props, "source_tool"),
		Confidence: propString(props, "confidence"),
		Severity:   propString(props, "severity"),
		Status:     propString(props, "status"),
		ParentID:   propString(props, "parent_id"),
		ParentType: propString(props, "parent_type"),
	}

	if t, ok := props["first_seen"]; ok {
		if ts, ok := t.(time.Time); ok {
			ge.FirstSeen = ts
		}
	}
	if t, ok := props["last_seen"]; ok {
		if ts, ok := t.(time.Time); ok {
			ge.LastSeen = ts
		}
	}

	// Extract attrs from all remaining properties.
	ge.Attrs = make(map[string]interface{})
	reserved := map[string]bool{
		"session_id": true, "entity_type": true, "value": true,
		"source_tool": true, "confidence": true, "severity": true,
		"status": true, "parent_id": true, "parent_type": true,
		"first_seen": true, "last_seen": true, "expanded": true,
		"expanded_by": true,
	}
	for k, v := range props {
		if !reserved[k] {
			ge.Attrs[k] = v
		}
	}
	if len(ge.Attrs) == 0 {
		ge.Attrs = nil
	}

	return ge
}

func propString(props map[string]any, key string) string {
	if v, ok := props[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func propBool(props map[string]any, key string) bool {
	if v, ok := props[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func propInt64(props map[string]any, key string) int64 {
	if v, ok := props[key]; ok {
		switch i := v.(type) {
		case int64:
			return i
		case float64:
			return int64(i)
		}
	}
	return 0
}

// entityProps builds the property map for a GraphEntity node.
func entityProps(sessionID string, entity *GraphEntity) map[string]any {
	status := entity.Status
	if status == "" {
		status = "discovered"
	}
	confidence := entity.Confidence
	if confidence == "" {
		confidence = "medium"
	}

	props := map[string]any{
		"session_id":  sessionID,
		"entity_type": entity.EntityType,
		"value":       entity.Value,
		"source_tool": entity.SourceTool,
		"confidence":  confidence,
		"status":      status,
	}
	if entity.Severity != "" {
		props["severity"] = entity.Severity
	}
	if entity.ParentID != "" {
		props["parent_id"] = entity.ParentID
	}
	if entity.ParentType != "" {
		props["parent_type"] = entity.ParentType
	}

	// Flatten attrs into top-level properties.
	for k, v := range entity.Attrs {
		if _, reserved := props[k]; !reserved {
			props[k] = v
		}
	}

	return props
}

// collectEntities reads all records from a result and converts to GraphEntity slice.
func collectEntities(ctx context.Context, result neo4j.ResultWithContext) ([]GraphEntity, error) {
	var entities []GraphEntity
	for result.Next(ctx) {
		ge, err := nodeToGraphEntity(result.Record(), "e")
		if err != nil {
			continue
		}
		entities = append(entities, *ge)
	}
	return entities, result.Err()
}

// ── Entity CRUD ───────────────────────────────────────────────────────────

func (n *neo4jEntityStore) UpsertEntity(sessionID string, entity *GraphEntity) (string, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entity.EntityType)
	props := entityProps(sessionID, entity)
	now := time.Now().UTC()

	// MERGE on (session_id, value) with the typed label.
	cypher := fmt.Sprintf(`
		MERGE (e:%s {session_id: $sid, value: $val})
		ON CREATE SET e += $props, e.first_seen = $now, e.last_seen = $now
		ON MATCH SET e += $props, e.last_seen = $now
		RETURN elementId(e) AS id
	`, label)

	result, err := session.Run(ctx, cypher, map[string]any{
		"sid":   sessionID,
		"val":   entity.Value,
		"props": props,
		"now":   now,
	})
	if err != nil {
		return "", fmt.Errorf("neo4j UpsertEntity: %w", err)
	}

	if result.Next(ctx) {
		id, _ := result.Record().Get("id")
		if idStr, ok := id.(string); ok {
			return idStr, nil
		}
	}
	return "", fmt.Errorf("neo4j UpsertEntity: no id returned")
}

func (n *neo4jEntityStore) UpsertEntities(sessionID string, entities []GraphEntity) ([]string, error) {
	ids := make([]string, len(entities))
	for i, ge := range entities {
		id, err := n.UpsertEntity(sessionID, &ge)
		if err != nil {
			return nil, fmt.Errorf("upsert entity %d (%s:%s): %w", i, ge.EntityType, ge.Value, err)
		}
		ids[i] = id
	}
	return ids, nil
}

func (n *neo4jEntityStore) GetEntity(sessionID, entityType, value string) (*GraphEntity, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entityType)
	cypher := fmt.Sprintf(`
		MATCH (e:%s {session_id: $sid, value: $val})
		RETURN e
	`, label)

	result, err := session.Run(ctx, cypher, map[string]any{
		"sid": sessionID,
		"val": value,
	})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetEntity: %w", err)
	}
	if result.Next(ctx) {
		return nodeToGraphEntity(result.Record(), "e")
	}
	return nil, fmt.Errorf("entity not found: %s/%s in session %s", entityType, value, sessionID)
}

func (n *neo4jEntityStore) GetEntityByID(id string) (*GraphEntity, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	result, err := session.Run(ctx,
		`MATCH (e) WHERE elementId(e) = $id RETURN e`,
		map[string]any{"id": id},
	)
	if err != nil {
		return nil, fmt.Errorf("neo4j GetEntityByID: %w", err)
	}
	if result.Next(ctx) {
		return nodeToGraphEntity(result.Record(), "e")
	}
	return nil, fmt.Errorf("entity not found: id=%s", id)
}

func (n *neo4jEntityStore) UpdateAttrs(sessionID, entityType, value string, newAttrs map[string]interface{}) error {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entityType)
	cypher := fmt.Sprintf(`
		MATCH (e:%s {session_id: $sid, value: $val})
		SET e += $attrs, e.last_seen = $now
	`, label)

	_, err := session.Run(ctx, cypher, map[string]any{
		"sid":   sessionID,
		"val":   value,
		"attrs": newAttrs,
		"now":   time.Now().UTC(),
	})
	return err
}

func (n *neo4jEntityStore) UpdateStatus(sessionID, entityType, value string, status string) error {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entityType)
	cypher := fmt.Sprintf(`
		MATCH (e:%s {session_id: $sid, value: $val})
		SET e.status = $status, e.last_seen = $now
	`, label)

	_, err := session.Run(ctx, cypher, map[string]any{
		"sid":    sessionID,
		"val":    value,
		"status": status,
		"now":    time.Now().UTC(),
	})
	return err
}

// ── Relationships ─────────────────────────────────────────────────────────

func (n *neo4jEntityStore) LinkParent(sessionID, childType, childValue, parentType, parentValue string) error {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	childLabel := neo4jLabel(childType)
	parentLabel := neo4jLabel(parentType)

	// Create :HAS_CHILD from parent to child, and set parent_id/parent_type on child.
	cypher := fmt.Sprintf(`
		MATCH (parent:%s {session_id: $sid, value: $pval})
		MATCH (child:%s {session_id: $sid, value: $cval})
		SET child.parent_id = elementId(parent), child.parent_type = $ptype
		MERGE (parent)-[:HAS_CHILD]->(child)
	`, parentLabel, childLabel)

	_, err := session.Run(ctx, cypher, map[string]any{
		"sid":   sessionID,
		"pval":  parentValue,
		"cval":  childValue,
		"ptype": parentType,
	})
	return err
}

func (n *neo4jEntityStore) LinkEntities(sessionID, fromType, fromValue, relType, toType, toValue string, props map[string]interface{}) error {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	fromLabel := neo4jLabel(fromType)
	toLabel := neo4jLabel(toType)

	// Use a parameterized relationship type. Neo4j doesn't support parameterized
	// rel types directly, so we use APOC-free approach: create a generic :RELATED_TO
	// with a rel_type property if the type is dynamic.
	// For known relationship types, use the actual type.
	knownRels := map[string]bool{
		"HAS_SUBDOMAIN": true, "RESOLVES_TO": true, "HAS_PORT": true,
		"SERVES": true, "HAS_SERVICE": true, "HAS_FINDING": true,
		"DISCOVERED": true, "PTR_RESOLVES": true, "REFERENCES_HOST": true,
	}

	var cypher string
	if knownRels[relType] {
		cypher = fmt.Sprintf(`
			MATCH (a:%s {session_id: $sid, value: $fval})
			MATCH (b:%s {session_id: $sid, value: $tval})
			MERGE (a)-[r:%s]->(b)
			SET r += $props
		`, fromLabel, toLabel, relType)
	} else {
		// Fallback: generic RELATED_TO with rel_type property.
		cypher = fmt.Sprintf(`
			MATCH (a:%s {session_id: $sid, value: $fval})
			MATCH (b:%s {session_id: $sid, value: $tval})
			MERGE (a)-[r:RELATED_TO {rel_type: $rtype}]->(b)
			SET r += $props
		`, fromLabel, toLabel)
	}

	params := map[string]any{
		"sid":   sessionID,
		"fval":  fromValue,
		"tval":  toValue,
		"rtype": relType,
		"props": props,
	}
	if props == nil {
		params["props"] = map[string]any{}
	}

	_, err := session.Run(ctx, cypher, params)
	return err
}

func (n *neo4jEntityStore) GetChildren(sessionID, entityType, value string) ([]GraphEntity, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entityType)
	cypher := fmt.Sprintf(`
		MATCH (parent:%s {session_id: $sid, value: $val})-[:HAS_CHILD]->(e)
		RETURN e ORDER BY e.entity_type, e.first_seen
	`, label)

	result, err := session.Run(ctx, cypher, map[string]any{
		"sid": sessionID,
		"val": value,
	})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetChildren: %w", err)
	}
	return collectEntities(ctx, result)
}

func (n *neo4jEntityStore) GetParent(sessionID, entityType, value string) (*GraphEntity, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entityType)
	cypher := fmt.Sprintf(`
		MATCH (parent)-[:HAS_CHILD]->(child:%s {session_id: $sid, value: $val})
		RETURN parent AS e LIMIT 1
	`, label)

	result, err := session.Run(ctx, cypher, map[string]any{
		"sid": sessionID,
		"val": value,
	})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetParent: %w", err)
	}
	if result.Next(ctx) {
		return nodeToGraphEntity(result.Record(), "e")
	}
	return nil, nil // root entity
}

func (n *neo4jEntityStore) GetSiblings(sessionID, entityType, value string, limit int) ([]GraphEntity, error) {
	if limit <= 0 {
		limit = 10
	}
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entityType)
	cypher := fmt.Sprintf(`
		MATCH (parent)-[:HAS_CHILD]->(me:%s {session_id: $sid, value: $val})
		MATCH (parent)-[:HAS_CHILD]->(e)
		WHERE e.value <> $val
		RETURN e ORDER BY e.entity_type, e.first_seen
		LIMIT $limit
	`, label)

	result, err := session.Run(ctx, cypher, map[string]any{
		"sid":   sessionID,
		"val":   value,
		"limit": int64(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetSiblings: %w", err)
	}
	return collectEntities(ctx, result)
}

// ── Enrichment Tracking ───────────────────────────────────────────────────

func (n *neo4jEntityStore) RecordEnrichment(sessionID string, rec *EnrichmentRecord) error {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(rec.EntityType)
	now := time.Now().UTC()

	cypher := fmt.Sprintf(`
		MATCH (e:%s {session_id: $sid, value: $val})
		MERGE (en:Enrichment {entity_id: elementId(e), technique: $tech, tool: $tool})
		ON CREATE SET en.session_id = $sid, en.entity_type = $etype, en.entity_value = $val,
		              en.status = $status, en.findings_count = $fc, en.notes = $notes,
		              en.created_at = $now
		ON MATCH SET  en.status = $status, en.findings_count = $fc, en.notes = $notes
		MERGE (e)-[:ENRICHED_BY]->(en)
	`, label)

	_, err := session.Run(ctx, cypher, map[string]any{
		"sid":    sessionID,
		"val":    rec.EntityValue,
		"etype":  rec.EntityType,
		"tech":   rec.Technique,
		"tool":   rec.Tool,
		"status": rec.Status,
		"fc":     int64(rec.FindingsCount),
		"notes":  rec.Notes,
		"now":    now,
	})
	return err
}

func (n *neo4jEntityStore) CompleteEnrichment(sessionID, entityType, value, technique, tool string, findingsCount int, notes string) error {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entityType)
	now := time.Now().UTC()

	cypher := fmt.Sprintf(`
		MATCH (e:%s {session_id: $sid, value: $val})-[:ENRICHED_BY]->(en:Enrichment {technique: $tech, tool: $tool})
		SET en.status = 'complete', en.findings_count = $fc, en.notes = $notes, en.completed_at = $now
	`, label)

	_, err := session.Run(ctx, cypher, map[string]any{
		"sid":   sessionID,
		"val":   value,
		"tech":  technique,
		"tool":  tool,
		"fc":    int64(findingsCount),
		"notes": notes,
		"now":   now,
	})
	return err
}

func (n *neo4jEntityStore) FailEnrichment(sessionID, entityType, value, technique, tool, reason string) error {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entityType)
	now := time.Now().UTC()

	cypher := fmt.Sprintf(`
		MATCH (e:%s {session_id: $sid, value: $val})-[:ENRICHED_BY]->(en:Enrichment {technique: $tech, tool: $tool})
		SET en.status = 'failed', en.notes = $reason, en.completed_at = $now
	`, label)

	_, err := session.Run(ctx, cypher, map[string]any{
		"sid":    sessionID,
		"val":    value,
		"tech":   technique,
		"tool":   tool,
		"reason": reason,
		"now":    now,
	})
	return err
}

func (n *neo4jEntityStore) GetEnrichments(sessionID, entityType, value string) ([]EnrichmentRecord, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entityType)
	cypher := fmt.Sprintf(`
		MATCH (e:%s {session_id: $sid, value: $val})-[:ENRICHED_BY]->(en:Enrichment)
		RETURN en ORDER BY en.created_at
	`, label)

	result, err := session.Run(ctx, cypher, map[string]any{
		"sid": sessionID,
		"val": value,
	})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetEnrichments: %w", err)
	}

	var records []EnrichmentRecord
	for result.Next(ctx) {
		raw, _ := result.Record().Get("en")
		node, ok := raw.(neo4j.Node)
		if !ok {
			continue
		}
		p := node.Props
		rec := EnrichmentRecord{
			EntityID:      propString(p, "entity_id"),
			EntityType:    propString(p, "entity_type"),
			EntityValue:   propString(p, "entity_value"),
			SessionID:     propString(p, "session_id"),
			Technique:     propString(p, "technique"),
			Tool:          propString(p, "tool"),
			Status:        propString(p, "status"),
			FindingsCount: int(propInt64(p, "findings_count")),
			Notes:         propString(p, "notes"),
		}
		if t, ok := p["created_at"]; ok {
			if ts, ok := t.(time.Time); ok {
				rec.CreatedAt = ts
			}
		}
		if t, ok := p["completed_at"]; ok {
			if ts, ok := t.(time.Time); ok {
				rec.CompletedAt = &ts
			}
		}
		records = append(records, rec)
	}
	return records, result.Err()
}

func (n *neo4jEntityStore) GetCompletedTechniques(sessionID, entityType, value string) (map[string]bool, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entityType)
	cypher := fmt.Sprintf(`
		MATCH (e:%s {session_id: $sid, value: $val})-[:ENRICHED_BY]->(en:Enrichment)
		WHERE en.status IN ['complete', 'running', 'skipped']
		RETURN en.technique AS technique
	`, label)

	result, err := session.Run(ctx, cypher, map[string]any{
		"sid": sessionID,
		"val": value,
	})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetCompletedTechniques: %w", err)
	}

	completed := make(map[string]bool)
	for result.Next(ctx) {
		tech, _ := result.Record().Get("technique")
		if s, ok := tech.(string); ok {
			completed[s] = true
		}
	}
	return completed, result.Err()
}

func (n *neo4jEntityStore) FindEnrichmentGaps(sessionID string, techniqueMap map[string][]string, limit int) ([]EnrichmentGap, error) {
	if limit <= 0 {
		limit = 20
	}
	if len(techniqueMap) == 0 {
		return nil, nil
	}

	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	var gaps []EnrichmentGap

	// One query per entity type (using label index), with UNWIND over techniques.
	// This reduces N queries (one per entityType×technique pair) to M queries
	// (one per entity type). Typical M ≈ 4-6 vs N ≈ 15-30.
	for entityType, techniques := range techniqueMap {
		if len(techniques) == 0 {
			continue
		}
		label := neo4jLabel(entityType)
		cypher := fmt.Sprintf(`
			UNWIND $techniques AS tech
			MATCH (e:%s {session_id: $sid})
			WHERE e.status <> 'dead'
			  AND NOT EXISTS {
			    MATCH (e)-[:ENRICHED_BY]->(en:Enrichment {technique: tech})
			    WHERE en.status IN ['complete', 'running', 'skipped']
			  }
			RETURN elementId(e) AS eid, e.entity_type AS etype, e.value AS val,
			       e.parent_id AS pid, e.annotation_priority AS apri, tech AS technique
			ORDER BY CASE WHEN e.annotation_priority = 'high' THEN 0 ELSE 1 END, e.value
			LIMIT $limit
		`, label)

		result, err := session.Run(ctx, cypher, map[string]any{
			"sid":        sessionID,
			"techniques": techniques,
			"limit":      int64(limit),
		})
		if err != nil {
			continue
		}

		for result.Next(ctx) {
			rec := result.Record()
			eid, _ := rec.Get("eid")
			etype, _ := rec.Get("etype")
			val, _ := rec.Get("val")
			pid, _ := rec.Get("pid")
			apri, _ := rec.Get("apri")
			tech, _ := rec.Get("technique")

			gap := EnrichmentGap{
				EntityType:         stringVal(etype),
				Value:              stringVal(val),
				ParentID:           stringVal(pid),
				Technique:          stringVal(tech),
				AnnotationPriority: stringVal(apri),
			}
			if s, ok := eid.(string); ok {
				gap.EntityID = s
			}
			gaps = append(gaps, gap)
		}
	}

	// Sort: high priority first, then by breadth-first entity ordering.
	typePriority := map[string]int{
		"domain": 0, "subdomain": 1, "ip": 2, "cidr": 2,
		"url": 3, "endpoint": 4, "parameter": 5,
	}
	sort.Slice(gaps, func(i, j int) bool {
		// High-priority annotations first.
		ai := 1
		if gaps[i].AnnotationPriority == "high" {
			ai = 0
		}
		aj := 1
		if gaps[j].AnnotationPriority == "high" {
			aj = 0
		}
		if ai != aj {
			return ai < aj
		}
		// Then by entity type priority.
		pi := 6
		if p, ok := typePriority[gaps[i].EntityType]; ok {
			pi = p
		}
		pj := 6
		if p, ok := typePriority[gaps[j].EntityType]; ok {
			pj = p
		}
		if pi != pj {
			return pi < pj
		}
		return gaps[i].EntityID < gaps[j].EntityID
	})

	if len(gaps) > limit {
		gaps = gaps[:limit]
	}
	return gaps, nil
}

func stringVal(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

// ── Queries ───────────────────────────────────────────────────────────────

func (n *neo4jEntityStore) GetEntityCounts(sessionID string) ([]EntityCountItem, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	result, err := session.Run(ctx, `
		MATCH (e {session_id: $sid})
		WHERE e.entity_type IS NOT NULL
		RETURN e.entity_type AS etype, count(e) AS cnt
		ORDER BY cnt DESC
	`, map[string]any{"sid": sessionID})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetEntityCounts: %w", err)
	}

	var counts []EntityCountItem
	for result.Next(ctx) {
		rec := result.Record()
		etype, _ := rec.Get("etype")
		cnt, _ := rec.Get("cnt")
		counts = append(counts, EntityCountItem{
			EntityType: stringVal(etype),
			Count:      int(cnt.(int64)),
		})
	}
	return counts, result.Err()
}

func (n *neo4jEntityStore) GetEntityCountsByStatus(sessionID string) ([]EntityStatusCount, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	result, err := session.Run(ctx, `
		MATCH (e {session_id: $sid})
		WHERE e.entity_type IS NOT NULL
		RETURN e.entity_type AS etype, e.status AS status, count(e) AS cnt
		ORDER BY etype
	`, map[string]any{"sid": sessionID})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetEntityCountsByStatus: %w", err)
	}

	// Aggregate by entity_type.
	byType := make(map[string]*EntityStatusCount)
	for result.Next(ctx) {
		rec := result.Record()
		etype, _ := rec.Get("etype")
		status, _ := rec.Get("status")
		cnt, _ := rec.Get("cnt")

		et := stringVal(etype)
		c, ok := byType[et]
		if !ok {
			c = &EntityStatusCount{EntityType: et}
			byType[et] = c
		}
		count := int(cnt.(int64))
		c.Total += count
		switch stringVal(status) {
		case "discovered":
			c.Discovered += count
		case "enriching":
			c.Enriching += count
		case "enriched":
			c.Enriched += count
		case "dead":
			c.Dead += count
		}
	}

	var counts []EntityStatusCount
	for _, c := range byType {
		counts = append(counts, *c)
	}
	sort.Slice(counts, func(i, j int) bool {
		return counts[i].EntityType < counts[j].EntityType
	})
	return counts, result.Err()
}

func (n *neo4jEntityStore) GetEntityValues(sessionID, entityType string, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 100
	}
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entityType)
	cypher := fmt.Sprintf(`
		MATCH (e:%s {session_id: $sid})
		RETURN e.value AS val ORDER BY e.first_seen
		LIMIT $limit
	`, label)

	result, err := session.Run(ctx, cypher, map[string]any{
		"sid":   sessionID,
		"limit": int64(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetEntityValues: %w", err)
	}

	var values []string
	for result.Next(ctx) {
		val, _ := result.Record().Get("val")
		values = append(values, stringVal(val))
	}
	return values, result.Err()
}

func (n *neo4jEntityStore) GetEntitiesByType(sessionID, entityType string, limit int) ([]GraphEntity, error) {
	if limit <= 0 {
		limit = 100
	}
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entityType)
	cypher := fmt.Sprintf(`
		MATCH (e:%s {session_id: $sid})
		RETURN e ORDER BY e.first_seen DESC
		LIMIT $limit
	`, label)

	result, err := session.Run(ctx, cypher, map[string]any{
		"sid":   sessionID,
		"limit": int64(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetEntitiesByType: %w", err)
	}
	return collectEntities(ctx, result)
}

func (n *neo4jEntityStore) GetAllEntities(sessionID string) ([]GraphEntity, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	result, err := session.Run(ctx, `
		MATCH (e {session_id: $sid})
		WHERE e.entity_type IS NOT NULL
		RETURN e ORDER BY e.entity_type, e.value
	`, map[string]any{"sid": sessionID})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetAllEntities: %w", err)
	}
	return collectEntities(ctx, result)
}

func (n *neo4jEntityStore) GetSeverityCounts(sessionID string) (map[string]int, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	result, err := session.Run(ctx, `
		MATCH (e:Vulnerability {session_id: $sid})
		WHERE e.severity IS NOT NULL AND e.severity <> ''
		RETURN e.severity AS sev, count(e) AS cnt
	`, map[string]any{"sid": sessionID})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetSeverityCounts: %w", err)
	}

	counts := make(map[string]int)
	for result.Next(ctx) {
		rec := result.Record()
		sev, _ := rec.Get("sev")
		cnt, _ := rec.Get("cnt")
		counts[stringVal(sev)] = int(cnt.(int64))
	}
	return counts, result.Err()
}

func (n *neo4jEntityStore) CountEntitiesFiltered(sessionID string, patterns []string) (map[string]int, error) {
	if len(patterns) == 0 {
		// No filter — return full counts as a map.
		items, err := n.GetEntityCounts(sessionID)
		if err != nil {
			return nil, err
		}
		m := make(map[string]int, len(items))
		for _, item := range items {
			m[item.EntityType] = item.Count
		}
		return m, nil
	}

	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	// Neo4j doesn't support SQL GLOB, so we convert glob patterns to regex.
	var regexParts []string
	for _, p := range patterns {
		regexParts = append(regexParts, globToRegex(p))
	}
	regex := strings.Join(regexParts, "|")

	result, err := session.Run(ctx, `
		MATCH (e {session_id: $sid})
		WHERE e.entity_type IS NOT NULL AND e.value =~ $regex
		RETURN e.entity_type AS etype, count(e) AS cnt
	`, map[string]any{"sid": sessionID, "regex": regex})
	if err != nil {
		return nil, fmt.Errorf("neo4j CountEntitiesFiltered: %w", err)
	}

	counts := make(map[string]int)
	for result.Next(ctx) {
		rec := result.Record()
		etype, _ := rec.Get("etype")
		cnt, _ := rec.Get("cnt")
		counts[stringVal(etype)] = int(cnt.(int64))
	}
	return counts, result.Err()
}

func (n *neo4jEntityStore) EntitiesMatching(sessionID string, patterns []string) ([]string, error) {
	if len(patterns) == 0 {
		return nil, nil
	}

	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	var regexParts []string
	for _, p := range patterns {
		regexParts = append(regexParts, globToRegex(p))
	}
	regex := strings.Join(regexParts, "|")

	result, err := session.Run(ctx, `
		MATCH (e {session_id: $sid})
		WHERE e.value =~ $regex
		RETURN DISTINCT e.value AS val ORDER BY val
	`, map[string]any{"sid": sessionID, "regex": regex})
	if err != nil {
		return nil, fmt.Errorf("neo4j EntitiesMatching: %w", err)
	}

	var values []string
	for result.Next(ctx) {
		val, _ := result.Record().Get("val")
		values = append(values, stringVal(val))
	}
	return values, result.Err()
}

// globToRegex converts a glob pattern (with * and ?) to a Neo4j regex.
func globToRegex(glob string) string {
	// Escape regex special chars except * and ?.
	var b strings.Builder
	for _, c := range glob {
		switch c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteRune('.')
		case '.', '+', '^', '$', '(', ')', '[', ']', '{', '}', '|', '\\':
			b.WriteRune('\\')
			b.WriteRune(c)
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

func (n *neo4jEntityStore) GetHostnamesForIP(sessionID, ip string, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 20
	}
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	// Strategy 1: Follow relationships from IP to domains/subdomains.
	// Strategy 2: Co-occurrence by source_tool.
	result, err := session.Run(ctx, `
		MATCH (i:IP {session_id: $sid, value: $ip})
		OPTIONAL MATCH (d)-[:RESOLVES_TO]->(i) WHERE d.entity_type IN ['domain', 'subdomain']
		OPTIONAL MATCH (h)-[:HAS_CHILD*]->(i) WHERE h.entity_type IN ['domain', 'subdomain']
		WITH collect(DISTINCT d.value) + collect(DISTINCT h.value) AS hosts
		UNWIND hosts AS hostname
		WITH hostname WHERE hostname IS NOT NULL
		RETURN DISTINCT hostname LIMIT $limit
	`, map[string]any{
		"sid":   sessionID,
		"ip":    ip,
		"limit": int64(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetHostnamesForIP: %w", err)
	}

	var hostnames []string
	for result.Next(ctx) {
		h, _ := result.Record().Get("hostname")
		if s := stringVal(h); s != "" {
			hostnames = append(hostnames, s)
		}
	}

	// If graph traversal found nothing, try co-occurrence by source_tool.
	if len(hostnames) == 0 {
		result2, err := session.Run(ctx, `
			MATCH (i:IP {session_id: $sid, value: $ip})
			MATCH (h {session_id: $sid})
			WHERE h.entity_type IN ['domain', 'subdomain']
			  AND h.source_tool = i.source_tool
			RETURN DISTINCT h.value AS hostname LIMIT $limit
		`, map[string]any{
			"sid":   sessionID,
			"ip":    ip,
			"limit": int64(limit),
		})
		if err == nil {
			for result2.Next(ctx) {
				h, _ := result2.Record().Get("hostname")
				if s := stringVal(h); s != "" {
					hostnames = append(hostnames, s)
				}
			}
		}
	}

	return hostnames, nil
}

func (n *neo4jEntityStore) GetTargetAnnotations(sessionID string) ([]TargetAnnotationItem, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	// Annotations are stored as properties with "annotation:" prefix on entity nodes.
	// In Neo4j, we store annotation as a direct property: annotation, annotation_priority.
	result, err := session.Run(ctx, `
		MATCH (e {session_id: $sid})
		WHERE e.annotation IS NOT NULL AND e.annotation <> ''
		RETURN e.value AS val, e.annotation AS ann, COALESCE(e.confidence, '') AS pri
	`, map[string]any{"sid": sessionID})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetTargetAnnotations: %w", err)
	}

	var annotations []TargetAnnotationItem
	for result.Next(ctx) {
		rec := result.Record()
		val, _ := rec.Get("val")
		ann, _ := rec.Get("ann")
		pri, _ := rec.Get("pri")
		annotations = append(annotations, TargetAnnotationItem{
			Value:      stringVal(val),
			Annotation: stringVal(ann),
			Priority:   stringVal(pri),
		})
	}
	return annotations, result.Err()
}

func (n *neo4jEntityStore) CountEntitiesSince(sessionID string, runsBack int) (int, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	// Use first_seen timestamps. Since we don't have tool_runs in Neo4j,
	// we approximate by counting recently-created entities.
	// runsBack = 0 means "all entities", otherwise we estimate based on time.
	// For a faithful implementation, the caller should use the SQLite Store
	// to get the tool_run timestamps.
	if runsBack <= 0 {
		result, err := session.Run(ctx, `
			MATCH (e {session_id: $sid})
			WHERE e.entity_type IS NOT NULL
			RETURN count(e) AS cnt
		`, map[string]any{"sid": sessionID})
		if err != nil {
			return 0, err
		}
		if result.Next(ctx) {
			cnt, _ := result.Record().Get("cnt")
			return int(cnt.(int64)), nil
		}
		return 0, nil
	}

	// Approximate: count entities created in the last N*5 minutes.
	cutoff := time.Now().UTC().Add(-time.Duration(runsBack*5) * time.Minute)
	result, err := session.Run(ctx, `
		MATCH (e {session_id: $sid})
		WHERE e.entity_type IS NOT NULL AND e.first_seen >= $cutoff
		RETURN count(e) AS cnt
	`, map[string]any{"sid": sessionID, "cutoff": cutoff})
	if err != nil {
		return 0, err
	}
	if result.Next(ctx) {
		cnt, _ := result.Record().Get("cnt")
		return int(cnt.(int64)), nil
	}
	return 0, nil
}

// ── Tree Operations ───────────────────────────────────────────────────────

func (n *neo4jEntityStore) IngestEntities(sessionID string, entities []GraphEntity, sourceTool string) (int, error) {
	inserted := 0
	for i := range entities {
		entities[i].SourceTool = sourceTool
	}

	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	var errs []error
	for _, ge := range entities {
		label := neo4jLabel(ge.EntityType)
		props := entityProps(sessionID, &ge)
		now := time.Now().UTC()

		// MERGE — if it already exists, update last_seen only. Track if newly created.
		cypher := fmt.Sprintf(`
			MERGE (e:%s {session_id: $sid, value: $val})
			ON CREATE SET e += $props, e.first_seen = $now, e.last_seen = $now, e.expanded = false
			ON MATCH SET e.last_seen = $now
			RETURN CASE WHEN e.first_seen = $now THEN true ELSE false END AS created
		`, label)

		result, err := session.Run(ctx, cypher, map[string]any{
			"sid":   sessionID,
			"val":   ge.Value,
			"props": props,
			"now":   now,
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("MERGE %s %q: %w", ge.EntityType, ge.Value, err))
			continue
		}
		if result.Next(ctx) {
			created, _ := result.Record().Get("created")
			if b, ok := created.(bool); ok && b {
				inserted++
			}
		}

		// Build tree hierarchy based on entity type relationships.
		n.autoLinkParent(ctx, session, sessionID, &ge)
	}

	if len(errs) > 0 {
		return inserted, fmt.Errorf("IngestEntities: %d/%d failed: %w", len(errs), len(entities), errors.Join(errs...))
	}
	return inserted, nil
}

// autoLinkParent creates parent-child relationships based on entity type heuristics,
// mirroring IngestFindingsToTree logic from the SQLite backend.
func (n *neo4jEntityStore) autoLinkParent(ctx context.Context, session neo4j.SessionWithContext, sessionID string, ge *GraphEntity) {
	switch ge.EntityType {
	case "subdomain":
		// Link subdomain to parent domain.
		parts := strings.SplitN(ge.Value, ".", 2)
		if len(parts) == 2 {
			parentDomain := parts[1]
			session.Run(ctx, `
				MATCH (parent:Domain {session_id: $sid, value: $pval})
				MATCH (child:Subdomain {session_id: $sid, value: $cval})
				MERGE (parent)-[:HAS_CHILD]->(child)
				SET parent.expanded = true, parent.expanded_by = COALESCE(parent.expanded_by, $tool)
			`, map[string]any{
				"sid": sessionID, "pval": parentDomain,
				"cval": ge.Value, "tool": ge.SourceTool,
			})
		}
	case "port":
		// Port format "tcp:80" — link to IP parent.
		// Look for IPs in this session and link if found.
		session.Run(ctx, `
			MATCH (ip:IP {session_id: $sid})
			MATCH (port:Port {session_id: $sid, value: $val})
			WHERE NOT (ip)-[:HAS_CHILD]->(port)
			WITH ip, port LIMIT 1
			MERGE (ip)-[:HAS_CHILD]->(port)
			SET ip.expanded = true, ip.expanded_by = COALESCE(ip.expanded_by, $tool)
		`, map[string]any{
			"sid": sessionID, "val": ge.Value, "tool": ge.SourceTool,
		})
	case "service":
		// Service format "80:http" — link to port parent.
		parts := strings.SplitN(ge.Value, ":", 2)
		if len(parts) == 2 {
			portVal := "tcp:" + parts[0]
			session.Run(ctx, `
				MATCH (port:Port {session_id: $sid, value: $pval})
				MATCH (svc:Service {session_id: $sid, value: $sval})
				MERGE (port)-[:HAS_CHILD]->(svc)
				SET port.expanded = true, port.expanded_by = COALESCE(port.expanded_by, $tool)
			`, map[string]any{
				"sid": sessionID, "pval": portVal,
				"sval": ge.Value, "tool": ge.SourceTool,
			})
		}
	case "technology":
		// Technology format "service:tech" — link to service parent.
		parts := strings.SplitN(ge.Value, ":", 2)
		if len(parts) == 2 {
			session.Run(ctx, `
				MATCH (svc:Service {session_id: $sid})
				WHERE svc.value ENDS WITH $svcName
				MATCH (tech:Technology {session_id: $sid, value: $tval})
				WITH svc, tech LIMIT 1
				MERGE (svc)-[:HAS_CHILD]->(tech)
				SET svc.expanded = true, svc.expanded_by = COALESCE(svc.expanded_by, $tool)
			`, map[string]any{
				"sid": sessionID, "svcName": ":" + parts[0],
				"tval": ge.Value, "tool": ge.SourceTool,
			})
		}
	case "tls_endpoint":
		// TLS endpoint "host:port" — link to IP or port.
		parts := strings.SplitN(ge.Value, ":", 2)
		if len(parts) == 2 {
			session.Run(ctx, `
				MATCH (ip:IP {session_id: $sid, value: $host})
				MATCH (tls:TLSEndpoint {session_id: $sid, value: $val})
				MERGE (ip)-[:HAS_CHILD]->(tls)
			`, map[string]any{
				"sid": sessionID, "host": parts[0], "val": ge.Value,
			})
		}
	}
}

func (n *neo4jEntityStore) GetTree(sessionID string) ([]*GraphTreeNode, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	// Load all nodes for this session.
	result, err := session.Run(ctx, `
		MATCH (e {session_id: $sid})
		WHERE e.entity_type IS NOT NULL
		OPTIONAL MATCH (parent)-[:HAS_CHILD]->(e)
		RETURN e, elementId(e) AS eid, elementId(parent) AS pid
	`, map[string]any{"sid": sessionID})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetTree: %w", err)
	}

	type nodeInfo struct {
		node     *GraphTreeNode
		parentID string
	}

	nodes := make(map[string]*nodeInfo)
	for result.Next(ctx) {
		rec := result.Record()
		raw, _ := rec.Get("e")
		node, ok := raw.(neo4j.Node)
		if !ok {
			continue
		}
		eid, _ := rec.Get("eid")
		pid, _ := rec.Get("pid")

		gtn := &GraphTreeNode{
			ID:         stringVal(eid),
			EntityType: propString(node.Props, "entity_type"),
			Value:      propString(node.Props, "value"),
			Expanded:   propBool(node.Props, "expanded"),
			ExpandedBy: propString(node.Props, "expanded_by"),
			SourceTool: propString(node.Props, "source_tool"),
		}

		nodes[stringVal(eid)] = &nodeInfo{
			node:     gtn,
			parentID: stringVal(pid),
		}
	}

	// Build tree: wire children to parents.
	var roots []*GraphTreeNode
	for _, info := range nodes {
		if info.parentID == "" || info.parentID == "<nil>" {
			roots = append(roots, info.node)
		} else if parent, ok := nodes[info.parentID]; ok {
			parent.node.Children = append(parent.node.Children, info.node)
		} else {
			roots = append(roots, info.node)
		}
	}

	// Sort roots and children for deterministic output.
	sort.Slice(roots, func(i, j int) bool {
		if roots[i].EntityType != roots[j].EntityType {
			return roots[i].EntityType < roots[j].EntityType
		}
		return roots[i].Value < roots[j].Value
	})
	for _, info := range nodes {
		sort.Slice(info.node.Children, func(i, j int) bool {
			ci, cj := info.node.Children[i], info.node.Children[j]
			if ci.EntityType != cj.EntityType {
				return ci.EntityType < cj.EntityType
			}
			return ci.Value < cj.Value
		})
	}

	return roots, result.Err()
}

func (n *neo4jEntityStore) RenderTreeText(sessionID string, maxNodes int) (string, error) {
	if maxNodes <= 0 {
		maxNodes = 60
	}

	tree, err := n.GetTree(sessionID)
	if err != nil {
		return "", err
	}
	if len(tree) == 0 {
		return "", nil
	}

	var b strings.Builder
	count := 0
	truncated := false

	var walk func(node *GraphTreeNode, depth int)
	walk = func(node *GraphTreeNode, depth int) {
		if count >= maxNodes {
			truncated = true
			return
		}
		count++

		indent := strings.Repeat("  ", depth)
		marker := "○"
		if node.Expanded {
			marker = "✓"
		}
		src := ""
		if node.SourceTool != "" {
			src = " (" + node.SourceTool + ")"
		}
		fmt.Fprintf(&b, "%s%s %s: %s%s\n", indent, marker, node.EntityType, node.Value, src)

		for _, child := range node.Children {
			walk(child, depth+1)
		}
	}

	for _, root := range tree {
		walk(root, 0)
		if truncated {
			break
		}
	}

	if truncated {
		fmt.Fprintf(&b, "  ... (truncated at %d nodes)\n", maxNodes)
	}

	return b.String(), nil
}

func (n *neo4jEntityStore) GetUnexpandedEntities(sessionID string) ([]UnexpandedEntity, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	result, err := session.Run(ctx, `
		MATCH (e {session_id: $sid})
		WHERE e.entity_type IS NOT NULL AND (e.expanded IS NULL OR e.expanded = false)
		OPTIONAL MATCH (parent)-[:HAS_CHILD]->(e)
		RETURN elementId(e) AS eid, e.entity_type AS etype, e.value AS val,
		       elementId(parent) AS pid, parent.entity_type AS ptype, parent.value AS pval
		ORDER BY e.first_seen
	`, map[string]any{"sid": sessionID})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetUnexpandedEntities: %w", err)
	}

	var entities []UnexpandedEntity
	for result.Next(ctx) {
		rec := result.Record()
		eid, _ := rec.Get("eid")
		etype, _ := rec.Get("etype")
		val, _ := rec.Get("val")
		pid, _ := rec.Get("pid")
		ptype, _ := rec.Get("ptype")
		pval, _ := rec.Get("pval")

		entities = append(entities, UnexpandedEntity{
			ID:          stringVal(eid),
			EntityType:  stringVal(etype),
			Value:       stringVal(val),
			ParentID:    stringVal(pid),
			ParentType:  stringVal(ptype),
			ParentValue: stringVal(pval),
		})
	}
	return entities, result.Err()
}

func (n *neo4jEntityStore) GetNodeTypeCounts(sessionID string) (map[string]int, error) {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	result, err := session.Run(ctx, `
		MATCH (e {session_id: $sid})
		WHERE e.entity_type IS NOT NULL
		RETURN e.entity_type AS etype, count(e) AS cnt
	`, map[string]any{"sid": sessionID})
	if err != nil {
		return nil, fmt.Errorf("neo4j GetNodeTypeCounts: %w", err)
	}

	counts := make(map[string]int)
	for result.Next(ctx) {
		rec := result.Record()
		etype, _ := rec.Get("etype")
		cnt, _ := rec.Get("cnt")
		counts[stringVal(etype)] = int(cnt.(int64))
	}
	return counts, result.Err()
}

func (n *neo4jEntityStore) MarkExpanded(sessionID, entityType, value, tool string) error {
	ctx := context.Background()
	session := n.session(ctx)
	defer session.Close(ctx)

	label := neo4jLabel(entityType)
	cypher := fmt.Sprintf(`
		MATCH (e:%s {session_id: $sid, value: $val})
		SET e.expanded = true, e.expanded_by = $tool
	`, label)

	_, err := session.Run(ctx, cypher, map[string]any{
		"sid":  sessionID,
		"val":  value,
		"tool": tool,
	})
	return err
}

// ── Cross-Session Queries ─────────────────────────────────────────────────

func (n *neo4jEntityStore) RecallEntities(ctx context.Context, entityType, targetPattern, similarTo string, limit int) ([]GraphEntity, error) {
	if limit <= 0 {
		limit = 10
	}
	session := n.session(ctx)
	defer session.Close(ctx)

	// Build dynamic WHERE clauses.
	conditions := []string{"e.entity_type IS NOT NULL"}
	params := map[string]any{"limit": int64(limit)}

	if entityType != "" {
		conditions = append(conditions, "e.entity_type = $etype")
		params["etype"] = entityType
	}
	if targetPattern != "" {
		conditions = append(conditions, "e.session_id IN [(s) WHERE s.target CONTAINS $tpat | s.id]")
		// Since we don't have sessions in Neo4j, search by value containing the pattern.
		conditions = conditions[:len(conditions)-1] // remove the complex one
		conditions = append(conditions, "e.value CONTAINS $tpat")
		params["tpat"] = targetPattern
	}
	if similarTo != "" {
		conditions = append(conditions, "e.value CONTAINS $sim")
		params["sim"] = similarTo
	}

	cypher := fmt.Sprintf(`
		MATCH (e)
		WHERE %s
		RETURN e ORDER BY e.last_seen DESC
		LIMIT $limit
	`, strings.Join(conditions, " AND "))

	result, err := session.Run(ctx, cypher, params)
	if err != nil {
		return nil, fmt.Errorf("neo4j RecallEntities: %w", err)
	}
	return collectEntities(ctx, result)
}

func (n *neo4jEntityStore) RecallRelatedEntities(ctx context.Context, sessionID, entityType string) ([]GraphEntity, error) {
	session := n.session(ctx)
	defer session.Close(ctx)

	// Use graph traversal: find entities connected to any entity of the given type.
	label := neo4jLabel(entityType)
	cypher := fmt.Sprintf(`
		MATCH (source:%s {session_id: $sid})-[*1..2]-(related)
		WHERE related.entity_type <> $etype AND related.session_id = $sid
		RETURN DISTINCT related AS e
	`, label)

	result, err := session.Run(ctx, cypher, map[string]any{
		"sid":   sessionID,
		"etype": entityType,
	})
	if err != nil {
		// Fallback: use the same related-types map as SQLite backend.
		return n.recallRelatedFallback(ctx, sessionID, entityType)
	}

	entities, err := collectEntities(ctx, result)
	if err != nil || len(entities) == 0 {
		return n.recallRelatedFallback(ctx, sessionID, entityType)
	}
	return entities, nil
}

func (n *neo4jEntityStore) recallRelatedFallback(ctx context.Context, sessionID, entityType string) ([]GraphEntity, error) {
	relatedMap := map[string][]string{
		"domain":     {"ip", "host", "port", "subdomain"},
		"ip":         {"port", "service", "domain", "host"},
		"host":       {"port", "service", "vulnerability"},
		"subdomain":  {"ip", "endpoint", "technology"},
		"port":       {"service", "vulnerability"},
		"service":    {"vulnerability", "endpoint"},
		"endpoint":   {"vulnerability", "technology"},
		"technology": {"vulnerability", "endpoint"},
	}

	relatedTypes, ok := relatedMap[entityType]
	if !ok {
		return nil, nil
	}

	session := n.session(ctx)
	defer session.Close(ctx)

	// Single query using entity_type property instead of per-label N+1 loop.
	// All entity nodes carry an entity_type property that matches the label name
	// in lowercase, so we can use an IN clause to fetch all related types at once.
	cypher := `
		MATCH (e {session_id: $sid})
		WHERE e.entity_type IN $types
		RETURN e
	`
	result, err := session.Run(ctx, cypher, map[string]any{
		"sid":   sessionID,
		"types": relatedTypes,
	})
	if err != nil {
		return nil, fmt.Errorf("recallRelatedFallback: %w", err)
	}
	return collectEntities(ctx, result)
}

func (n *neo4jEntityStore) GetCrossSessionEntityCounts(sessionID string) ([]EntityCountItem, error) {
	return n.GetEntityCounts(sessionID)
}

func (n *neo4jEntityStore) GetTargetEntitySummary(ctx context.Context, target string) ([]EntityCountItem, int, error) {
	session := n.session(ctx)
	defer session.Close(ctx)

	// In Neo4j, we don't have sessions table. Count entities across all sessions
	// whose values or session patterns relate to the target.
	// Strategy: match entities in any session, group by entity_type.
	result, err := session.Run(ctx, `
		MATCH (e)
		WHERE e.entity_type IS NOT NULL
		RETURN e.entity_type AS etype, count(e) AS cnt, count(DISTINCT e.session_id) AS sessions
	`, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("neo4j GetTargetEntitySummary: %w", err)
	}

	var counts []EntityCountItem
	sessionCount := 0
	for result.Next(ctx) {
		rec := result.Record()
		etype, _ := rec.Get("etype")
		cnt, _ := rec.Get("cnt")
		sc, _ := rec.Get("sessions")
		counts = append(counts, EntityCountItem{
			EntityType: stringVal(etype),
			Count:      int(cnt.(int64)),
		})
		if s := int(sc.(int64)); s > sessionCount {
			sessionCount = s
		}
	}
	return counts, sessionCount, result.Err()
}

// ── Lifecycle ─────────────────────────────────────────────────────────────

func (n *neo4jEntityStore) Close() error {
	if n.driver != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return n.driver.Close(ctx)
	}
	return nil
}

// compile-time interface check
var _ EntityStore = (*neo4jEntityStore)(nil)
