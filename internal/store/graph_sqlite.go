package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// sqliteEntityStore wraps the existing SQLite tables (findings, entities,
// enrichments, recon_nodes) behind the EntityStore interface.
// This is a mechanical refactor — all behavior is preserved exactly.
type sqliteEntityStore struct {
	s *Store // underlying Store with SQLite db
}

// newSQLiteEntityStore creates a new SQLite-backed EntityStore.
func newSQLiteEntityStore(s *Store) *sqliteEntityStore {
	return &sqliteEntityStore{s: s}
}

// ── Adapter functions ─────────────────────────────────────────────────────

func entityToGraphEntity(e *Entity) *GraphEntity {
	ge := &GraphEntity{
		ID:         strconv.FormatInt(e.ID, 10),
		SessionID:  e.SessionID,
		EntityType: e.EntityType,
		Value:      e.Value,
		SourceTool: e.SourceTool,
		Confidence: e.Confidence,
		Severity:   e.Severity,
		Status:     string(e.Status),
		FirstSeen:  e.CreatedAt,
		LastSeen:   e.UpdatedAt,
	}
	if e.ParentID != nil {
		ge.ParentID = strconv.FormatInt(*e.ParentID, 10)
	}
	ge.Attrs = e.MetadataMap()
	return ge
}

func findingToGraphEntity(f Finding) GraphEntity {
	var attrs map[string]interface{}
	if f.Metadata != "" {
		json.Unmarshal([]byte(f.Metadata), &attrs)
	}
	return GraphEntity{
		ID:         strconv.FormatInt(f.ID, 10),
		SessionID:  f.SessionID,
		EntityType: f.EntityType,
		Value:      f.Value,
		SourceTool: f.SourceTool,
		Confidence: f.Confidence,
		Severity:   f.Severity,
		Attrs:      attrs,
		Status:     "discovered",
		FirstSeen:  f.CreatedAt,
		LastSeen:   f.CreatedAt,
	}
}

func graphEntityToFinding(ge GraphEntity) Finding {
	var metadata string
	if ge.Attrs != nil {
		if data, err := json.Marshal(ge.Attrs); err == nil {
			metadata = string(data)
		}
	}
	return Finding{
		SessionID:  ge.SessionID,
		EntityType: ge.EntityType,
		Value:      ge.Value,
		SourceTool: ge.SourceTool,
		Confidence: ge.Confidence,
		Severity:   ge.Severity,
		Metadata:   metadata,
	}
}

func reconTreeNodeToGraphTreeNode(rtn *ReconTreeNode) *GraphTreeNode {
	gtn := &GraphTreeNode{
		ID:         strconv.FormatInt(rtn.ID, 10),
		EntityType: rtn.NodeType,
		Value:      rtn.Value,
		Expanded:   rtn.Expanded,
		ExpandedBy: rtn.ExpandedBy,
		SourceTool: rtn.SourceTool,
	}
	if len(rtn.Metadata) > 0 {
		json.Unmarshal(rtn.Metadata, &gtn.Attrs)
	}
	for _, child := range rtn.Children {
		gtn.Children = append(gtn.Children, reconTreeNodeToGraphTreeNode(child))
	}
	return gtn
}

func enrichmentToRecord(en Enrichment) EnrichmentRecord {
	return EnrichmentRecord{
		EntityID:      strconv.FormatInt(en.EntityID, 10),
		SessionID:     en.SessionID,
		Technique:     en.Technique,
		Tool:          en.Tool,
		Status:        string(en.Status),
		FindingsCount: en.FindingsCount,
		Notes:         en.Notes,
		CreatedAt:     en.CreatedAt,
		CompletedAt:   en.CompletedAt,
	}
}

// resolveEntityID looks up the int64 entity ID for (session, type, value).
// Returns 0 if not found.
func (se *sqliteEntityStore) resolveEntityID(sessionID, entityType, value string) (int64, error) {
	var id int64
	err := se.s.db.QueryRow(
		`SELECT id FROM entities WHERE session_id = ? AND entity_type = ? AND value = ?`,
		sessionID, entityType, value,
	).Scan(&id)
	if err != nil {
		return 0, err
	}
	return id, nil
}

// ── Entity CRUD ───────────────────────────────────────────────────────────

func (se *sqliteEntityStore) UpsertEntity(sessionID string, entity *GraphEntity) (string, error) {
	var metadata string
	if entity.Attrs != nil {
		if data, err := json.Marshal(entity.Attrs); err == nil {
			metadata = string(data)
		}
	}

	status := entity.Status
	if status == "" {
		status = "discovered"
	}
	confidence := entity.Confidence
	if confidence == "" {
		confidence = "medium"
	}

	// Convert parentID from string to *int64.
	var parentID *int64
	if entity.ParentID != "" {
		if pid, err := strconv.ParseInt(entity.ParentID, 10, 64); err == nil {
			parentID = &pid
		}
	}

	e := &Entity{
		SessionID:  sessionID,
		EntityType: entity.EntityType,
		Value:      entity.Value,
		ParentID:   parentID,
		SourceTool: entity.SourceTool,
		Confidence: confidence,
		Severity:   entity.Severity,
		Metadata:   metadata,
		Status:     EntityStatus(status),
	}

	id, err := se.s.CreateEntity(e)
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(id, 10), nil
}

func (se *sqliteEntityStore) UpsertEntities(sessionID string, entities []GraphEntity) ([]string, error) {
	if len(entities) == 0 {
		return nil, nil
	}
	// Single entity — skip transaction overhead.
	if len(entities) == 1 {
		id, err := se.UpsertEntity(sessionID, &entities[0])
		if err != nil {
			return nil, fmt.Errorf("upsert entity 0 (%s:%s): %w", entities[0].EntityType, entities[0].Value, err)
		}
		return []string{id}, nil
	}
	// Batch path: convert GraphEntity slice to Entity slice, then use
	// CreateEntities which runs inside a single transaction with prepared
	// statements (fixes N+1 issue).
	batch := make([]Entity, len(entities))
	for i, ge := range entities {
		var metadata string
		if ge.Attrs != nil {
			if data, err := json.Marshal(ge.Attrs); err == nil {
				metadata = string(data)
			}
		}
		status := ge.Status
		if status == "" {
			status = "discovered"
		}
		confidence := ge.Confidence
		if confidence == "" {
			confidence = "medium"
		}
		var parentID *int64
		if ge.ParentID != "" {
			if pid, err := strconv.ParseInt(ge.ParentID, 10, 64); err == nil {
				parentID = &pid
			}
		}
		batch[i] = Entity{
			SessionID:  sessionID,
			EntityType: ge.EntityType,
			Value:      ge.Value,
			ParentID:   parentID,
			SourceTool: ge.SourceTool,
			Confidence: confidence,
			Severity:   ge.Severity,
			Metadata:   metadata,
			Status:     EntityStatus(status),
		}
	}

	int64IDs, err := se.s.CreateEntities(batch)
	if err != nil {
		return nil, fmt.Errorf("batch upsert entities: %w", err)
	}
	ids := make([]string, len(int64IDs))
	for i, id := range int64IDs {
		ids[i] = strconv.FormatInt(id, 10)
	}
	return ids, nil
}

func (se *sqliteEntityStore) GetEntity(sessionID, entityType, value string) (*GraphEntity, error) {
	e, err := se.s.GetEntityByValue(sessionID, entityType, value)
	if err != nil {
		return nil, err
	}
	return entityToGraphEntity(e), nil
}

func (se *sqliteEntityStore) GetEntityByID(id string) (*GraphEntity, error) {
	intID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid entity ID %q: %w", id, err)
	}
	e, err := se.s.GetEntity(intID)
	if err != nil {
		return nil, err
	}
	return entityToGraphEntity(e), nil
}

func (se *sqliteEntityStore) UpdateAttrs(sessionID, entityType, value string, newAttrs map[string]interface{}) error {
	id, err := se.resolveEntityID(sessionID, entityType, value)
	if err != nil {
		return fmt.Errorf("resolve entity for UpdateAttrs: %w", err)
	}
	return se.s.UpdateEntityMetadata(id, newAttrs)
}

func (se *sqliteEntityStore) UpdateStatus(sessionID, entityType, value string, status string) error {
	id, err := se.resolveEntityID(sessionID, entityType, value)
	if err != nil {
		return fmt.Errorf("resolve entity for UpdateStatus: %w", err)
	}
	return se.s.UpdateEntityStatus(id, EntityStatus(status))
}

// ── Relationships ─────────────────────────────────────────────────────────

func (se *sqliteEntityStore) LinkParent(sessionID, childType, childValue, parentType, parentValue string) error {
	childID, err := se.resolveEntityID(sessionID, childType, childValue)
	if err != nil {
		return fmt.Errorf("resolve child entity: %w", err)
	}
	parentID, err := se.resolveEntityID(sessionID, parentType, parentValue)
	if err != nil {
		return fmt.Errorf("resolve parent entity: %w", err)
	}
	_, err = se.s.db.Exec(
		`UPDATE entities SET parent_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		parentID, childID,
	)
	return err
}

func (se *sqliteEntityStore) LinkEntities(sessionID, fromType, fromValue, relType, toType, toValue string, props map[string]interface{}) error {
	// SQLite doesn't have native relationship support.
	// For now, LinkEntities is a no-op in the SQLite backend.
	// Relationships are modeled via parent_id only.
	// Neo4j backend will implement this properly.
	return nil
}

func (se *sqliteEntityStore) GetChildren(sessionID, entityType, value string) ([]GraphEntity, error) {
	id, err := se.resolveEntityID(sessionID, entityType, value)
	if err != nil {
		return nil, nil // no entity = no children
	}
	children, err := se.s.GetEntityChildren(id)
	if err != nil {
		return nil, err
	}
	result := make([]GraphEntity, len(children))
	for i := range children {
		result[i] = *entityToGraphEntity(&children[i])
	}
	return result, nil
}

func (se *sqliteEntityStore) GetParent(sessionID, entityType, value string) (*GraphEntity, error) {
	id, err := se.resolveEntityID(sessionID, entityType, value)
	if err != nil {
		return nil, nil // no entity = no parent
	}
	e, err := se.s.GetEntity(id)
	if err != nil {
		return nil, err
	}
	if e.ParentID == nil {
		return nil, nil
	}
	parent, err := se.s.GetEntity(*e.ParentID)
	if err != nil {
		return nil, err
	}
	return entityToGraphEntity(parent), nil
}

func (se *sqliteEntityStore) GetSiblings(sessionID, entityType, value string, limit int) ([]GraphEntity, error) {
	id, err := se.resolveEntityID(sessionID, entityType, value)
	if err != nil {
		return nil, nil
	}
	siblings, err := se.s.GetSiblingEntities(id, limit)
	if err != nil {
		return nil, err
	}
	result := make([]GraphEntity, len(siblings))
	for i := range siblings {
		result[i] = *entityToGraphEntity(&siblings[i])
	}
	return result, nil
}

// ── Enrichment Tracking ───────────────────────────────────────────────────

func (se *sqliteEntityStore) RecordEnrichment(sessionID string, rec *EnrichmentRecord) error {
	// Resolve entity ID from (type, value) if not set.
	entityID, err := se.resolveEntityID(sessionID, rec.EntityType, rec.EntityValue)
	if err != nil {
		return fmt.Errorf("resolve entity for enrichment: %w", err)
	}
	en := &Enrichment{
		EntityID:      entityID,
		SessionID:     sessionID,
		Technique:     rec.Technique,
		Tool:          rec.Tool,
		Status:        EnrichmentStatus(rec.Status),
		FindingsCount: rec.FindingsCount,
		Notes:         rec.Notes,
	}
	_, err = se.s.RecordEnrichment(en)
	return err
}

func (se *sqliteEntityStore) CompleteEnrichment(sessionID, entityType, value, technique, tool string, findingsCount int, notes string) error {
	entityID, err := se.resolveEntityID(sessionID, entityType, value)
	if err != nil {
		return fmt.Errorf("resolve entity for CompleteEnrichment: %w", err)
	}
	return se.s.CompleteEnrichment(entityID, technique, tool, findingsCount, notes)
}

func (se *sqliteEntityStore) FailEnrichment(sessionID, entityType, value, technique, tool, reason string) error {
	entityID, err := se.resolveEntityID(sessionID, entityType, value)
	if err != nil {
		return fmt.Errorf("resolve entity for FailEnrichment: %w", err)
	}
	return se.s.FailEnrichment(entityID, technique, tool, reason)
}

func (se *sqliteEntityStore) GetEnrichments(sessionID, entityType, value string) ([]EnrichmentRecord, error) {
	entityID, err := se.resolveEntityID(sessionID, entityType, value)
	if err != nil {
		return nil, nil // no entity = no enrichments
	}
	enrichments, err := se.s.GetEnrichments(entityID)
	if err != nil {
		return nil, err
	}
	result := make([]EnrichmentRecord, len(enrichments))
	for i, en := range enrichments {
		result[i] = enrichmentToRecord(en)
	}
	return result, nil
}

func (se *sqliteEntityStore) GetCompletedTechniques(sessionID, entityType, value string) (map[string]bool, error) {
	entityID, err := se.resolveEntityID(sessionID, entityType, value)
	if err != nil {
		return nil, nil
	}
	return se.s.GetCompletedTechniques(entityID)
}

func (se *sqliteEntityStore) FindEnrichmentGaps(sessionID string, techniqueMap map[string][]string, limit int) ([]EnrichmentGap, error) {
	rawGaps, err := se.s.FindEnrichmentGaps(sessionID, techniqueMap, limit)
	if err != nil {
		return nil, err
	}
	gaps := make([]EnrichmentGap, len(rawGaps))
	for i, raw := range rawGaps {
		var attrs map[string]interface{}
		if raw.Metadata != "" {
			json.Unmarshal([]byte(raw.Metadata), &attrs)
		}
		var parentID string
		if raw.ParentID != nil {
			parentID = strconv.FormatInt(*raw.ParentID, 10)
		}
		gaps[i] = EnrichmentGap{
			EntityID:           strconv.FormatInt(raw.EntityID, 10),
			EntityType:         raw.EntityType,
			Value:              raw.Value,
			ParentID:           parentID,
			Attrs:              attrs,
			Technique:          raw.Technique,
			AnnotationPriority: raw.AnnotationPriority,
		}
	}
	return gaps, nil
}

// ── Queries ───────────────────────────────────────────────────────────────

func (se *sqliteEntityStore) GetEntityCounts(sessionID string) ([]EntityCountItem, error) {
	counts, err := se.s.GetEntityCounts(sessionID)
	if err != nil {
		return nil, err
	}
	result := make([]EntityCountItem, len(counts))
	for i, ec := range counts {
		result[i] = EntityCountItem{EntityType: ec.EntityType, Count: ec.Count}
	}
	return result, nil
}

func (se *sqliteEntityStore) GetEntityCountsByStatus(sessionID string) ([]EntityStatusCount, error) {
	counts, err := se.s.GetEntityCountsByStatus(sessionID)
	if err != nil {
		return nil, err
	}
	result := make([]EntityStatusCount, len(counts))
	for i, c := range counts {
		result[i] = EntityStatusCount{
			EntityType: c.EntityType,
			Total:      c.Total,
			Discovered: c.Discovered,
			Enriching:  c.Enriching,
			Enriched:   c.Enriched,
			Dead:       c.Dead,
		}
	}
	return result, nil
}

func (se *sqliteEntityStore) GetEntityValues(sessionID, entityType string, limit int) ([]string, error) {
	return se.s.GetFindingValues(sessionID, entityType, limit)
}

func (se *sqliteEntityStore) GetEntitiesByType(sessionID, entityType string, limit int) ([]GraphEntity, error) {
	findings, err := se.s.GetNotableFindings(sessionID, entityType, limit)
	if err != nil {
		return nil, err
	}
	result := make([]GraphEntity, len(findings))
	for i, f := range findings {
		result[i] = findingToGraphEntity(f)
	}
	return result, nil
}

func (se *sqliteEntityStore) GetAllEntities(sessionID string) ([]GraphEntity, error) {
	findings, err := se.s.GetAllFindings(sessionID)
	if err != nil {
		return nil, err
	}
	result := make([]GraphEntity, len(findings))
	for i, f := range findings {
		result[i] = findingToGraphEntity(f)
	}
	return result, nil
}

func (se *sqliteEntityStore) GetSeverityCounts(sessionID string) (map[string]int, error) {
	return se.s.GetSeverityCounts(sessionID)
}

func (se *sqliteEntityStore) CountEntitiesFiltered(sessionID string, patterns []string) (map[string]int, error) {
	return se.s.CountFindingsFiltered(sessionID, patterns)
}

func (se *sqliteEntityStore) EntitiesMatching(sessionID string, patterns []string) ([]string, error) {
	return se.s.FindingsMatching(sessionID, patterns)
}

func (se *sqliteEntityStore) GetHostnamesForIP(sessionID, ip string, limit int) ([]string, error) {
	return se.s.GetHostnamesForIP(sessionID, ip, limit)
}

func (se *sqliteEntityStore) GetTargetAnnotations(sessionID string) ([]TargetAnnotationItem, error) {
	annotations, err := se.s.GetTargetAnnotations(sessionID)
	if err != nil {
		return nil, err
	}
	result := make([]TargetAnnotationItem, len(annotations))
	for i, a := range annotations {
		result[i] = TargetAnnotationItem{
			Value:      a.Value,
			Annotation: a.Annotation,
			Priority:   a.Priority,
		}
	}
	return result, nil
}

func (se *sqliteEntityStore) CountEntitiesSince(sessionID string, runsBack int) (int, error) {
	return se.s.CountNewFindingsSince(sessionID, runsBack)
}

// ── Tree Operations ───────────────────────────────────────────────────────

func (se *sqliteEntityStore) IngestEntities(sessionID string, entities []GraphEntity, sourceTool string) (int, error) {
	// Convert GraphEntities to Findings for the existing dual-write path.
	findings := make([]Finding, len(entities))
	for i, ge := range entities {
		findings[i] = graphEntityToFinding(ge)
	}

	// Use existing SaveFindings (dual-writes to entities table).
	inserted, err := se.s.SaveFindings(sessionID, findings)
	if err != nil {
		return 0, err
	}

	// Also ingest into the recon tree.
	if treeErr := se.s.IngestFindingsToTree(sessionID, findings, sourceTool); treeErr != nil {
		// Non-fatal — tree is supplemental.
		_ = treeErr
	}

	return inserted, nil
}

func (se *sqliteEntityStore) GetTree(sessionID string) ([]*GraphTreeNode, error) {
	tree, err := se.s.GetReconTree(sessionID)
	if err != nil {
		return nil, err
	}
	result := make([]*GraphTreeNode, len(tree))
	for i, rtn := range tree {
		result[i] = reconTreeNodeToGraphTreeNode(rtn)
	}
	return result, nil
}

func (se *sqliteEntityStore) RenderTreeText(sessionID string, maxNodes int) (string, error) {
	return se.s.RenderTreeText(sessionID, maxNodes)
}

func (se *sqliteEntityStore) GetUnexpandedEntities(sessionID string) ([]UnexpandedEntity, error) {
	nodes, err := se.s.GetUnexpandedNodes(sessionID)
	if err != nil {
		return nil, err
	}
	result := make([]UnexpandedEntity, len(nodes))
	for i, n := range nodes {
		result[i] = UnexpandedEntity{
			ID:          strconv.FormatInt(n.ID, 10),
			EntityType:  n.NodeType,
			Value:       n.Value,
			ParentType:  n.ParentType,
			ParentValue: n.ParentValue,
		}
		if n.ParentID != nil {
			result[i].ParentID = strconv.FormatInt(*n.ParentID, 10)
		}
	}
	return result, nil
}

func (se *sqliteEntityStore) GetNodeTypeCounts(sessionID string) (map[string]int, error) {
	counts, err := se.s.GetNodeTypeCounts(sessionID)
	if err != nil {
		return nil, err
	}
	result := make(map[string]int, len(counts))
	for _, c := range counts {
		result[c.NodeType] = c.Total
	}
	return result, nil
}

func (se *sqliteEntityStore) MarkExpanded(sessionID, entityType, value, tool string) error {
	return se.s.MarkNodeExpandedByValue(sessionID, entityType, value, tool)
}

// ── Cross-Session Queries ─────────────────────────────────────────────────

func (se *sqliteEntityStore) RecallEntities(ctx context.Context, entityType, targetPattern, similarTo string, limit int) ([]GraphEntity, error) {
	if limit <= 0 {
		limit = 10
	}

	query := `
		SELECT id, session_id, entity_type, value, source_tool, confidence, metadata, created_at
		FROM findings
		WHERE 1=1
	`
	args := []interface{}{}

	if entityType != "" {
		query += " AND entity_type = ?"
		args = append(args, entityType)
	}
	if targetPattern != "" {
		query += " AND session_id IN (SELECT id FROM sessions WHERE target LIKE ?)"
		args = append(args, "%"+targetPattern+"%")
	}
	if similarTo != "" {
		query += " AND value LIKE ?"
		args = append(args, "%"+similarTo+"%")
	}

	query += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := se.s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("recall entities: %w", err)
	}
	defer rows.Close()

	var results []GraphEntity
	for rows.Next() {
		var f Finding
		err := rows.Scan(&f.ID, &f.SessionID, &f.EntityType, &f.Value,
			&f.SourceTool, &f.Confidence, &f.Metadata, &f.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		results = append(results, findingToGraphEntity(f))
	}
	return results, nil
}

func (se *sqliteEntityStore) RecallRelatedEntities(ctx context.Context, sessionID, entityType string) ([]GraphEntity, error) {
	relatedMap := map[string][]string{
		"domain":     {"ip", "host", "port", "subdomain"},
		"ip":         {"port", "service", "domain", "host"},
		"host":       {"port", "service", "vulnerability"},
		"subdomain":  {"ip", "endpoint", "technology"},
		"port":       {"service", "vulnerability"},
		"service":    {"vulnerability", "endpoint"},
		"endpoint":   {"form", "javascript_source", "parameter", "vulnerability"},
		"technology": {"vulnerability", "endpoint"},
	}

	relatedTypes, ok := relatedMap[entityType]
	if !ok {
		return nil, nil
	}

	var results []GraphEntity
	for _, related := range relatedTypes {
		rows, err := se.s.db.QueryContext(ctx, `
			SELECT id, session_id, entity_type, value, source_tool, confidence, metadata, created_at
			FROM findings
			WHERE session_id = ? AND entity_type = ?
		`, sessionID, related)
		if err != nil {
			continue
		}
		for rows.Next() {
			var f Finding
			if err := rows.Scan(&f.ID, &f.SessionID, &f.EntityType, &f.Value,
				&f.SourceTool, &f.Confidence, &f.Metadata, &f.CreatedAt); err == nil {
				results = append(results, findingToGraphEntity(f))
			}
		}
		rows.Close()
	}

	return results, nil
}

func (se *sqliteEntityStore) GetCrossSessionEntityCounts(sessionID string) ([]EntityCountItem, error) {
	return se.GetEntityCounts(sessionID)
}

func (se *sqliteEntityStore) GetTargetEntitySummary(ctx context.Context, target string) ([]EntityCountItem, int, error) {
	rows, err := se.s.db.QueryContext(ctx, `
		SELECT f.entity_type, COUNT(*) as cnt
		FROM findings f
		JOIN sessions s ON f.session_id = s.id
		WHERE s.target = ?
		GROUP BY f.entity_type
	`, target)
	if err != nil {
		return nil, 0, fmt.Errorf("target entity summary: %w", err)
	}
	defer rows.Close()

	var counts []EntityCountItem
	for rows.Next() {
		var ec EntityCountItem
		if err := rows.Scan(&ec.EntityType, &ec.Count); err != nil {
			continue
		}
		counts = append(counts, ec)
	}

	var sessionCount int
	se.s.db.QueryRowContext(ctx, `
		SELECT COUNT(DISTINCT id) FROM sessions WHERE target = ?
	`, target).Scan(&sessionCount)

	return counts, sessionCount, nil
}

// ── Lifecycle ─────────────────────────────────────────────────────────────

func (se *sqliteEntityStore) Close() error {
	// SQLite backend doesn't hold separate resources — the main Store.db
	// handles the database connection.
	return nil
}

// compile-time interface check
var _ EntityStore = (*sqliteEntityStore)(nil)

// suppress unused import warnings
var _ = time.Now
var _ = strings.Contains
