// Package store — entity graph and enrichment tracking (Change 6).
//
// The entity graph extends the flat findings table with hierarchical
// parent-child relationships and enrichment state tracking. Each entity
// knows what produced it, what it belongs to, and which enrichment
// techniques have been applied to it.
//
// The existing findings table is preserved for backward compatibility.
// New sessions write to both: findings (for existing consumers) and
// entities + enrichments (for the graph-aware agent loop).
package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ── Entity types ───────────────────────────────────────────────────────────

// EntityStatus represents the lifecycle state of an entity.
type EntityStatus string

const (
	EntityDiscovered EntityStatus = "discovered"
	EntityEnriching  EntityStatus = "enriching"
	EntityEnriched   EntityStatus = "enriched"
	EntityDead       EntityStatus = "dead"
)

// Entity represents a node in the entity graph — a discovered asset or
// artifact with parent-child relationships and enrichment state.
type Entity struct {
	ID         int64        `json:"id"`
	SessionID  string       `json:"session_id"`
	EntityType string       `json:"entity_type"` // domain, subdomain, ip, url, endpoint, etc.
	Value      string       `json:"value"`       // The entity itself
	ParentID   *int64       `json:"parent_id"`   // NULL for root targets
	SourceTool string       `json:"source_tool"` // Tool that discovered this entity
	Confidence string       `json:"confidence"`
	Severity   string       `json:"severity,omitempty"`
	Metadata   string       `json:"metadata,omitempty"` // JSON blob
	Status     EntityStatus `json:"status"`
	CreatedAt  time.Time    `json:"created_at"`
	UpdatedAt  time.Time    `json:"updated_at"`
}

// MetadataMap parses the JSON metadata blob into a map.
func (e *Entity) MetadataMap() map[string]interface{} {
	if e.Metadata == "" {
		return nil
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(e.Metadata), &m); err != nil {
		return nil
	}
	return m
}

// HasAnnotation checks if the entity has a specific annotation in metadata.
func (e *Entity) HasAnnotation(name string) bool {
	m := e.MetadataMap()
	if m == nil {
		return false
	}
	key := "annotation:" + name
	_, ok := m[key]
	return ok
}

// AnnotationPriority returns the annotation_priority from metadata, or "".
func (e *Entity) AnnotationPriority() string {
	m := e.MetadataMap()
	if m == nil {
		return ""
	}
	if v, ok := m["annotation_priority"]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// ── Enrichment tracking ────────────────────────────────────────────────────

// EnrichmentStatus represents the state of an enrichment run.
type EnrichmentStatus string

const (
	EnrichmentPending  EnrichmentStatus = "pending"
	EnrichmentRunning  EnrichmentStatus = "running"
	EnrichmentComplete EnrichmentStatus = "complete"
	EnrichmentFailed   EnrichmentStatus = "failed"
	EnrichmentSkipped  EnrichmentStatus = "skipped"
)

// Enrichment records that a specific technique was applied to an entity.
type Enrichment struct {
	ID            int64            `json:"id"`
	EntityID      int64            `json:"entity_id"`
	SessionID     string           `json:"session_id"`
	Technique     string           `json:"technique"` // e.g. "port_scan", "web_probe", "crawl"
	Tool          string           `json:"tool"`      // actual tool used: "nmap", "webscope"
	Status        EnrichmentStatus `json:"status"`
	FindingsCount int              `json:"findings_count"`  // child entities produced
	Notes         string           `json:"notes,omitempty"` // LLM reflection or error messages
	CreatedAt     time.Time        `json:"created_at"`
	CompletedAt   *time.Time       `json:"completed_at,omitempty"`
}

// ── Entity graph summary types ─────────────────────────────────────────────

// EntityCountByStatus summarizes entities of a type by their status.
type EntityCountByStatus struct {
	EntityType string `json:"entity_type"`
	Total      int    `json:"total"`
	Discovered int    `json:"discovered"`
	Enriching  int    `json:"enriching"`
	Enriched   int    `json:"enriched"`
	Dead       int    `json:"dead"`
}

// EntityWithEnrichments bundles an entity with its completed enrichments
// for prompt context.
type EntityWithEnrichments struct {
	Entity      Entity       `json:"entity"`
	Enrichments []Enrichment `json:"enrichments"`
}

// EntityChild is a compact representation of a child entity for UI events.
type EntityChild struct {
	EntityType string `json:"type"`
	Value      string `json:"value"`
	Status     int    `json:"status,omitempty"` // HTTP status for URLs
}

// ── Schema migration ───────────────────────────────────────────────────────

// migrateEntityGraph adds the entities and enrichments tables.
// Called from the main migrate() function. Uses IF NOT EXISTS for idempotency.
func (s *Store) migrateEntityGraph() error {
	schema := `
	CREATE TABLE IF NOT EXISTS entities (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		session_id  TEXT NOT NULL REFERENCES sessions(id),
		entity_type TEXT NOT NULL,
		value       TEXT NOT NULL,
		parent_id   INTEGER REFERENCES entities(id),
		source_tool TEXT NOT NULL,
		confidence  TEXT DEFAULT 'medium',
		severity    TEXT DEFAULT '',
		metadata    TEXT,
		status      TEXT DEFAULT 'discovered',
		created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(session_id, entity_type, value)
	);
	CREATE INDEX IF NOT EXISTS idx_entities_session ON entities(session_id, entity_type);
	CREATE INDEX IF NOT EXISTS idx_entities_parent ON entities(parent_id);
	CREATE INDEX IF NOT EXISTS idx_entities_status ON entities(session_id, status);

	CREATE TABLE IF NOT EXISTS enrichments (
		id             INTEGER PRIMARY KEY AUTOINCREMENT,
		entity_id      INTEGER NOT NULL REFERENCES entities(id),
		session_id     TEXT NOT NULL REFERENCES sessions(id),
		technique      TEXT NOT NULL,
		tool           TEXT NOT NULL,
		status         TEXT DEFAULT 'pending',
		findings_count INTEGER DEFAULT 0,
		notes          TEXT,
		created_at     DATETIME DEFAULT CURRENT_TIMESTAMP,
		completed_at   DATETIME
	);
	CREATE INDEX IF NOT EXISTS idx_enrichments_entity ON enrichments(entity_id);
	CREATE INDEX IF NOT EXISTS idx_enrichments_technique ON enrichments(session_id, technique, status);
	`
	_, err := s.db.Exec(schema)
	if err != nil {
		return fmt.Errorf("entity graph migration: %w", err)
	}

	// The unique index is created separately because IF NOT EXISTS doesn't
	// work with CREATE UNIQUE INDEX on all SQLite versions.
	s.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_enrichments_unique
		ON enrichments(entity_id, technique, tool)`)

	return nil
}

// ── Entity CRUD ────────────────────────────────────────────────────────────

// CreateEntity inserts an entity into the graph. If an entity with the
// same (session_id, entity_type, value) already exists, it updates the
// metadata and returns the existing ID.
// Also dual-writes to the findings table for backward compatibility (Change 6.9).
func (s *Store) CreateEntity(e *Entity) (int64, error) {
	// Try INSERT first (most common path for new entities).
	res, err := s.db.Exec(
		`INSERT INTO entities (session_id, entity_type, value, parent_id, source_tool, confidence, severity, metadata, status)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(session_id, entity_type, value) DO UPDATE SET
		   metadata = CASE
		     WHEN excluded.metadata IS NOT NULL AND excluded.metadata != '' THEN excluded.metadata
		     ELSE entities.metadata
		   END,
		   updated_at = CURRENT_TIMESTAMP`,
		e.SessionID, e.EntityType, e.Value, e.ParentID, e.SourceTool,
		e.Confidence, e.Severity, e.Metadata, e.Status,
	)
	if err != nil {
		return 0, fmt.Errorf("create entity: %w", err)
	}

	// If INSERT succeeded, use LastInsertId. Otherwise query for existing.
	id, err := res.LastInsertId()
	if err != nil || id == 0 {
		// Conflict path — query for the existing entity.
		err = s.db.QueryRow(
			`SELECT id FROM entities WHERE session_id = ? AND entity_type = ? AND value = ?`,
			e.SessionID, e.EntityType, e.Value,
		).Scan(&id)
		if err != nil {
			return 0, fmt.Errorf("get existing entity id: %w", err)
		}
	}

	// Dual-write to findings table for backward compatibility (best-effort).
	_, _ = s.db.Exec(
		`INSERT OR IGNORE INTO findings (session_id, entity_type, value, source_tool, confidence, severity, metadata)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		e.SessionID, e.EntityType, e.Value, e.SourceTool, e.Confidence, e.Severity, e.Metadata,
	)

	return id, nil
}

// CreateEntities batch-inserts entities, returning their IDs.
// Uses a transaction for efficiency.
// Also dual-writes to the findings table for backward compatibility (Change 6.9).
func (s *Store) CreateEntities(entities []Entity) ([]int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(
		`INSERT INTO entities (session_id, entity_type, value, parent_id, source_tool, confidence, severity, metadata, status)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(session_id, entity_type, value) DO UPDATE SET
		   metadata = CASE
		     WHEN excluded.metadata IS NOT NULL AND excluded.metadata != '' THEN excluded.metadata
		     ELSE entities.metadata
		   END,
		   updated_at = CURRENT_TIMESTAMP`)
	if err != nil {
		return nil, fmt.Errorf("prepare entity insert: %w", err)
	}
	defer stmt.Close()

	// Dual-write: also insert into findings table for backward compatibility.
	findingsStmt, err := tx.Prepare(
		`INSERT OR IGNORE INTO findings (session_id, entity_type, value, source_tool, confidence, severity, metadata)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		// Non-fatal: findings table should exist but be defensive.
		findingsStmt = nil
	}
	if findingsStmt != nil {
		defer findingsStmt.Close()
	}

	ids := make([]int64, len(entities))
	for i, e := range entities {
		res, execErr := stmt.Exec(
			e.SessionID, e.EntityType, e.Value, e.ParentID, e.SourceTool,
			e.Confidence, e.Severity, e.Metadata, e.Status,
		)
		if execErr != nil {
			return nil, fmt.Errorf("insert entity %d: %w", i, execErr)
		}
		id, _ := res.LastInsertId()
		if id == 0 {
			// Conflict — query for existing.
			err = tx.QueryRow(
				`SELECT id FROM entities WHERE session_id = ? AND entity_type = ? AND value = ?`,
				e.SessionID, e.EntityType, e.Value,
			).Scan(&id)
			if err != nil {
				return nil, fmt.Errorf("get entity id %d: %w", i, err)
			}
		}
		ids[i] = id

		// Dual-write to findings (best-effort, non-fatal).
		if findingsStmt != nil {
			_, _ = findingsStmt.Exec(e.SessionID, e.EntityType, e.Value, e.SourceTool, e.Confidence, e.Severity, e.Metadata)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit entities: %w", err)
	}
	return ids, nil
}

// GetEntity retrieves a single entity by ID.
func (s *Store) GetEntity(id int64) (*Entity, error) {
	e := &Entity{}
	err := s.db.QueryRow(
		`SELECT id, session_id, entity_type, value, parent_id, source_tool,
		        confidence, severity, metadata, status, created_at, updated_at
		 FROM entities WHERE id = ?`, id,
	).Scan(&e.ID, &e.SessionID, &e.EntityType, &e.Value, &e.ParentID,
		&e.SourceTool, &e.Confidence, &e.Severity, &e.Metadata,
		&e.Status, &e.CreatedAt, &e.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("get entity %d: %w", id, err)
	}
	return e, nil
}

// GetEntitiesBySession returns all entities for a session, optionally
// filtered by entity type.
func (s *Store) GetEntitiesBySession(sessionID string, entityType string) ([]Entity, error) {
	var rows *sql.Rows
	var err error
	if entityType != "" {
		rows, err = s.db.Query(
			`SELECT id, session_id, entity_type, value, parent_id, source_tool,
			        confidence, severity, metadata, status, created_at, updated_at
			 FROM entities WHERE session_id = ? AND entity_type = ?
			 ORDER BY created_at`, sessionID, entityType)
	} else {
		rows, err = s.db.Query(
			`SELECT id, session_id, entity_type, value, parent_id, source_tool,
			        confidence, severity, metadata, status, created_at, updated_at
			 FROM entities WHERE session_id = ?
			 ORDER BY entity_type, created_at`, sessionID)
	}
	if err != nil {
		return nil, fmt.Errorf("get entities: %w", err)
	}
	defer rows.Close()

	var entities []Entity
	for rows.Next() {
		var e Entity
		if err := rows.Scan(&e.ID, &e.SessionID, &e.EntityType, &e.Value,
			&e.ParentID, &e.SourceTool, &e.Confidence, &e.Severity,
			&e.Metadata, &e.Status, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		entities = append(entities, e)
	}
	return entities, rows.Err()
}

// GetEntityChildren returns direct children of the given entity.
func (s *Store) GetEntityChildren(entityID int64) ([]Entity, error) {
	rows, err := s.db.Query(
		`SELECT id, session_id, entity_type, value, parent_id, source_tool,
		        confidence, severity, metadata, status, created_at, updated_at
		 FROM entities WHERE parent_id = ?
		 ORDER BY entity_type, created_at`, entityID)
	if err != nil {
		return nil, fmt.Errorf("get entity children: %w", err)
	}
	defer rows.Close()

	var children []Entity
	for rows.Next() {
		var e Entity
		if err := rows.Scan(&e.ID, &e.SessionID, &e.EntityType, &e.Value,
			&e.ParentID, &e.SourceTool, &e.Confidence, &e.Severity,
			&e.Metadata, &e.Status, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		children = append(children, e)
	}
	return children, rows.Err()
}

// GetEntityByValue finds an entity by session, type, and value.
func (s *Store) GetEntityByValue(sessionID, entityType, value string) (*Entity, error) {
	e := &Entity{}
	err := s.db.QueryRow(
		`SELECT id, session_id, entity_type, value, parent_id, source_tool,
		        confidence, severity, metadata, status, created_at, updated_at
		 FROM entities WHERE session_id = ? AND entity_type = ? AND value = ?`,
		sessionID, entityType, value,
	).Scan(&e.ID, &e.SessionID, &e.EntityType, &e.Value, &e.ParentID,
		&e.SourceTool, &e.Confidence, &e.Severity, &e.Metadata,
		&e.Status, &e.CreatedAt, &e.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("get entity by value: %w", err)
	}
	return e, nil
}

// UpdateEntityStatus sets the status of an entity.
func (s *Store) UpdateEntityStatus(entityID int64, status EntityStatus) error {
	_, err := s.db.Exec(
		`UPDATE entities SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		status, entityID,
	)
	return err
}

// UpdateEntityMetadata merges new metadata into an entity's existing metadata.
func (s *Store) UpdateEntityMetadata(entityID int64, newMeta map[string]interface{}) error {
	// Read current metadata.
	var current string
	err := s.db.QueryRow(
		`SELECT COALESCE(metadata, '{}') FROM entities WHERE id = ?`, entityID,
	).Scan(&current)
	if err != nil {
		return fmt.Errorf("read entity metadata: %w", err)
	}

	// Merge.
	var merged map[string]interface{}
	if err := json.Unmarshal([]byte(current), &merged); err != nil {
		merged = make(map[string]interface{})
	}
	for k, v := range newMeta {
		merged[k] = v
	}

	data, err := json.Marshal(merged)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}

	_, err = s.db.Exec(
		`UPDATE entities SET metadata = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		string(data), entityID,
	)
	return err
}

// GetEntityCountsByStatus returns entity counts grouped by type and status.
func (s *Store) GetEntityCountsByStatus(sessionID string) ([]EntityCountByStatus, error) {
	rows, err := s.db.Query(`
		SELECT entity_type,
		       COUNT(*) as total,
		       SUM(CASE WHEN status = 'discovered' THEN 1 ELSE 0 END) as discovered,
		       SUM(CASE WHEN status = 'enriching' THEN 1 ELSE 0 END) as enriching,
		       SUM(CASE WHEN status = 'enriched' THEN 1 ELSE 0 END) as enriched,
		       SUM(CASE WHEN status = 'dead' THEN 1 ELSE 0 END) as dead
		FROM entities
		WHERE session_id = ?
		GROUP BY entity_type
		ORDER BY entity_type`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("entity counts by status: %w", err)
	}
	defer rows.Close()

	var counts []EntityCountByStatus
	for rows.Next() {
		var c EntityCountByStatus
		if err := rows.Scan(&c.EntityType, &c.Total, &c.Discovered,
			&c.Enriching, &c.Enriched, &c.Dead); err != nil {
			return nil, err
		}
		counts = append(counts, c)
	}
	return counts, rows.Err()
}

// ── Enrichment CRUD ────────────────────────────────────────────────────────

// RecordEnrichment creates or updates an enrichment record.
// If an enrichment for (entity_id, technique, tool) already exists,
// it updates the status.
func (s *Store) RecordEnrichment(en *Enrichment) (int64, error) {
	res, err := s.db.Exec(
		`INSERT INTO enrichments (entity_id, session_id, technique, tool, status, findings_count, notes)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(entity_id, technique, tool) DO UPDATE SET
		   status = excluded.status,
		   findings_count = excluded.findings_count,
		   notes = excluded.notes,
		   completed_at = CASE WHEN excluded.status IN ('complete', 'failed', 'skipped')
		                       THEN CURRENT_TIMESTAMP ELSE completed_at END`,
		en.EntityID, en.SessionID, en.Technique, en.Tool,
		en.Status, en.FindingsCount, en.Notes,
	)
	if err != nil {
		return 0, fmt.Errorf("record enrichment: %w", err)
	}
	id, _ := res.LastInsertId()
	if id == 0 {
		err = s.db.QueryRow(
			`SELECT id FROM enrichments WHERE entity_id = ? AND technique = ? AND tool = ?`,
			en.EntityID, en.Technique, en.Tool,
		).Scan(&id)
	}
	return id, err
}

// CompleteEnrichment marks an enrichment as complete with findings count.
func (s *Store) CompleteEnrichment(entityID int64, technique, tool string, findingsCount int, notes string) error {
	_, err := s.db.Exec(
		`UPDATE enrichments SET status = 'complete', findings_count = ?, notes = ?,
		        completed_at = CURRENT_TIMESTAMP
		 WHERE entity_id = ? AND technique = ? AND tool = ?`,
		findingsCount, notes, entityID, technique, tool,
	)
	return err
}

// FailEnrichment marks an enrichment as failed.
func (s *Store) FailEnrichment(entityID int64, technique, tool, reason string) error {
	_, err := s.db.Exec(
		`UPDATE enrichments SET status = 'failed', notes = ?,
		        completed_at = CURRENT_TIMESTAMP
		 WHERE entity_id = ? AND technique = ? AND tool = ?`,
		reason, entityID, technique, tool,
	)
	return err
}

// GetEnrichments returns all enrichments for an entity.
func (s *Store) GetEnrichments(entityID int64) ([]Enrichment, error) {
	rows, err := s.db.Query(
		`SELECT id, entity_id, session_id, technique, tool, status,
		        findings_count, notes, created_at, completed_at
		 FROM enrichments WHERE entity_id = ?
		 ORDER BY created_at`, entityID)
	if err != nil {
		return nil, fmt.Errorf("get enrichments: %w", err)
	}
	defer rows.Close()

	var enrichments []Enrichment
	for rows.Next() {
		var en Enrichment
		if err := rows.Scan(&en.ID, &en.EntityID, &en.SessionID,
			&en.Technique, &en.Tool, &en.Status,
			&en.FindingsCount, &en.Notes, &en.CreatedAt,
			&en.CompletedAt); err != nil {
			return nil, err
		}
		enrichments = append(enrichments, en)
	}
	return enrichments, rows.Err()
}

// GetCompletedTechniques returns the set of techniques already completed
// (or running/skipped) for an entity. Used by gap analysis.
func (s *Store) GetCompletedTechniques(entityID int64) (map[string]bool, error) {
	rows, err := s.db.Query(
		`SELECT DISTINCT technique FROM enrichments
		 WHERE entity_id = ? AND status IN ('complete', 'running', 'skipped')`,
		entityID,
	)
	if err != nil {
		return nil, fmt.Errorf("get completed techniques: %w", err)
	}
	defer rows.Close()

	done := make(map[string]bool)
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		done[t] = true
	}
	return done, rows.Err()
}

// ── Enrichment gap queries ─────────────────────────────────────────────────

// EnrichmentGapRow represents a raw gap from the database: an entity
// that needs a specific technique applied.
type EnrichmentGapRow struct {
	EntityID           int64  `json:"entity_id"`
	EntityType         string `json:"entity_type"`
	Value              string `json:"value"`
	ParentID           *int64 `json:"parent_id"`
	Metadata           string `json:"metadata"`
	Technique          string `json:"technique"`
	AnnotationPriority string `json:"annotation_priority"`
}

// FindEnrichmentGaps finds entities that have applicable techniques not
// yet performed. techniqueMap maps entity_type → []technique names.
// Returns gaps sorted by priority (high-value annotations first, breadth
// first, technique order).
func (s *Store) FindEnrichmentGaps(sessionID string, techniqueMap map[string][]string, limit int) ([]EnrichmentGapRow, error) {
	if limit <= 0 {
		limit = 20
	}

	// Build a UNION query for each (entity_type, technique) pair.
	// This is more portable than a CROSS JOIN with a temp table.
	var parts []string
	var args []interface{}

	for entityType, techniques := range techniqueMap {
		for _, technique := range techniques {
			parts = append(parts, `
				SELECT e.id as entity_id, e.entity_type, e.value, e.parent_id, e.metadata,
				       ? as technique,
				       CASE WHEN e.metadata IS NOT NULL AND e.metadata != '' AND json_valid(e.metadata)
				            THEN COALESCE(json_extract(e.metadata, '$.annotation_priority'), '')
				            ELSE '' END as annotation_priority
				FROM entities e
				LEFT JOIN enrichments en
				  ON en.entity_id = e.id AND en.technique = ? AND en.status IN ('complete', 'running', 'skipped')
				WHERE e.session_id = ?
				  AND e.entity_type = ?
				  AND en.id IS NULL
				  AND e.status != 'dead'`)
			args = append(args, technique, technique, sessionID, entityType)
		}
	}

	if len(parts) == 0 {
		return nil, nil
	}

	query := `SELECT entity_id, entity_type, value, parent_id, metadata, technique, annotation_priority FROM (` +
		strings.Join(parts, "\nUNION ALL\n") + `
		) AS gaps
		ORDER BY
			CASE WHEN annotation_priority = 'high' THEN 0 ELSE 1 END,
			CASE entity_type
				WHEN 'domain' THEN 0 WHEN 'subdomain' THEN 1 WHEN 'ip' THEN 2
				WHEN 'cidr' THEN 2 WHEN 'url' THEN 3 WHEN 'endpoint' THEN 4
				WHEN 'parameter' THEN 5 ELSE 6
			END,
			entity_id ASC
		LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("find enrichment gaps: %w", err)
	}
	defer rows.Close()

	var gaps []EnrichmentGapRow
	for rows.Next() {
		var g EnrichmentGapRow
		if err := rows.Scan(&g.EntityID, &g.EntityType, &g.Value,
			&g.ParentID, &g.Metadata, &g.Technique, &g.AnnotationPriority); err != nil {
			return nil, err
		}
		gaps = append(gaps, g)
	}
	return gaps, rows.Err()
}

// GetEntityWithEnrichments loads an entity along with all its completed
// enrichment records. Used for building context-rich prompts.
func (s *Store) GetEntityWithEnrichments(entityID int64) (*EntityWithEnrichments, error) {
	entity, err := s.GetEntity(entityID)
	if err != nil {
		return nil, err
	}
	enrichments, err := s.GetEnrichments(entityID)
	if err != nil {
		return nil, err
	}
	return &EntityWithEnrichments{
		Entity:      *entity,
		Enrichments: enrichments,
	}, nil
}

// GetSiblingEntities returns entities that share the same parent.
func (s *Store) GetSiblingEntities(entityID int64, limit int) ([]Entity, error) {
	if limit <= 0 {
		limit = 10
	}

	// First get the parent_id of this entity.
	var parentID *int64
	err := s.db.QueryRow(
		`SELECT parent_id FROM entities WHERE id = ?`, entityID,
	).Scan(&parentID)
	if err != nil || parentID == nil {
		return nil, nil // root entity or not found — no siblings
	}

	rows, err := s.db.Query(
		`SELECT id, session_id, entity_type, value, parent_id, source_tool,
		        confidence, severity, metadata, status, created_at, updated_at
		 FROM entities
		 WHERE parent_id = ? AND id != ?
		 ORDER BY entity_type, created_at
		 LIMIT ?`, *parentID, entityID, limit)
	if err != nil {
		return nil, fmt.Errorf("get siblings: %w", err)
	}
	defer rows.Close()

	var siblings []Entity
	for rows.Next() {
		var e Entity
		if err := rows.Scan(&e.ID, &e.SessionID, &e.EntityType, &e.Value,
			&e.ParentID, &e.SourceTool, &e.Confidence, &e.Severity,
			&e.Metadata, &e.Status, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		siblings = append(siblings, e)
	}
	return siblings, rows.Err()
}
