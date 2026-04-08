// Package store — EntityStore interface and graph entity types.
//
// EntityStore unifies the three parallel storage mechanisms (findings,
// entities, recon_nodes) behind a single interface. Backends:
//   - sqliteEntityStore: wraps existing SQLite tables (default, zero-dep)
//   - neo4jEntityStore: Cypher queries via bolt:// (optional, Docker)
//
// All entity graph operations route through this interface. The underlying
// SQLite operational tables (sessions, tool_runs, raw_output, llm_calls,
// reflections, session_memory) remain on the Store struct directly.
package store

import (
	"context"
	"time"
)

// ── Graph entity types ────────────────────────────────────────────────────

// GraphEntity is the unified entity type replacing Finding, Entity, and
// ReconNode. Every discovered asset, artifact, or vulnerability is a
// GraphEntity in the entity graph.
type GraphEntity struct {
	ID         string                 `json:"id"` // Backend-native ID (int64 string for SQLite, elementId for Neo4j)
	SessionID  string                 `json:"session_id"`
	EntityType string                 `json:"entity_type"`           // From taxonomy: domain, subdomain, ip, url, etc.
	Value      string                 `json:"value"`                 // The entity itself (e.g. "example.com", "192.168.1.1")
	SourceTool string                 `json:"source_tool"`           // Tool that discovered/produced this entity
	Confidence string                 `json:"confidence"`            // high, medium, low
	Severity   string                 `json:"severity,omitempty"`    // For vulns: critical, high, medium, low, info
	Attrs      map[string]interface{} `json:"attrs,omitempty"`       // Accumulated enrichment data (replaces JSON metadata blob)
	Status     string                 `json:"status"`                // discovered, enriching, enriched, dead
	ParentID   string                 `json:"parent_id,omitempty"`   // Parent entity ID (empty for roots)
	ParentType string                 `json:"parent_type,omitempty"` // Parent entity type
	FirstSeen  time.Time              `json:"first_seen"`
	LastSeen   time.Time              `json:"last_seen"`
}

// EnrichmentRecord tracks that a specific technique was applied to an entity.
type EnrichmentRecord struct {
	EntityID      string     `json:"entity_id"`
	EntityType    string     `json:"entity_type"`
	EntityValue   string     `json:"entity_value"`
	SessionID     string     `json:"session_id"`
	Technique     string     `json:"technique"`       // e.g. "port_scan", "web_probe", "crawl"
	Tool          string     `json:"tool"`            // actual tool used: "nmap", "webscope"
	Status        string     `json:"status"`          // pending, running, complete, failed, skipped
	FindingsCount int        `json:"findings_count"`  // child entities produced
	Notes         string     `json:"notes,omitempty"` // LLM reflection or error messages
	CreatedAt     time.Time  `json:"created_at"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"`
}

// EnrichmentGap represents an entity that is missing a specific enrichment
// technique — i.e., an entity that needs further investigation.
type EnrichmentGap struct {
	EntityID           string                 `json:"entity_id"`
	EntityType         string                 `json:"entity_type"`
	Value              string                 `json:"value"`
	ParentID           string                 `json:"parent_id,omitempty"`
	Attrs              map[string]interface{} `json:"attrs,omitempty"`
	Technique          string                 `json:"technique"`
	AnnotationPriority string                 `json:"annotation_priority,omitempty"`
}

// GraphTreeNode is a hierarchical tree node with children, used for the
// recon tree visualization.
type GraphTreeNode struct {
	ID         string                 `json:"id"`
	EntityType string                 `json:"entity_type"`
	Value      string                 `json:"value"`
	Expanded   bool                   `json:"expanded"`
	ExpandedBy string                 `json:"expanded_by,omitempty"`
	SourceTool string                 `json:"source_tool,omitempty"`
	Attrs      map[string]interface{} `json:"attrs,omitempty"`
	Children   []*GraphTreeNode       `json:"children,omitempty"`
}

// UnexpandedEntity represents an entity in the tree that hasn't been
// expanded (enriched) yet — a frontier node.
type UnexpandedEntity struct {
	ID          string `json:"id"`
	EntityType  string `json:"entity_type"`
	Value       string `json:"value"`
	ParentID    string `json:"parent_id,omitempty"`
	ParentType  string `json:"parent_type,omitempty"`
	ParentValue string `json:"parent_value,omitempty"`
}

// EntityCountItem holds entity type to count mappings.
type EntityCountItem struct {
	EntityType string `json:"entity_type"`
	Count      int    `json:"count"`
}

// EntityStatusCount summarizes entities of a type by their lifecycle status.
type EntityStatusCount struct {
	EntityType string `json:"entity_type"`
	Total      int    `json:"total"`
	Discovered int    `json:"discovered"`
	Enriching  int    `json:"enriching"`
	Enriched   int    `json:"enriched"`
	Dead       int    `json:"dead"`
}

// GraphRelationship represents a typed edge between two entities.
type GraphRelationship struct {
	FromType  string                 `json:"from_type"`
	FromValue string                 `json:"from_value"`
	RelType   string                 `json:"rel_type"` // HAS_SUBDOMAIN, RESOLVES_TO, HAS_PORT, etc.
	ToType    string                 `json:"to_type"`
	ToValue   string                 `json:"to_value"`
	Props     map[string]interface{} `json:"props,omitempty"`
}

// TargetAnnotationItem represents an annotation enrichment on a finding.
type TargetAnnotationItem struct {
	Value      string `json:"value"`      // domain, IP, or URL
	Annotation string `json:"annotation"` // e.g. "api_backend", "static_content"
	Priority   string `json:"priority"`   // "high", "low", etc.
}

// ── EntityStore interface ─────────────────────────────────────────────────

// EntityStore is the unified interface for all entity graph operations.
// Implementations: sqliteEntityStore (default), neo4jEntityStore (optional).
//
// All methods that operate on session-scoped data take a sessionID parameter.
// Cross-session methods are in the CrossSessionQuerier sub-interface.
type EntityStore interface {
	// ── Entity CRUD ────────────────────────────────────────────────────

	// UpsertEntity creates or updates an entity. Returns the entity ID.
	// If an entity with the same (sessionID, entityType, value) exists,
	// it merges attrs and updates lastSeen.
	UpsertEntity(sessionID string, entity *GraphEntity) (string, error)

	// UpsertEntities batch-upserts entities. Returns their IDs.
	UpsertEntities(sessionID string, entities []GraphEntity) ([]string, error)

	// GetEntity retrieves an entity by (sessionID, entityType, value).
	GetEntity(sessionID, entityType, value string) (*GraphEntity, error)

	// GetEntityByID retrieves an entity by its backend-native ID.
	GetEntityByID(id string) (*GraphEntity, error)

	// UpdateAttrs merges new attributes into an entity's existing attrs.
	UpdateAttrs(sessionID, entityType, value string, newAttrs map[string]interface{}) error

	// UpdateStatus sets the lifecycle status of an entity.
	UpdateStatus(sessionID, entityType, value string, status string) error

	// ── Relationships ──────────────────────────────────────────────────

	// LinkParent sets the parent of a child entity.
	LinkParent(sessionID, childType, childValue, parentType, parentValue string) error

	// LinkEntities creates a typed relationship between two entities.
	LinkEntities(sessionID, fromType, fromValue, relType, toType, toValue string, props map[string]interface{}) error

	// GetChildren returns direct children of the given entity.
	GetChildren(sessionID, entityType, value string) ([]GraphEntity, error)

	// GetParent returns the parent of the given entity, or nil if root.
	GetParent(sessionID, entityType, value string) (*GraphEntity, error)

	// GetSiblings returns entities that share the same parent.
	GetSiblings(sessionID, entityType, value string, limit int) ([]GraphEntity, error)

	// ── Enrichment Tracking ────────────────────────────────────────────

	// RecordEnrichment creates or updates an enrichment record.
	RecordEnrichment(sessionID string, rec *EnrichmentRecord) error

	// CompleteEnrichment marks an enrichment as complete.
	CompleteEnrichment(sessionID, entityType, value, technique, tool string, findingsCount int, notes string) error

	// FailEnrichment marks an enrichment as failed.
	FailEnrichment(sessionID, entityType, value, technique, tool, reason string) error

	// GetEnrichments returns all enrichments for an entity.
	GetEnrichments(sessionID, entityType, value string) ([]EnrichmentRecord, error)

	// GetCompletedTechniques returns the set of techniques already completed
	// (or running/skipped) for an entity.
	GetCompletedTechniques(sessionID, entityType, value string) (map[string]bool, error)

	// FindEnrichmentGaps finds entities missing applicable techniques.
	// techniqueMap maps entity_type → []technique_name.
	FindEnrichmentGaps(sessionID string, techniqueMap map[string][]string, limit int) ([]EnrichmentGap, error)

	// ── Queries ────────────────────────────────────────────────────────

	// GetEntityCounts returns entity counts grouped by type for a session.
	GetEntityCounts(sessionID string) ([]EntityCountItem, error)

	// GetEntityCountsByStatus returns entity counts grouped by type and lifecycle status.
	GetEntityCountsByStatus(sessionID string) ([]EntityStatusCount, error)

	// GetEntityValues returns distinct values for a given entity type.
	GetEntityValues(sessionID, entityType string, limit int) ([]string, error)

	// GetEntitiesByType returns entities of a specific type, most recent first.
	GetEntitiesByType(sessionID, entityType string, limit int) ([]GraphEntity, error)

	// GetAllEntities returns all entities for a session.
	GetAllEntities(sessionID string) ([]GraphEntity, error)

	// GetSeverityCounts returns severity → count for vulnerability findings.
	GetSeverityCounts(sessionID string) (map[string]int, error)

	// CountEntitiesFiltered returns entity counts for entities matching glob patterns.
	CountEntitiesFiltered(sessionID string, patterns []string) (map[string]int, error)

	// EntitiesMatching returns distinct values matching glob patterns.
	EntitiesMatching(sessionID string, patterns []string) ([]string, error)

	// GetHostnamesForIP returns domain/subdomain values associated with an IP.
	GetHostnamesForIP(sessionID, ip string, limit int) ([]string, error)

	// GetTargetAnnotations returns annotation-enriched entities for a session.
	GetTargetAnnotations(sessionID string) ([]TargetAnnotationItem, error)

	// CountEntitiesSince counts entities created after the Nth-most-recent tool run.
	CountEntitiesSince(sessionID string, runsBack int) (int, error)

	// ── Tree Operations ────────────────────────────────────────────────

	// IngestEntities is THE single write path for discovered entities.
	// It upserts entities, maintains the tree, and handles dual-write.
	// Returns the number of newly inserted entities.
	IngestEntities(sessionID string, entities []GraphEntity, sourceTool string) (int, error)

	// GetTree returns the full hierarchical tree for a session.
	GetTree(sessionID string) ([]*GraphTreeNode, error)

	// RenderTreeText returns a text representation of the recon tree.
	RenderTreeText(sessionID string, maxNodes int) (string, error)

	// GetUnexpandedEntities returns frontier nodes that haven't been expanded.
	GetUnexpandedEntities(sessionID string) ([]UnexpandedEntity, error)

	// GetNodeTypeCounts returns node counts by type in the tree.
	GetNodeTypeCounts(sessionID string) (map[string]int, error)

	// MarkExpanded marks a tree node as expanded by a specific tool.
	MarkExpanded(sessionID, entityType, value, tool string) error

	// ── Cross-Session Queries ──────────────────────────────────────────
	// These support memory.go's cross-session intelligence.

	// RecallEntities finds entities matching criteria across sessions.
	RecallEntities(ctx context.Context, entityType, targetPattern, similarTo string, limit int) ([]GraphEntity, error)

	// RecallRelatedEntities finds entities of related types within a session.
	RecallRelatedEntities(ctx context.Context, sessionID, entityType string) ([]GraphEntity, error)

	// GetCrossSessionEntityCounts returns entity counts for a specific session (used by cross-session context).
	GetCrossSessionEntityCounts(sessionID string) ([]EntityCountItem, error)

	// GetTargetEntitySummary returns aggregate entity counts across all sessions for a target.
	GetTargetEntitySummary(ctx context.Context, target string) ([]EntityCountItem, int, error)

	// ── Lifecycle ──────────────────────────────────────────────────────

	// Close releases any resources held by the backend.
	Close() error
}
