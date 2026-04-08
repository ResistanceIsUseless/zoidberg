# Plan: Hybrid SQLite + Neo4j Entity Store

## Summary

Replace the 3 parallel entity storage tables (findings, entities, recon_nodes) with a single `EntityStore` interface backed by either SQLite (default) or Neo4j (optional, via Docker). SQLite retains operational data (sessions, tool_runs, raw_output, llm_calls, reflections). The entity graph — entities, enrichments, relationships, findings — routes through the `EntityStore` interface.

## Architecture

```
                    ┌─────────────────────────┐
                    │     EntityStore          │
                    │     (interface)          │
                    └────────┬────────────────┘
                             │
              ┌──────────────┴──────────────┐
              │                             │
    ┌─────────▼──────────┐     ┌───────────▼──────────┐
    │ sqliteEntityStore   │     │ neo4jEntityStore      │
    │ (default, zero-dep) │     │ (optional, Docker)    │
    │ Uses existing       │     │ Cypher queries via    │
    │ entities+enrichments│     │ neo4j-go-driver/v5    │
    │ tables in SQLite    │     │ bolt://localhost:7687 │
    └─────────────────────┘     └──────────────────────┘
```

SQLite (always present):
- sessions, tool_runs, raw_output, llm_calls, reflections, session_memory

EntityStore (SQLite or Neo4j):
- Entities (all types from taxonomy)
- Enrichment tracking (technique × tool × entity)
- Relationships (parent-child hierarchy + backward edges)
- Tree operations (walk, render, unexpanded nodes)

## Step 1: Define EntityStore Interface

**File**: `internal/store/graph.go` (NEW)

### Types

```go
// GraphEntity — unified entity type replacing Finding, Entity, ReconNode
type GraphEntity struct {
    ID         string                 // Backend-native ID
    SessionID  string
    EntityType string                 // From taxonomy
    Value      string                 // The entity itself
    SourceTool string
    Confidence string
    Severity   string                 // For findings (vuln, secret, misconfig)
    Attrs      map[string]interface{} // Accumulated enrichment data
    Status     string                 // discovered, enriching, enriched, dead
    ParentID   string                 // Parent entity ID
    ParentType string
    FirstSeen  time.Time
    LastSeen   time.Time
}

// EnrichmentRecord — tracks technique applied to entity
type EnrichmentRecord struct {
    EntityID, EntityType, EntityValue string
    Technique, Tool, Status string
    FindingsCount int
    Notes string
    CreatedAt time.Time
    CompletedAt *time.Time
}

// EnrichmentGap — entity missing a technique
type EnrichmentGap struct {
    EntityID, EntityType, Value, ParentID string
    Attrs map[string]interface{}
    Technique, AnnotationPriority string
}

// GraphTreeNode — hierarchical tree node with children
type GraphTreeNode struct {
    ID, EntityType, Value string
    Expanded bool
    ExpandedBy, SourceTool string
    Attrs map[string]interface{}
    Children []*GraphTreeNode
}

// UnexpandedEntity, EntityCountItem, EntityStatusCount, GraphRelationship
```

### Interface Methods (grouped by category)

**Entity CRUD (6 methods)**:
- `UpsertEntity(sessionID, *GraphEntity) (string, error)`
- `UpsertEntities(sessionID, []GraphEntity) ([]string, error)`
- `GetEntity(sessionID, entityType, value) (*GraphEntity, error)`
- `GetEntityByID(id) (*GraphEntity, error)`
- `UpdateAttrs(sessionID, entityType, value, newAttrs) error`
- `UpdateStatus(sessionID, entityType, value, status) error`

**Relationships (5 methods)**:
- `LinkParent(sessionID, childType, childValue, parentType, parentValue) error`
- `LinkEntities(sessionID, fromType, fromValue, relType, toType, toValue, props) error`
- `GetChildren(sessionID, entityType, value) ([]GraphEntity, error)`
- `GetParent(sessionID, entityType, value) (*GraphEntity, error)`
- `GetSiblings(sessionID, entityType, value, limit) ([]GraphEntity, error)`

**Enrichment Tracking (5 methods)**:
- `RecordEnrichment(sessionID, *EnrichmentRecord) error`
- `CompleteEnrichment(sessionID, entityType, value, technique, tool, findingsCount, notes) error`
- `FailEnrichment(sessionID, entityType, value, technique, tool, reason) error`
- `GetEnrichments(sessionID, entityType, value) ([]EnrichmentRecord, error)`
- `GetCompletedTechniques(sessionID, entityType, value) (map[string]bool, error)`
- `FindEnrichmentGaps(sessionID, techniqueMap, limit) ([]EnrichmentGap, error)`

**Queries (9 methods)** — covers all 37 external finding query call sites:
- `GetEntityCounts(sessionID) ([]EntityCountItem, error)` — 14 call sites
- `GetEntityCountsByStatus(sessionID) ([]EntityStatusCount, error)` — 1 call site
- `GetEntityValues(sessionID, entityType, limit) ([]string, error)` — 10 call sites
- `GetEntitiesByType(sessionID, entityType, limit) ([]GraphEntity, error)`
- `GetAllEntities(sessionID) ([]GraphEntity, error)` — 1 call site
- `GetSeverityCounts(sessionID) (map[string]int, error)` — 2 call sites
- `CountEntitiesFiltered(sessionID, patterns) (map[string]int, error)` — 1 call site
- `EntitiesMatching(sessionID, patterns) ([]string, error)` — 1 call site
- `GetHostnamesForIP(sessionID, ip, limit) ([]string, error)` — 3 call sites
- `GetTargetAnnotations(sessionID) ([]TargetAnnotation, error)` — 3 call sites
- `CountEntitiesSince(sessionID, runsBack) (int, error)` — 1 call site

**Tree Operations (6 methods)** — replaces recon_nodes:
- `IngestEntities(sessionID, []GraphEntity, sourceTool) (int, error)` — THE single write path
- `GetTree(sessionID) ([]*GraphTreeNode, error)` — 3 call sites
- `RenderTreeText(sessionID, maxNodes) (string, error)` — 3 call sites
- `GetUnexpandedEntities(sessionID, entityType, limit) ([]UnexpandedEntity, error)` — 2 call sites
- `GetNodeTypeCounts(sessionID) (map[string]int, error)` — 1 call site
- `MarkExpanded(sessionID, entityType, value, tool) error`

**Lifecycle (1 method)**:
- `Close() error`

## Step 2: SQLite Backend (`sqliteEntityStore`)

**File**: `internal/store/graph_sqlite.go` (NEW)

Wraps existing `entities`, `enrichments`, `findings`, and `recon_nodes` tables behind the `EntityStore` interface. This is a **mechanical refactor** — no behavior changes.

Key implementation decisions:
- `UpsertEntity` → calls current `CreateEntity` logic (INSERT ON CONFLICT)
- `IngestEntities` → calls current `SaveFindings` + `IngestFindingsToTree` + dual-write to entities
- `GetEntityCounts` → queries `findings` table (preserves current behavior)
- `GetEntityValues` → queries `findings` table (preserves current behavior)
- `GetTree` → calls current `GetReconTree`
- `RenderTreeText` → calls current `RenderTreeText`
- `FindEnrichmentGaps` → calls current `FindEnrichmentGaps`
- `MarkExpanded` → calls current `MarkNodeExpandedByValue`
- Parent linking → calls `UpsertReconNode` with parent_id + `UpdateEntityMetadata` on entities

**No tables are dropped in this step.** The SQLite backend delegates to existing code. This ensures zero regression.

### Adapter: GraphEntity ↔ Finding/Entity/ReconNode

```go
func findingToGraphEntity(f Finding) GraphEntity { ... }
func graphEntityToFinding(ge GraphEntity) Finding { ... }
func entityToGraphEntity(e Entity) GraphEntity { ... }
func reconNodeToGraphTreeNode(rn *ReconTreeNode) *GraphTreeNode { ... }
```

## Step 3: Add Neo4j Go Driver

```
go get github.com/neo4j/neo4j-go-driver/v5
```

No code changes — just the dependency.

## Step 4: Config

**File**: `internal/config/config.go` — add `GraphStoreConfig`

```go
type GraphStoreConfig struct {
    Enabled  bool   `yaml:"enabled"`
    Driver   string `yaml:"driver"`   // "neo4j" or "sqlite" (default)
    URI      string `yaml:"uri"`      // bolt://localhost:7687
    Username string `yaml:"username"`
    Password string `yaml:"password"`
    Database string `yaml:"database"` // neo4j database name
}
```

**File**: `config.yaml` — add section

```yaml
graph_store:
  enabled: false      # Set to true to use Neo4j
  driver: sqlite      # sqlite | neo4j
  uri: bolt://localhost:7687
  username: neo4j
  password: ${NEO4J_PASSWORD}
  database: zoidberg
```

## Step 5: Neo4j Backend (`neo4jEntityStore`)

**File**: `internal/store/graph_neo4j.go` (NEW)

### Node Labels

Each entity_type from taxonomy → Neo4j label:
- `subdomain` → `:Subdomain`
- `ip` → `:IP`
- `port` → `:Port`
- `url` → `:URL`
- `domain` → `:Domain`
- `service` → `:Service`
- `tls_endpoint` → `:TLSEndpoint`
- `vulnerability` → `:Vulnerability`
- `secret` → `:Secret`
- `misconfiguration` → `:Misconfiguration`
- Others → `:Entity` with `entity_type` property

### Relationship Types

Hierarchy:
- `(:Domain)-[:HAS_SUBDOMAIN]->(:Subdomain)`
- `(:Subdomain)-[:RESOLVES_TO]->(:IP)`
- `(:IP)-[:HAS_PORT]->(:Port)`
- `(:Port)-[:SERVES]->(:URL)`
- `(:Port)-[:HAS_SERVICE]->(:Service)`

Enrichment (self-edge):
- `(e)-[:ENRICHED_BY {technique, tool, status, findings_count, created_at, completed_at}]->(e)`

Findings:
- `(parent)-[:HAS_FINDING]->(finding)`

Backward edges (pipeline cycles):
- `(:TLSEndpoint)-[:DISCOVERED]->(:Subdomain)`
- `(:IP)-[:PTR_RESOLVES]->(:Subdomain)`
- `(:URL)-[:REFERENCES_HOST]->(:Subdomain)`

### Key Cypher Queries

```cypher
// UpsertEntity
MERGE (e:Subdomain {session_id: $sid, value: $val})
ON CREATE SET e += $attrs, e.source_tool = $tool, e.status = 'discovered',
              e.first_seen = datetime(), e.last_seen = datetime()
ON MATCH SET e += $attrs, e.last_seen = datetime()
RETURN elementId(e)

// FindEnrichmentGaps
MATCH (e {session_id: $sid})
WHERE e.entity_type = $type AND e.status <> 'dead'
  AND NOT (e)-[:ENRICHED_BY {technique: $tech}]->(e)
RETURN e.value, e.entity_type, elementId(e)

// GetTree (full hierarchy)
MATCH path = (root {session_id: $sid})-[*0..5]->(leaf)
WHERE NOT ()-[:HAS_SUBDOMAIN|RESOLVES_TO|HAS_PORT|SERVES]->(root)
RETURN path

// RenderTreeText — walks hierarchy and formats
// (reuse Go formatting logic from RenderTreeText, feed it GraphTreeNodes)
```

### Constraints (created at init)

```cypher
CREATE CONSTRAINT IF NOT EXISTS FOR (d:Domain) REQUIRE (d.session_id, d.value) IS UNIQUE
CREATE CONSTRAINT IF NOT EXISTS FOR (s:Subdomain) REQUIRE (s.session_id, s.value) IS UNIQUE
CREATE CONSTRAINT IF NOT EXISTS FOR (i:IP) REQUIRE (i.session_id, i.value) IS UNIQUE
CREATE CONSTRAINT IF NOT EXISTS FOR (p:Port) REQUIRE (p.session_id, p.value) IS UNIQUE
CREATE CONSTRAINT IF NOT EXISTS FOR (u:URL) REQUIRE (u.session_id, u.value) IS UNIQUE
```

## Step 6: Factory Function

**File**: `internal/store/store.go` — add `NewEntityStore`

```go
func NewEntityStore(cfg *config.GraphStoreConfig, sqliteStore *Store) (EntityStore, error) {
    if cfg == nil || !cfg.Enabled || cfg.Driver == "sqlite" || cfg.Driver == "" {
        return newSQLiteEntityStore(sqliteStore), nil
    }
    if cfg.Driver == "neo4j" {
        return newNeo4jEntityStore(cfg)
    }
    return nil, fmt.Errorf("unknown graph_store driver: %s", cfg.Driver)
}
```

**File**: `internal/store/store.go` — add `EntityGraph` field to `Store`

```go
type Store struct {
    db          *sql.DB
    EntityGraph EntityStore  // entity graph backend
}
```

Initialized in `New()`:
```go
func New(dbPath string, graphCfg *config.GraphStoreConfig) (*Store, error) {
    // ... existing SQLite init ...
    s := &Store{db: db}
    s.EntityGraph, err = NewEntityStore(graphCfg, s)
    // ...
}
```

## Step 7: Refactor Write Paths

**66 external call sites** need to change. Grouped by file:

### `internal/agent/iteration.go` (3 write sites)
- Line 323: `a.store.SaveFindings()` → `a.store.EntityGraph.IngestEntities()`
- Line 335: `a.store.SaveFindings()` (synthetics) → `a.store.EntityGraph.IngestEntities()`
- Line 348: `a.store.IngestFindingsToTree()` → REMOVED (IngestEntities handles tree)

### `internal/agent/subagent.go` (3 write sites)
- Line 544: `sa.coordinator.store.SaveFindings()` → `sa.coordinator.store.EntityGraph.IngestEntities()`
- Line 560: `sa.coordinator.store.SaveFindings()` (synthetics) → `sa.coordinator.store.EntityGraph.IngestEntities()`
- Line 572: `sa.coordinator.store.IngestFindingsToTree()` → REMOVED

### `internal/agent/concurrent.go` (2 write sites)
- Line 171: `a.store.SaveFindings()` → `a.store.EntityGraph.IngestEntities()`
- Line 181: `a.store.SaveFindings()` (synthetics) → `a.store.EntityGraph.IngestEntities()`

### `internal/agent/agent.go` (enrichment loop, ~8 sites)
- Line 425: `a.store.CreateEntity()` → `a.store.EntityGraph.UpsertEntity()`
- Line 757: `a.store.RecordEnrichment()` → `a.store.EntityGraph.RecordEnrichment()`
- Line 775: `a.store.FailEnrichment()` → `a.store.EntityGraph.FailEnrichment()`
- Line 784: `a.store.RecordEnrichment()` → `a.store.EntityGraph.RecordEnrichment()`
- Line 806: `a.store.FailEnrichment()` → `a.store.EntityGraph.FailEnrichment()`
- Line 809: `a.store.FailEnrichment()` → `a.store.EntityGraph.FailEnrichment()`
- Line 812: `a.store.CompleteEnrichment()` → `a.store.EntityGraph.CompleteEnrichment()`
- Line 816-821: `a.store.GetCompletedTechniques()` + `UpdateEntityStatus()` → `a.store.EntityGraph.GetCompletedTechniques()` + `UpdateStatus()`
- Line 848: `a.store.SaveFindings()` (AI review) → `a.store.EntityGraph.IngestEntities()`
- Line 858: `a.store.CreateEntity()` (AI review children) → `a.store.EntityGraph.UpsertEntity()` + `LinkParent()`

## Step 8: Refactor Read Paths

### `internal/agent/context.go` (4 read sites)
- Line 174: `CountFindingsFiltered()` → `EntityGraph.CountEntitiesFiltered()`
- Line 181: `GetEntityCounts()` → `EntityGraph.GetEntityCounts()`
- Line 192: `GetNotableFindings()` → `EntityGraph.GetEntitiesByType()`
- Line 280: `GetSeverityCounts()` → `EntityGraph.GetSeverityCounts()`
- Line 338: `RenderTreeText()` → `EntityGraph.RenderTreeText()`

### `internal/agent/planning.go` (4 read sites)
- Line 238: `GetEntityCounts()` → `EntityGraph.GetEntityCounts()`
- Line 261: `GetTargetAnnotations()` → `EntityGraph.GetTargetAnnotations()`
- Line 297: `GetEntityCounts()` → `EntityGraph.GetEntityCounts()`
- Line 304: `GetTargetAnnotations()` → `EntityGraph.GetTargetAnnotations()`
- Line 388: `GetTargetAnnotations()` → `EntityGraph.GetTargetAnnotations()`
- Line 821: `GetEntityCountsByStatus()` → `EntityGraph.GetEntityCountsByStatus()`

### `internal/agent/decider.go` (1 read site)
- Line 448: `store.FindEnrichmentGaps()` → `EntityGraph.FindEnrichmentGaps()`

### `internal/agent/intelligence.go` (3 read sites)
- Line 268: `GetEntityWithEnrichments()` → `EntityGraph.GetEntity()` + `GetEnrichments()`
- Line 294: `GetEntity()` → `EntityGraph.GetEntityByID()`
- Line 302: `GetSiblingEntities()` → `EntityGraph.GetSiblings()`

### `internal/agent/agent.go` (read sites, ~10)
- Line 1384: `GetEnrichments()` → `EntityGraph.GetEnrichments()`
- Line 1673: `GetFindingValues()` → `EntityGraph.GetEntityValues()`
- Line 1842-1950+: `GetHostnamesForIP()`, `GetFindingValues()` → corresponding EntityGraph methods

### `internal/agent/subagent.go` (read sites)
- Line 467: `GetHostnamesForIP()` → `EntityGraph.GetHostnamesForIP()`
- Line 847: `GetEntityCounts()` → `EntityGraph.GetEntityCounts()`
- Line 896: `RenderTreeText()` → `EntityGraph.RenderTreeText()`
- Line 951: `GetUnexpandedNodes()` → `EntityGraph.GetUnexpandedEntities()`
- Line 958: `GetNodeTypeCounts()` → `EntityGraph.GetNodeTypeCounts()`
- Line 969: `GetEntityCounts()` → `EntityGraph.GetEntityCounts()`
- Line 1018: `GetUnexpandedNodes()` → `EntityGraph.GetUnexpandedEntities()`

### `internal/agent/synthesis.go` (read sites)
- Line 290-314: `GetFindingValues()` → `EntityGraph.GetEntityValues()`

### `internal/reporting/report.go` (read sites)
- Line 245: `GetEntityCounts()` → `EntityGraph.GetEntityCounts()`
- Line 254: `GetNotableFindings()` → `EntityGraph.GetEntitiesByType()`
- Line 274: `GetSeverityCounts()` → `EntityGraph.GetSeverityCounts()`
- Line 287: `GetReconTree()` → `EntityGraph.GetTree()`
- Line 291: `RenderTreeText()` → `EntityGraph.RenderTreeText()`

### `internal/agent/iteration.go` (read sites)
- Line 83: `FindingsMatching()` → `EntityGraph.EntitiesMatching()`
- Line 371: `GetEntityCounts()` → `EntityGraph.GetEntityCounts()`

### Other consumers
- `internal/channel/gateway.go` (2 sites): `GetEntityCounts()`
- `internal/webui/handlers.go` (3 sites): `GetEntityCounts()`, `GetNotableFindings()`
- `internal/store/memory.go` (3 sites): Direct SQL on findings — needs conversion
- `cmd/zoidberg/main.go` (2 sites): `GetReconTree()`, `GetAllFindings()`
- `cmd/zoidberg/status.go` (1 site): `GetEntityCounts()`
- `internal/agent/coordinator.go` (1 site): `GetNotableFindings()` for IP spawning

## Step 9: Drop recon_nodes

After Steps 7-8 are complete and all consumers use EntityStore:
- Remove `recon_nodes` table creation from `migrate()`
- Remove all `recontree.go` methods (they're now behind the interface)
- The SQLite backend still uses the recon_nodes table internally if needed, but external consumers don't know about it

## Step 10: Unit Tests

- `internal/store/graph_sqlite_test.go` — test all EntityStore methods via SQLite backend
- `internal/store/graph_neo4j_test.go` — test all EntityStore methods via Neo4j (requires Docker, skipped in CI unless NEO4J_URI set)
- Test adapter functions: GraphEntity ↔ Finding/Entity/ReconNode conversions

## Step 11: Build + Test

```bash
go build -buildvcs=false ./cmd/zoidberg/
go test -buildvcs=false ./...
```

## Step 12: Update todo.md

Add completed work to todo.md.

## Migration Notes

- **Zero data migration**: New sessions use EntityStore. Old sessions still readable via SQLite backend (findings table preserved).
- **Backward compatibility**: SQLite backend delegates to existing tables. No behavior change for existing installs.
- **Neo4j is additive**: Users who want it run `docker run neo4j:5-community` and set config. Everyone else gets SQLite as before.
- **memory.go direct SQL**: 3 call sites bypass the Store API. These need to be converted to use EntityStore or have the EntityStore expose the needed queries.

## Risk Assessment

| Risk | Mitigation |
|------|-----------|
| Interface too large (31 methods) | Can split into sub-interfaces later (EntityReader, EntityWriter, TreeWalker) |
| Neo4j latency vs SQLite | Bolt protocol over localhost is <1ms per query |
| Neo4j container not running | Factory returns error with clear message; SQLite fallback always works |
| Dual-write during migration | SQLite backend preserves current dual-write behavior internally |
| Test coverage gap for Neo4j | Skip Neo4j tests in CI; run locally with Docker |
