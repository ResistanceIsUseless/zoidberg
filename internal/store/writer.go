// Package store — writer.go provides a dual-write fan-out layer that routes
// parsed findings to both the SQLite store (operational data) and the Neo4j
// asset graph store (domain-specific ASM model).
//
// The Writer is the single entry point for all finding persistence in the agent
// loop. It ensures both stores stay in sync without the agent needing to know
// about the graph mapping logic.
//
// Neo4j writes are best-effort: if the asset graph store is nil or a write
// fails, findings still persist to SQLite. This allows graceful degradation
// when Neo4j is unavailable.
package store

import (
	"context"
	"log"

	"github.com/ResistanceIsUseless/zoidberg/internal/store/assetgraph"
)

// Writer fans out finding writes to SQLite + Neo4j asset graph.
type Writer struct {
	db    *Store            // SQLite operational store (required)
	graph *assetgraph.Store // Neo4j asset graph (optional, nil = skip)

	// sessionTarget caches the session target for graph mapping.
	// Set once via SetSessionTarget or lazily from the session.
	sessionTarget string
}

// NewWriter creates a Writer. graph may be nil if Neo4j is not configured.
func NewWriter(db *Store, graph *assetgraph.Store) *Writer {
	return &Writer{
		db:    db,
		graph: graph,
	}
}

// SetSessionTarget sets the session target (e.g. "campuscloud.io") used for
// graph mapping. Must be called before SaveFindings.
func (w *Writer) SetSessionTarget(target string) {
	w.sessionTarget = target
}

// Store returns the underlying SQLite store for direct access.
// Used by callers that need raw store operations (tool runs, LLM calls, etc.).
func (w *Writer) Store() *Store {
	return w.db
}

// Graph returns the underlying asset graph store (may be nil).
func (w *Writer) Graph() *assetgraph.Store {
	return w.graph
}

// SaveFindings persists findings to SQLite and (if configured) maps them to
// the Neo4j asset graph. Returns the count of newly inserted SQLite rows.
//
// This replaces direct calls to Store.SaveFindings in the agent loop.
func (w *Writer) SaveFindings(sessionID string, findings []Finding) (int, error) {
	// 1. SQLite write — this is the authoritative store.
	inserted, err := w.db.SaveFindings(sessionID, findings)
	if err != nil {
		return 0, err
	}

	// 2. Neo4j graph write — best-effort.
	if w.graph != nil && len(findings) > 0 {
		w.emitToGraph(sessionID, findings)
	}

	return inserted, nil
}

// IngestFindingsToTree delegates to the SQLite store's recon tree ingestion.
func (w *Writer) IngestFindingsToTree(sessionID string, findings []Finding, sourceTool string) error {
	return w.db.IngestFindingsToTree(sessionID, findings, sourceTool)
}

// emitToGraph maps findings to graph upserts and writes them to Neo4j.
// All errors are logged but do not propagate — Neo4j is best-effort.
func (w *Writer) emitToGraph(sessionID string, findings []Finding) {
	// Convert store.Finding -> assetgraph.FindingInput
	inputs := make([]assetgraph.FindingInput, len(findings))
	for i, f := range findings {
		inputs[i] = assetgraph.FindingInput{
			EntityType: f.EntityType,
			Value:      f.Value,
			SourceTool: f.SourceTool,
			Severity:   f.Severity,
			Metadata:   f.Metadata,
		}
	}

	// Map to graph operations
	result := assetgraph.MapFindings(inputs, sessionID, w.sessionTarget)
	if result.IsEmpty() {
		return
	}

	ctx := context.Background()

	// Batch upsert nodes
	if len(result.Nodes) > 0 {
		if err := w.graph.UpsertNodes(ctx, result.Nodes); err != nil {
			log.Printf("[writer] Failed to upsert %d graph nodes: %v", len(result.Nodes), err)
		} else {
			log.Printf("[writer] Upserted %d graph nodes to Neo4j", len(result.Nodes))
		}
	}

	// Batch upsert relationships
	if len(result.Rels) > 0 {
		if err := w.graph.UpsertRelationships(ctx, result.Rels); err != nil {
			log.Printf("[writer] Failed to upsert %d graph relationships: %v", len(result.Rels), err)
		} else {
			log.Printf("[writer] Upserted %d graph relationships to Neo4j", len(result.Rels))
		}
	}
}

// Close closes the graph store (if configured). The SQLite store is managed
// separately by the caller.
func (w *Writer) Close() error {
	if w.graph != nil {
		return w.graph.Close()
	}
	return nil
}
