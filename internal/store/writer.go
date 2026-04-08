// Package store — writer.go provides a dual-write fan-out layer that routes
// parsed findings to both the SQLite store (operational data) and the Neo4j
// asset graph store (domain-specific ASM model).
//
// The Writer is the single entry point for all finding persistence in the agent
// loop. It ensures both stores stay in sync without the agent needing to know
// about the graph mapping logic.
//
// Two graph-write paths:
//  1. EmitRawToGraph: tool-specific emitters parse raw tool output directly
//     into graph operations. Preferred when available — richer output with
//     cyclical trigger detection.
//  2. emitToGraph (fallback): generic mapper converts parsed findings into
//     graph operations. Used when no tool-specific emitter is registered.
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

	// emitters is the registry of per-tool graph emitters. If nil, all
	// graph writes go through the generic mapper.
	emitters *assetgraph.EmitterRegistry

	// sessionTarget caches the session target for graph mapping.
	// Set once via SetSessionTarget or lazily from the session.
	sessionTarget string

	// cyclicalCallback is called when an emitter detects a cyclical trigger.
	// The pipeline engine registers this to re-queue affected stages.
	cyclicalCallback func(triggers []assetgraph.CyclicalTrigger)
}

// NewWriter creates a Writer. graph may be nil if Neo4j is not configured.
func NewWriter(db *Store, graph *assetgraph.Store) *Writer {
	return &Writer{
		db:    db,
		graph: graph,
	}
}

// SetEmitterRegistry configures the per-tool emitter registry. When set,
// EmitRawToGraph will use tool-specific emitters instead of the generic mapper.
func (w *Writer) SetEmitterRegistry(r *assetgraph.EmitterRegistry) {
	w.emitters = r
}

// SetCyclicalCallback registers a function to be called when cyclical triggers
// are detected by emitters. The pipeline engine uses this to re-queue stages.
func (w *Writer) SetCyclicalCallback(cb func([]assetgraph.CyclicalTrigger)) {
	w.cyclicalCallback = cb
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
// If a tool-specific emitter has already run via EmitRawToGraph, the caller
// should pass emitterRan=true via SaveFindingsWithEmitter to skip the
// generic mapper fallback.
func (w *Writer) SaveFindings(sessionID string, findings []Finding) (int, error) {
	return w.saveFindingsInternal(sessionID, findings, false)
}

// SaveFindingsSkipGraph persists findings to SQLite only, skipping the graph
// write. Used when EmitRawToGraph has already written to the graph for this
// tool run.
func (w *Writer) SaveFindingsSkipGraph(sessionID string, findings []Finding) (int, error) {
	return w.saveFindingsInternal(sessionID, findings, true)
}

func (w *Writer) saveFindingsInternal(sessionID string, findings []Finding, skipGraph bool) (int, error) {
	// 1. SQLite write — this is the authoritative store.
	inserted, err := w.db.SaveFindings(sessionID, findings)
	if err != nil {
		return 0, err
	}

	// 2. Neo4j graph write — best-effort (skip if emitter already handled this).
	if !skipGraph && w.graph != nil && len(findings) > 0 {
		w.emitToGraph(sessionID, findings)
	}

	return inserted, nil
}

// EmitRawToGraph runs the tool-specific emitter against raw tool output,
// writing directly to the Neo4j graph. Returns true if an emitter was found
// and executed (meaning the caller should use SaveFindingsSkipGraph to avoid
// double-writing). Returns false if no emitter exists for this tool.
//
// This is the preferred graph-write path — it produces richer graph data
// including cyclical trigger detection, unique header analysis, and proper
// pipeline stage assignment.
func (w *Writer) EmitRawToGraph(sessionID, toolName string, rawOutput []byte) bool {
	if w.graph == nil || w.emitters == nil {
		return false
	}

	emitter := w.emitters.Get(toolName)
	if emitter == nil {
		return false
	}

	ctx := assetgraph.EmitContext{
		ScanID:        sessionID,
		SessionTarget: w.sessionTarget,
		SourceTool:    toolName,
	}

	result, err := emitter.Emit(rawOutput, ctx)
	if err != nil {
		log.Printf("[writer] Emitter %s failed: %v — falling back to generic mapper", toolName, err)
		return false
	}

	if result == nil || result.IsEmpty() {
		return true // emitter ran but produced nothing — still skip generic mapper
	}

	assetgraph.LogEmitResult(toolName, result)

	bgCtx := context.Background()

	// Batch upsert nodes
	if len(result.Nodes) > 0 {
		if err := w.graph.UpsertNodes(bgCtx, result.Nodes); err != nil {
			log.Printf("[writer] Emitter %s: failed to upsert %d nodes: %v", toolName, len(result.Nodes), err)
		}
	}

	// Batch upsert relationships
	if len(result.Rels) > 0 {
		if err := w.graph.UpsertRelationships(bgCtx, result.Rels); err != nil {
			log.Printf("[writer] Emitter %s: failed to upsert %d rels: %v", toolName, len(result.Rels), err)
		}
	}

	// Forward cyclical triggers to the pipeline engine.
	if len(result.CyclicalTriggers) > 0 && w.cyclicalCallback != nil {
		w.cyclicalCallback(result.CyclicalTriggers)
	}

	return true
}

// IngestFindingsToTree delegates to the SQLite store's recon tree ingestion.
func (w *Writer) IngestFindingsToTree(sessionID string, findings []Finding, sourceTool string) error {
	return w.db.IngestFindingsToTree(sessionID, findings, sourceTool)
}

// emitToGraph maps findings to graph upserts and writes them to Neo4j.
// This is the generic fallback path — used when no tool-specific emitter exists.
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
