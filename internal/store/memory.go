package store

import (
	"context"
	"fmt"
)

// SemanticQuery represents a query for semantic memory retrieval.
type SemanticQuery struct {
	EntityType string // Filter by entity type
	Target     string // Filter by target domain/IP
	SimilarTo  string // Find entities similar to this value
	Limit      int    // Max results
}

// SemanticResult represents a finding retrieved via semantic query.
type SemanticResult struct {
	Finding    Finding
	Similarity float64
}

// MemoryStore provides semantic memory capabilities on top of the entity graph.
// Cross-session recall and intelligent context retrieval route through
// EntityStore methods instead of direct SQL queries.
type MemoryStore struct {
	store *Store
}

// NewMemoryStore creates a new semantic memory layer.
func NewMemoryStore(store *Store) *MemoryStore {
	return &MemoryStore{store: store}
}

// Recall finds findings matching the given query criteria.
// Delegates to EntityGraph.RecallEntities for backend-agnostic cross-session queries.
func (m *MemoryStore) Recall(ctx context.Context, query SemanticQuery) ([]SemanticResult, error) {
	if query.Limit <= 0 {
		query.Limit = 10
	}

	entities, err := m.store.EntityGraph.RecallEntities(ctx, query.EntityType, query.Target, query.SimilarTo, query.Limit)
	if err != nil {
		return nil, fmt.Errorf("semantic recall: %w", err)
	}

	results := make([]SemanticResult, len(entities))
	for i, ge := range entities {
		results[i] = SemanticResult{
			Finding:    graphEntityToFinding(ge),
			Similarity: 1.0, // Placeholder — would use vector similarity in production
		}
	}
	return results, nil
}

// RecallRelatedEntities finds entities that are typically found together.
// For example, if we found a domain, recall related IPs, ports, services.
// Delegates to EntityGraph.RecallRelatedEntities for backend-agnostic queries.
func (m *MemoryStore) RecallRelatedEntities(ctx context.Context, sessionID string, entityType string) ([]Finding, error) {
	entities, err := m.store.EntityGraph.RecallRelatedEntities(ctx, sessionID, entityType)
	if err != nil {
		return nil, err
	}

	findings := make([]Finding, len(entities))
	for i, ge := range entities {
		findings[i] = graphEntityToFinding(ge)
	}
	return findings, nil
}

// GetSessionContext retrieves relevant context from previous sessions for the same target.
// Session queries stay on the SQLite operational tables; entity counts route through EntityGraph.
func (m *MemoryStore) GetSessionContext(ctx context.Context, target string, currentSessionID string) (SessionContext, error) {
	// Get all previous sessions for this target (sessions table stays on Store).
	sessions, err := m.store.db.QueryContext(ctx, `
		SELECT id, target, mode, objective, status, iteration, total_cost, total_tokens, created_at, updated_at
		FROM sessions
		WHERE target = ? AND id != ?
		ORDER BY created_at DESC
		LIMIT 5
	`, target, currentSessionID)
	if err != nil {
		return SessionContext{}, fmt.Errorf("query previous sessions: %w", err)
	}
	defer sessions.Close()

	var previous []Session
	for sessions.Next() {
		var s Session
		err := sessions.Scan(&s.ID, &s.Target, &s.Mode, &s.Objective, &s.Status,
			&s.Iteration, &s.TotalCost, &s.TotalTokens, &s.CreatedAt, &s.UpdatedAt)
		if err != nil {
			continue
		}
		previous = append(previous, s)
	}

	// Get entity counts from most recent successful session via EntityGraph.
	var bestSession *Session
	if len(previous) > 0 {
		for i := range previous {
			if previous[i].Status == "done" {
				bestSession = &previous[i]
				break
			}
		}
	}

	counts := make(map[string]int)
	if bestSession != nil {
		ec, err := m.store.EntityGraph.GetCrossSessionEntityCounts(bestSession.ID)
		if err == nil {
			for _, c := range ec {
				counts[c.EntityType] = c.Count
			}
		}
	}

	return SessionContext{
		PreviousSessions: previous,
		BestCounts:       counts,
	}, nil
}

// SessionContext holds context from previous sessions for the same target.
type SessionContext struct {
	PreviousSessions []Session      `json:"previous_sessions"`
	BestCounts       map[string]int `json:"best_counts"`
}

// GetTargetSummary returns a summary of all findings for a target across all sessions.
// Delegates to EntityGraph.GetTargetEntitySummary for backend-agnostic cross-session queries.
func (m *MemoryStore) GetTargetSummary(ctx context.Context, target string) (TargetSummary, error) {
	counts, sessionCount, err := m.store.EntityGraph.GetTargetEntitySummary(ctx, target)
	if err != nil {
		return TargetSummary{}, fmt.Errorf("target summary: %w", err)
	}

	// Convert EntityCountItem to EntityCount for backward compatibility.
	ecounts := make([]EntityCount, len(counts))
	for i, c := range counts {
		ecounts[i] = EntityCount{EntityType: c.EntityType, Count: c.Count}
	}

	return TargetSummary{
		Target:       target,
		SessionCount: sessionCount,
		EntityCounts: ecounts,
	}, nil
}

// TargetSummary provides an aggregate view of findings for a target.
type TargetSummary struct {
	Target       string        `json:"target"`
	SessionCount int           `json:"session_count"`
	EntityCounts []EntityCount `json:"entity_counts"`
}
