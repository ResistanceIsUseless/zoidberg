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

// MemoryStore provides semantic memory capabilities on top of SQLite.
// This enables cross-session recall and intelligent context retrieval.
type MemoryStore struct {
	store *Store
}

// NewMemoryStore creates a new semantic memory layer.
func NewMemoryStore(store *Store) *MemoryStore {
	return &MemoryStore{store: store}
}

// Recall finds findings matching the given query criteria.
func (m *MemoryStore) Recall(ctx context.Context, query SemanticQuery) ([]SemanticResult, error) {
	if query.Limit <= 0 {
		query.Limit = 10
	}

	// Build query based on criteria
	sql := `
		SELECT id, session_id, entity_type, value, source_tool, confidence, metadata, created_at
		FROM findings
		WHERE 1=1
	`
	args := []interface{}{}

	if query.EntityType != "" {
		sql += " AND entity_type = ?"
		args = append(args, query.EntityType)
	}

	if query.Target != "" {
		sql += " AND session_id IN (SELECT id FROM sessions WHERE target LIKE ?)"
		args = append(args, "%"+query.Target+"%")
	}

	if query.SimilarTo != "" {
		// Simple substring matching for now
		// In production, this would use embeddings and vector similarity
		sql += " AND value LIKE ?"
		args = append(args, "%"+query.SimilarTo+"%")
	}

	sql += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, query.Limit)

	rows, err := m.store.db.QueryContext(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("semantic recall query: %w", err)
	}
	defer rows.Close()

	var results []SemanticResult
	for rows.Next() {
		var f Finding
		err := rows.Scan(&f.ID, &f.SessionID, &f.EntityType, &f.Value,
			&f.SourceTool, &f.Confidence, &f.Metadata, &f.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		results = append(results, SemanticResult{
			Finding:    f,
			Similarity: 1.0, // Placeholder - would use vector similarity in production
		})
	}

	return results, nil
}

// RecallRelatedEntities finds entities that are typically found together.
// For example, if we found a domain, recall related IPs, ports, services.
func (m *MemoryStore) RecallRelatedEntities(ctx context.Context, sessionID string, entityType string) ([]Finding, error) {
	// Define entity relationships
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
		return nil, nil // No related types defined
	}

	var results []Finding
	for _, related := range relatedTypes {
		rows, err := m.store.db.QueryContext(ctx, `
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
				results = append(results, f)
			}
		}
		rows.Close()
	}

	return results, nil
}

// GetSessionContext retrieves relevant context from previous sessions for the same target.
func (m *MemoryStore) GetSessionContext(ctx context.Context, target string, currentSessionID string) (SessionContext, error) {
	// Get all previous sessions for this target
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

	// Get entity counts from most recent successful session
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
		ec, err := m.store.GetEntityCounts(bestSession.ID)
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
func (m *MemoryStore) GetTargetSummary(ctx context.Context, target string) (TargetSummary, error) {
	rows, err := m.store.db.QueryContext(ctx, `
		SELECT f.entity_type, COUNT(*) as cnt
		FROM findings f
		JOIN sessions s ON f.session_id = s.id
		WHERE s.target = ?
		GROUP BY f.entity_type
	`, target)
	if err != nil {
		return TargetSummary{}, fmt.Errorf("target summary query: %w", err)
	}
	defer rows.Close()

	summary := TargetSummary{Target: target}
	for rows.Next() {
		var et string
		var cnt int
		if err := rows.Scan(&et, &cnt); err != nil {
			continue
		}
		summary.EntityCounts = append(summary.EntityCounts, EntityCount{
			EntityType: et,
			Count:      cnt,
		})
	}

	// Get unique session count
	m.store.db.QueryRowContext(ctx, `
		SELECT COUNT(DISTINCT id) FROM sessions WHERE target = ?
	`, target).Scan(&summary.SessionCount)

	return summary, nil
}

// TargetSummary provides an aggregate view of findings for a target.
type TargetSummary struct {
	Target       string        `json:"target"`
	SessionCount int           `json:"session_count"`
	EntityCounts []EntityCount `json:"entity_counts"`
}
