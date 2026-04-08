package webui

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/pipeline"
	"github.com/ResistanceIsUseless/zoidberg/internal/reporting"
	"gopkg.in/yaml.v3"
)

// ── Session ────────────────────────────────────────────────────────────────

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	sid := s.sessionOrError(w)
	if sid == "" {
		return
	}
	session, err := s.store.GetSession(sid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, session)
}

// ── Findings ───────────────────────────────────────────────────────────────

func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	sid := s.sessionOrError(w)
	if sid == "" {
		return
	}

	entityType := r.URL.Query().Get("type")
	limitStr := r.URL.Query().Get("limit")
	limit := 100
	if limitStr != "" {
		if n, err := strconv.Atoi(limitStr); err == nil && n > 0 {
			limit = n
		}
	}

	if entityType != "" {
		// Filtered by entity type.
		findings, err := s.store.GetNotableFindings(sid, entityType, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"entity_type": entityType,
			"findings":    findings,
			"count":       len(findings),
		})
		return
	}

	// All entity counts + notable per type.
	counts, err := s.store.GetEntityCounts(sid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	type entitySummary struct {
		EntityType string      `json:"entity_type"`
		Count      int         `json:"count"`
		Notable    interface{} `json:"notable"`
	}

	summaries := make([]entitySummary, 0, len(counts))
	for _, ec := range counts {
		notable, _ := s.store.GetNotableFindings(sid, ec.EntityType, 5)
		summaries = append(summaries, entitySummary{
			EntityType: ec.EntityType,
			Count:      ec.Count,
			Notable:    notable,
		})
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"entities": summaries,
	})
}

// ── Tool Runs ──────────────────────────────────────────────────────────────

func (s *Server) handleRuns(w http.ResponseWriter, r *http.Request) {
	sid := s.sessionOrError(w)
	if sid == "" {
		return
	}
	runs, err := s.store.GetToolRuns(sid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"runs":  runs,
		"count": len(runs),
	})
}

// ── Cost ───────────────────────────────────────────────────────────────────

func (s *Server) handleCost(w http.ResponseWriter, r *http.Request) {
	sid := s.sessionOrError(w)
	if sid == "" {
		return
	}

	// Read totals from the sessions row (persisted by the agent loop).
	session, err := s.store.GetSession(sid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// LLM call breakdown is best-effort (table may be empty if not wired).
	calls, err := s.store.GetLLMCalls(sid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Breakdown by tier from llm_calls (if populated).
	tierCosts := make(map[string]float64)
	tierTokens := make(map[string]int)
	for _, c := range calls {
		tierCosts[c.Tier] += c.Cost
		tierTokens[c.Tier] += c.PromptTokens + c.CompletionTokens
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"total_cost":   session.TotalCost,
		"total_tokens": session.TotalTokens,
		"call_count":   len(calls),
		"by_tier": map[string]interface{}{
			"costs":  tierCosts,
			"tokens": tierTokens,
		},
	})
}

// ── Config CRUD ────────────────────────────────────────────────────────────

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		data, err := os.ReadFile("config.yaml")
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"content":  string(data),
			"filename": "config.yaml",
		})

	case http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "failed to read body")
			return
		}

		var payload struct {
			Content string `json:"content"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}

		// Validate YAML.
		var check map[string]interface{}
		if err := yaml.Unmarshal([]byte(payload.Content), &check); err != nil {
			writeError(w, http.StatusBadRequest, "invalid YAML: "+err.Error())
			return
		}

		if err := os.WriteFile("config.yaml", []byte(payload.Content), 0644); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})

	default:
		writeError(w, http.StatusMethodNotAllowed, "use GET or PUT")
	}
}

// ── Tools CRUD ─────────────────────────────────────────────────────────────

func (s *Server) handleTools(w http.ResponseWriter, r *http.Request) {
	tools := s.registry.ListTools()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tools": tools,
		"count": len(tools),
	})
}

func (s *Server) handleToolByName(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/tools/")
	if name == "" {
		writeError(w, http.StatusBadRequest, "tool name required")
		return
	}

	toolDir := s.config.Tools.Dir
	path := filepath.Join(toolDir, name+".yaml")

	switch r.Method {
	case http.MethodGet:
		data, err := os.ReadFile(path)
		if err != nil {
			writeError(w, http.StatusNotFound, "tool manifest not found: "+name)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"name":    name,
			"content": string(data),
		})

	case http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "failed to read body")
			return
		}

		var payload struct {
			Content string `json:"content"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}

		// Validate YAML structure.
		var check map[string]interface{}
		if err := yaml.Unmarshal([]byte(payload.Content), &check); err != nil {
			writeError(w, http.StatusBadRequest, "invalid YAML: "+err.Error())
			return
		}

		if err := os.WriteFile(path, []byte(payload.Content), 0644); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "saved", "name": name})

	default:
		writeError(w, http.StatusMethodNotAllowed, "use GET or PUT")
	}
}

// ── Prompts CRUD ───────────────────────────────────────────────────────────

func (s *Server) handlePrompts(w http.ResponseWriter, r *http.Request) {
	promptDir := s.config.Prompts.Dir
	entries, err := os.ReadDir(promptDir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	type promptEntry struct {
		Name string `json:"name"`
		Path string `json:"path"`
	}
	var prompts []promptEntry
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".md") {
			prompts = append(prompts, promptEntry{
				Name: strings.TrimSuffix(e.Name(), ".md"),
				Path: e.Name(),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"prompts": prompts,
		"count":   len(prompts),
	})
}

func (s *Server) handlePromptByName(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/prompts/")
	if name == "" {
		writeError(w, http.StatusBadRequest, "prompt name required")
		return
	}

	promptDir := s.config.Prompts.Dir
	path := filepath.Join(promptDir, name+".md")

	switch r.Method {
	case http.MethodGet:
		data, err := os.ReadFile(path)
		if err != nil {
			writeError(w, http.StatusNotFound, "prompt not found: "+name)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"name":    name,
			"content": string(data),
		})

	case http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "failed to read body")
			return
		}

		var payload struct {
			Content string `json:"content"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}

		if err := os.WriteFile(path, []byte(payload.Content), 0644); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "saved", "name": name})

	default:
		writeError(w, http.StatusMethodNotAllowed, "use GET or PUT")
	}
}

// ── Agent Controls ─────────────────────────────────────────────────────────

func (s *Server) handlePause(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	sid := s.sessionOrError(w)
	if sid == "" {
		return
	}
	if err := s.store.UpdateSessionStatus(sid, "paused"); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Cancel the agent context to pause the loop.
	s.mu.RLock()
	cancel := s.cancelFn
	s.mu.RUnlock()
	if cancel != nil {
		cancel()
	}
	log.Printf("[webui] Session %s paused", sid)
	writeJSON(w, http.StatusOK, map[string]string{"status": "paused"})
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	// Resume requires re-launching the agent loop — the CLI layer handles this.
	// For now, just update the status.
	sid := s.sessionOrError(w)
	if sid == "" {
		return
	}
	if err := s.store.UpdateSessionStatus(sid, "running"); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Printf("[webui] Session %s marked for resume (requires CLI restart)", sid)
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "running",
		"note":   "agent loop resume not yet implemented — restart the CLI to continue",
	})
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	sid := s.sessionOrError(w)
	if sid == "" {
		return
	}
	if err := s.store.UpdateSessionStatus(sid, "done"); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.mu.RLock()
	cancel := s.cancelFn
	s.mu.RUnlock()
	if cancel != nil {
		cancel()
	}
	log.Printf("[webui] Session %s stopped", sid)
	writeJSON(w, http.StatusOK, map[string]string{"status": "done"})
}

// ── Phase 6: Coverage / Graph / Report Preview ─────────────────────────────

// handleCoverage returns per-stage pipeline coverage as JSON.
// GET /api/coverage
func (s *Server) handleCoverage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	if s.graphStore == nil || s.pipeSpec == nil {
		writeError(w, http.StatusServiceUnavailable, "graph store or pipeline spec not available")
		return
	}
	sid := s.sessionOrError(w)
	if sid == "" {
		return
	}

	tracker := pipeline.NewStageTracker(s.graphStore, s.pipeSpec, sid)
	coverage, err := tracker.StageCoverage(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Build ordered list so frontend gets a stable order.
	type stageCov struct {
		StageID  string  `json:"stage_id"`
		Coverage float64 `json:"coverage"`
	}
	stages := make([]stageCov, 0, len(s.pipeSpec.StageOrder()))
	for _, id := range s.pipeSpec.StageOrder() {
		stages = append(stages, stageCov{
			StageID:  id,
			Coverage: coverage[id],
		})
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"stages":           stages,
		"overall_coverage": overallCoverage(coverage),
	})
}

// overallCoverage returns the average coverage across all stages.
func overallCoverage(cov map[string]float64) float64 {
	if len(cov) == 0 {
		return 0
	}
	var sum float64
	for _, v := range cov {
		sum += v
	}
	return sum / float64(len(cov))
}

// handleGraph executes an ad-hoc Cypher query against the Neo4j graph store.
// GET /api/graph?cypher=MATCH (n) RETURN n LIMIT 10
func (s *Server) handleGraph(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	if s.graphStore == nil {
		writeError(w, http.StatusServiceUnavailable, "graph store not available")
		return
	}

	cypher := r.URL.Query().Get("cypher")
	if cypher == "" {
		writeError(w, http.StatusBadRequest, "cypher query parameter required")
		return
	}

	rows, cols, err := s.graphStore.RawQuery(r.Context(), cypher)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"columns": cols,
		"rows":    rows,
		"count":   len(rows),
	})
}

// handleReportPreview generates a markdown report preview for the active session.
// GET /api/report-preview?format=markdown&stats=true&raw=false
func (s *Server) handleReportPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	sid := s.sessionOrError(w)
	if sid == "" {
		return
	}

	format := r.URL.Query().Get("format")
	if format == "" {
		format = "markdown"
	}

	includeStats := r.URL.Query().Get("stats") != "false"
	includeRaw := r.URL.Query().Get("raw") == "true"

	opts := reporting.ReportOptions{
		Format:       format,
		IncludeStats: includeStats,
		IncludeRaw:   includeRaw,
	}

	report, err := reporting.GenerateReport(s.store, sid, opts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"format":  format,
		"content": report,
	})
}
