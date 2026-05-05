package webui

import (
	"encoding/json"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

// registerProxyRoutes sets up reverse proxy routes for upstream services.
func (s *Server) registerProxyRoutes() {
	autotronURL := s.config.WebUI.AutotronURL
	if autotronURL == "" {
		return
	}

	target, err := url.Parse(autotronURL)
	if err != nil {
		log.Printf("[webui] Invalid autotron_url %q: %v", autotronURL, err)
		return
	}

	// /api/asm/* → autotron /api/*
	asmProxy := newStripProxy(target, "/api/asm/", "/api/")
	s.mux.Handle("/api/asm/", asmProxy)

	// /api/jsrecon/* → autotron /api/jsrecon/*
	jsreconProxy := newStripProxy(target, "/api/jsrecon/", "/api/jsrecon/")
	s.mux.Handle("/api/jsrecon/", jsreconProxy)

	log.Printf("[webui] Proxy routes registered: /api/asm/* and /api/jsrecon/* → %s", autotronURL)
}

// newStripProxy creates a reverse proxy that rewrites the URL path from
// localPrefix to remotePrefix before forwarding to the target.
func newStripProxy(target *url.URL, localPrefix, remotePrefix string) http.Handler {
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.URL.Path = remotePrefix + strings.TrimPrefix(req.URL.Path, localPrefix)
			req.Host = target.Host
		},
		Transport: &http.Transport{
			ResponseHeaderTimeout: 5 * time.Second,
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("[webui] Proxy error for %s: %v", r.URL.Path, err)
			writeJSON(w, http.StatusBadGateway, map[string]string{
				"error": "upstream unavailable",
			})
		},
	}
	return proxy
}

// handleFleetStatus handles GET /api/fleet/status.
func (s *Server) handleFleetStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}

	if s.fleet == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"configured": false,
			"workers":    map[string]interface{}{},
		})
		return
	}

	statuses := s.fleet.Status()

	type workerJSON struct {
		Healthy   bool   `json:"healthy"`
		LastCheck string `json:"last_check,omitempty"`
		Error     string `json:"error,omitempty"`
	}

	result := make(map[string]workerJSON, len(statuses))
	for name, ws := range statuses {
		wj := workerJSON{
			Healthy: ws.Healthy,
		}
		if !ws.LastCheck.IsZero() {
			wj.LastCheck = ws.LastCheck.Format(time.RFC3339)
		}
		if ws.LastErr != nil {
			wj.Error = ws.LastErr.Error()
		}
		result[name] = wj
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"configured": true,
		"workers":    result,
	})
}

// handleDashboardSummary handles GET /api/dashboard/summary.
// Aggregates data from local sources and upstream health.
func (s *Server) handleDashboardSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}

	summary := map[string]interface{}{}

	// Agent session data.
	sid := s.getSessionID()
	if sid != "" {
		session, err := s.store.GetSession(sid)
		if err == nil {
			summary["session"] = map[string]interface{}{
				"id":        session.ID,
				"target":    session.Target,
				"mode":      session.Mode,
				"status":    session.Status,
				"iteration": session.Iteration,
				"cost":      session.TotalCost,
			}
		}
		counts, err := s.store.GetEntityCounts(sid)
		if err == nil {
			summary["entity_counts"] = counts
		}
	}

	// Fleet status.
	if s.fleet != nil {
		statuses := s.fleet.Status()
		healthy := 0
		total := len(statuses)
		for _, ws := range statuses {
			if ws.Healthy {
				healthy++
			}
		}
		summary["fleet"] = map[string]interface{}{
			"configured":      true,
			"workers_healthy": healthy,
			"workers_total":   total,
		}
	} else {
		summary["fleet"] = map[string]interface{}{"configured": false}
	}

	// Upstream health.
	if s.upstream != nil {
		upstreamStatuses := s.upstream.StatusAll()
		upstreamSummary := make(map[string]bool, len(upstreamStatuses))
		for name, st := range upstreamStatuses {
			upstreamSummary[name] = st.Healthy
		}
		summary["upstream"] = upstreamSummary
	}

	writeJSON(w, http.StatusOK, summary)
}

// handleScoresModels handles GET /api/scores/models.
// Reads the latest LLM-Eval results JSON file.
func (s *Server) handleScoresModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}

	scoresPath := s.config.WebUI.ScoresDB
	if scoresPath == "" {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"configured": false,
			"models":     []interface{}{},
		})
		return
	}

	data, err := os.ReadFile(scoresPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read scores: "+err.Error())
		return
	}

	// Parse LLM-Eval JSON output format.
	var container map[string]interface{}
	if err := json.Unmarshal(data, &container); err != nil {
		writeError(w, http.StatusInternalServerError, "invalid scores JSON: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"configured": true,
		"data":       container,
	})
}
