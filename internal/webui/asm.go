package webui

import (
	"encoding/json"
	"net/http"
	"strings"
)

// ── ASM endpoints (local-store backed) ────────────────────────────────────
//
// These handlers replace the autotron HTTP proxy that previously served
// /api/asm/*. The ASM (attack surface management) view doesn't actually
// require a separate autotron service — all the underlying data
// (subdomains, services, findings) is already written to zoidberg's
// SQLite store by the in-process autotron library.
//
// Each handler queries the active session set via Server.SetSession.
// When no session is active they return zero-valued JSON so the
// front-end's empty-state UI renders correctly without errors.

// asmService is the JSON shape consumed by the dashboard's Services table.
type asmService struct {
	Host         string `json:"host"`
	Port         string `json:"port,omitempty"`
	Technology   string `json:"technology,omitempty"`
	FindingCount int    `json:"finding_count"`
}

// handleASMSummary returns counts of the high-level entity types the ASM
// view surfaces: domains, subdomains, services, and total findings.
func (s *Server) handleASMSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}

	resp := map[string]int{
		"domains":    0,
		"subdomains": 0,
		"services":   0,
		"findings":   0,
	}

	sid := s.getSessionID()
	if sid == "" {
		writeJSON(w, http.StatusOK, resp)
		return
	}

	counts, err := s.store.GetEntityCounts(sid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	for _, ec := range counts {
		// Total findings across every entity type.
		resp["findings"] += ec.Count
		switch ec.EntityType {
		case "domain":
			resp["domains"] += ec.Count
		case "subdomain":
			resp["subdomains"] += ec.Count
		case "service":
			resp["services"] += ec.Count
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleASMTopFindings returns up to 15 high-severity findings ordered
// critical → high → medium → low → info, then by recency. Used by the
// dashboard "Top Findings" section.
func (s *Server) handleASMTopFindings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}

	sid := s.getSessionID()
	if sid == "" {
		writeJSON(w, http.StatusOK, []any{})
		return
	}

	const max = 15
	var top []map[string]any
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if len(top) >= max {
			break
		}
		findings, err := s.store.GetFindingsBySeverity(sid, sev, max-len(top))
		if err != nil {
			continue
		}
		for _, f := range findings {
			top = append(top, map[string]any{
				"id":          f.ID,
				"title":       f.Value,
				"description": f.Value,
				"value":       f.Value,
				"severity":    sev,
				"source":      f.SourceTool,
				"entity_type": f.EntityType,
			})
		}
	}

	if top == nil {
		top = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, top)
}

// handleASMActivity returns the most recent tool runs as a flat activity
// feed. Each entry includes the tool, exit status, and findings count so
// the dashboard "Recent Activity" panel can render meaningful sub-text.
func (s *Server) handleASMActivity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}

	sid := s.getSessionID()
	if sid == "" {
		writeJSON(w, http.StatusOK, []any{})
		return
	}

	runs, err := s.store.GetToolRuns(sid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	const max = 25
	start := 0
	if len(runs) > max {
		start = len(runs) - max
	}
	tail := runs[start:]

	out := make([]map[string]any, 0, len(tail))
	// Reverse so newest-first.
	for i := len(tail) - 1; i >= 0; i-- {
		r := tail[i]
		out = append(out, map[string]any{
			"id":          r.ID,
			"tool":        r.Tool,
			"exit_code":   r.ExitCode,
			"duration_ms": r.DurationMs,
			"findings":    r.FindingsCount,
			"timestamp":   r.CreatedAt,
		})
	}

	writeJSON(w, http.StatusOK, out)
}

// handleASMServices returns service findings (entity_type="service") with
// metadata parsed into host/port/technology fields. Falls back to listing
// any tls_endpoint or endpoint findings when no service entities exist
// yet — the UI prefers showing partial recon over an empty table.
func (s *Server) handleASMServices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}

	sid := s.getSessionID()
	if sid == "" {
		writeJSON(w, http.StatusOK, []any{})
		return
	}

	const max = 200
	var services []asmService

	// Primary source: explicit service findings.
	if findings, err := s.store.GetNotableFindings(sid, "service", max); err == nil {
		for _, f := range findings {
			services = append(services, parseServiceFinding(f.Value, f.Metadata))
		}
	}

	// Secondary source: tls_endpoint (host:port[:tech]).
	if len(services) < max {
		if findings, err := s.store.GetNotableFindings(sid, "tls_endpoint", max-len(services)); err == nil {
			for _, f := range findings {
				services = append(services, parseServiceFinding(f.Value, f.Metadata))
			}
		}
	}

	// Tertiary source: endpoint URLs.
	if len(services) < max {
		if findings, err := s.store.GetNotableFindings(sid, "endpoint", max-len(services)); err == nil {
			for _, f := range findings {
				services = append(services, parseServiceFinding(f.Value, f.Metadata))
			}
		}
	}

	if services == nil {
		services = []asmService{}
	}
	writeJSON(w, http.StatusOK, services)
}

// handleASMEnricherProgress is a stub for the autotron enricher pipeline,
// which does not exist when autotron runs in-process. Returns an empty
// progress map so the UI renders the section as empty rather than
// blowing up on a 404.
func (s *Server) handleASMEnricherProgress(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"progress": map[string]float64{},
	})
}

// parseServiceFinding extracts host/port/technology from a finding value.
// Supports several common shapes:
//   - "host:port"               → host=host, port=port
//   - "scheme://host:port/path" → host=host, port=port (or scheme default)
//   - JSON metadata {host, port, technology, tech}
//
// Anything we can't parse falls through with the raw value as host.
func parseServiceFinding(value, metadata string) asmService {
	out := asmService{Host: value}

	// Try metadata first — it's structured.
	if metadata != "" {
		var meta map[string]any
		if err := json.Unmarshal([]byte(metadata), &meta); err == nil {
			if v, ok := meta["host"].(string); ok && v != "" {
				out.Host = v
			}
			if v, ok := meta["port"]; ok {
				out.Port = stringifyPort(v)
			}
			if v, ok := meta["technology"].(string); ok && v != "" {
				out.Technology = v
			} else if v, ok := meta["tech"].(string); ok && v != "" {
				out.Technology = v
			}
			if out.Host != "" && out.Port != "" {
				return out
			}
		}
	}

	// Strip scheme.
	host := value
	if idx := strings.Index(host, "://"); idx >= 0 {
		host = host[idx+3:]
	}
	// Strip path.
	if idx := strings.IndexByte(host, '/'); idx >= 0 {
		host = host[:idx]
	}
	// Split host:port.
	if idx := strings.LastIndexByte(host, ':'); idx > 0 {
		// Avoid treating IPv6 brackets as host:port boundary.
		if !strings.Contains(host[:idx], "]") || strings.HasSuffix(host[:idx], "]") {
			out.Host = host[:idx]
			out.Port = host[idx+1:]
			return out
		}
	}
	out.Host = host
	return out
}

// stringifyPort converts a port value from JSON metadata (which may be
// either a number or a string) into a string for display.
func stringifyPort(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		// JSON numbers are float64 after unmarshal. Trim the .0 suffix
		// for integer values so port displays as "443" not "443.0".
		s := jsonNumber(t)
		return s
	case int:
		return jsonNumber(float64(t))
	case int64:
		return jsonNumber(float64(t))
	}
	return ""
}

// jsonNumber formats a float64 as the shortest equivalent integer string
// when the value has no fractional part, otherwise as a plain decimal.
func jsonNumber(f float64) string {
	if f == float64(int64(f)) {
		// Integer-valued.
		return formatInt(int64(f))
	}
	// Fractional — fall back to default precision.
	b, _ := json.Marshal(f)
	return string(b)
}

func formatInt(n int64) string {
	if n == 0 {
		return "0"
	}
	negative := n < 0
	if negative {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if negative {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
