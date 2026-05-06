// Package webui provides the embedded HTTP dashboard and WebSocket
// event streaming for the Zoidberg agent.
package webui

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"
	"sync"
	"time"

	"nhooyr.io/websocket"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/fleet"
	"github.com/ResistanceIsUseless/zoidberg/internal/operator"
	"github.com/ResistanceIsUseless/zoidberg/internal/pipeline"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/store/assetgraph"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

//go:embed static/*
var staticFS embed.FS

// Server is the web UI HTTP server with WebSocket event streaming.
type Server struct {
	store    *store.Store
	registry *tools.Registry
	agent    agent.Runner
	config   *config.Config
	mux      *http.ServeMux
	hub      *wsHub

	// Optional graph dependencies for Phase 6 endpoints.
	graphStore *assetgraph.Store
	pipeSpec   *pipeline.Spec

	// Unified dashboard dependencies.
	fleet    *fleet.Fleet
	upstream *UpstreamHealth

	// Session tracking — set when the agent starts.
	mu        sync.RWMutex
	sessionID string

	// Agent control.
	cancelFn context.CancelFunc

	// Conversational operator.
	operator *operator.Operator

	// Channel scans — tracked for the /api/active-scans endpoint.
	channelScansMu sync.RWMutex
	channelScans   map[string]*ChannelScanInfo // session ID → info
}

// ChannelScanInfo tracks a channel-triggered scan for the webui dashboard.
type ChannelScanInfo struct {
	SessionID string `json:"session_id"`
	Platform  string `json:"platform"`
	Target    string `json:"target"`
	Mode      string `json:"mode"`
	StartedBy string `json:"started_by"`
	StartedAt string `json:"started_at"`
}

// NewServer creates a web UI server with all routes registered.
func NewServer(
	s *store.Store,
	reg *tools.Registry,
	ag agent.Runner,
	cfg *config.Config,
) *Server {
	srv := &Server{
		store:    s,
		registry: reg,
		agent:    ag,
		config:   cfg,
		hub:      newWSHub(),
	}

	srv.mux = http.NewServeMux()
	srv.registerRoutes()
	return srv
}

// SetSession sets the active session ID for API queries.
func (s *Server) SetSession(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionID = id
}

// SetCancelFunc sets the cancel function for agent loop control.
func (s *Server) SetCancelFunc(fn context.CancelFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancelFn = fn
}

// SetGraphStore sets the Neo4j graph store for graph/coverage endpoints.
func (s *Server) SetGraphStore(gs *assetgraph.Store) {
	s.graphStore = gs
}

// SetPipelineSpec sets the pipeline spec for coverage/stage endpoints.
func (s *Server) SetPipelineSpec(spec *pipeline.Spec) {
	s.pipeSpec = spec
}

// SetFleet sets the fleet dispatcher for fleet status endpoints.
func (s *Server) SetFleet(f *fleet.Fleet) {
	s.fleet = f
}

// getSessionID returns the active session ID.
func (s *Server) getSessionID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sessionID
}

// Start starts the HTTP server and event fan-out in background goroutines.
func (s *Server) Start(addr string) error {
	// Start WebSocket hub.
	go s.hub.run()

	// Start event fan-out from agent to WebSocket clients.
	go s.fanOutEvents()

	// Start upstream health checker if jsrecon is configured.
	s.upstream = NewUpstreamHealth(s.config.WebUI.JsreconURL)
	s.upstream.Start()

	log.Printf("[webui] Starting on %s", addr)
	return http.ListenAndServe(addr, corsMiddleware(s.mux))
}

// StartAsync starts the server in a goroutine and returns immediately.
func (s *Server) StartAsync(addr string) {
	go func() {
		if err := s.Start(addr); err != nil && err != http.ErrServerClosed {
			log.Printf("[webui] Server error: %v", err)
		}
	}()
}

// registerRoutes sets up all HTTP routes.
func (s *Server) registerRoutes() {
	// Static files — serve index.html from embedded FS.
	staticSub, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Fatalf("[webui] Failed to get static sub-FS: %v", err)
	}
	fileServer := http.FileServer(http.FS(staticSub))

	// API routes.
	s.mux.HandleFunc("/api/session", s.handleSession)
	s.mux.HandleFunc("/api/findings", s.handleFindings)
	s.mux.HandleFunc("/api/runs", s.handleRuns)
	s.mux.HandleFunc("/api/cost", s.handleCost)
	s.mux.HandleFunc("/api/config", s.handleConfig)
	s.mux.HandleFunc("/api/tools", s.handleTools)
	s.mux.HandleFunc("/api/tools/", s.handleToolByName)
	s.mux.HandleFunc("/api/prompts", s.handlePrompts)
	s.mux.HandleFunc("/api/prompts/", s.handlePromptByName)
	s.mux.HandleFunc("/api/session/pause", s.handlePause)
	s.mux.HandleFunc("/api/session/resume", s.handleResume)
	s.mux.HandleFunc("/api/session/stop", s.handleStop)

	// Phase 6: graph/coverage/report-preview endpoints.
	s.mux.HandleFunc("/api/coverage", s.handleCoverage)
	s.mux.HandleFunc("/api/graph", s.handleGraph)
	s.mux.HandleFunc("/api/report-preview", s.handleReportPreview)

	// Unified dashboard endpoints.
	s.mux.HandleFunc("/api/upstream/health", s.handleUpstreamHealth)
	s.mux.HandleFunc("/api/fleet/status", s.handleFleetStatus)
	s.mux.HandleFunc("/api/scores/models", s.handleScoresModels)
	s.mux.HandleFunc("/api/dashboard/summary", s.handleDashboardSummary)

	// Conversational operator (chat) endpoints.
	s.mux.HandleFunc("/api/chat", s.handleChat)
	s.mux.HandleFunc("/api/chat/reset", s.handleChatReset)

	// Channel scan tracking.
	s.mux.HandleFunc("/api/active-scans", s.handleActiveScans)

	// ASM endpoints (local-store backed; replaces autotron HTTP proxy).
	s.mux.HandleFunc("/api/asm/summary", s.handleASMSummary)
	s.mux.HandleFunc("/api/asm/top-findings", s.handleASMTopFindings)
	s.mux.HandleFunc("/api/asm/activity", s.handleASMActivity)
	s.mux.HandleFunc("/api/asm/data/services", s.handleASMServices)
	s.mux.HandleFunc("/api/asm/enricher-progress", s.handleASMEnricherProgress)

	// Reverse proxy routes for the optional remote jsRecon API.
	s.registerProxyRoutes()

	// WebSocket.
	s.mux.HandleFunc("/ws", s.handleWS)

	// Catch-all: serve static files (index.html for SPA).
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			// Try static file first.
			fileServer.ServeHTTP(w, r)
			return
		}
		// Serve index.html for root.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		data, err := staticFS.ReadFile("static/index.html")
		if err != nil {
			http.Error(w, "Dashboard not found", http.StatusNotFound)
			return
		}
		w.Write(data)
	})
}

// handleActiveScans returns all channel-triggered scans currently running,
// enriched with live session data from the database.
func (s *Server) handleActiveScans(w http.ResponseWriter, r *http.Request) {
	s.channelScansMu.RLock()
	scans := make([]*ChannelScanInfo, 0, len(s.channelScans))
	for _, info := range s.channelScans {
		scans = append(scans, info)
	}
	s.channelScansMu.RUnlock()

	type enrichedScan struct {
		*ChannelScanInfo
		Status    string  `json:"status,omitempty"`
		Iteration int     `json:"iteration,omitempty"`
		CostUSD   float64 `json:"cost_usd,omitempty"`
	}

	results := make([]enrichedScan, 0, len(scans))
	for _, info := range scans {
		es := enrichedScan{ChannelScanInfo: info}
		if s.store != nil {
			if session, err := s.store.GetSession(info.SessionID); err == nil {
				es.Status = session.Status
				es.Iteration = session.Iteration
				es.CostUSD = session.TotalCost
			}
		}
		results = append(results, es)
	}

	writeJSON(w, 200, results)
}

// ── WebSocket Hub (fan-out to multiple clients) ────────────────────────────

type wsHub struct {
	mu      sync.RWMutex
	clients map[*wsClient]bool
}

type wsClient struct {
	conn *websocket.Conn
	send chan []byte
}

func newWSHub() *wsHub {
	return &wsHub{
		clients: make(map[*wsClient]bool),
	}
}

func (h *wsHub) register(c *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clients[c] = true
}

func (h *wsHub) unregister(c *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.clients[c]; ok {
		delete(h.clients, c)
		close(c.send)
	}
}

func (h *wsHub) broadcast(msg []byte) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.clients {
		select {
		case c.send <- msg:
		default:
			// Client too slow — skip this message.
		}
	}
}

func (h *wsHub) run() {
	// Hub is passive — broadcast is called externally.
	// This goroutine keeps the hub alive.
	select {}
}

// handleWS upgrades an HTTP connection to WebSocket and streams events.
func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	opts := &websocket.AcceptOptions{}
	allowed := s.config.WebUI.AllowedOrigins
	switch {
	case len(allowed) == 1 && allowed[0] == "*":
		// Explicit opt-out (dev only). Honor it but warn loudly.
		opts.InsecureSkipVerify = true
		log.Printf("[webui] WARNING: WebSocket origin check DISABLED (allowed_origins: ['*']). " +
			"Any page in the user's browser can stream scan events.")
	case len(allowed) > 0:
		opts.OriginPatterns = allowed
	default:
		// Default: same-origin only. nhooyr/websocket compares against r.Host.
		// No OriginPatterns => only Origin == Host accepted.
	}

	conn, err := websocket.Accept(w, r, opts)
	if err != nil {
		log.Printf("[webui] WebSocket accept failed (origin=%q host=%q): %v",
			r.Header.Get("Origin"), r.Host, err)
		return
	}
	defer conn.Close(websocket.StatusInternalError, "server closing")

	client := &wsClient{
		conn: conn,
		send: make(chan []byte, 256),
	}
	s.hub.register(client)
	defer s.hub.unregister(client)

	// Read pump: drain inbound frames and watch for client disconnect.
	// Without this, a half-open TCP connection leaks the write goroutine
	// because nhooyr's library needs reads to detect close. We don't
	// process inbound messages — the WS is one-way (server → client) —
	// but we MUST read to keep the connection healthy.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		defer cancel()
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return // client disconnect or ctx canceled
			}
		}
	}()

	// Write pump with periodic ping to detect dead peers.
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-client.send:
			if !ok {
				return
			}
			writeCtx, wcancel := context.WithTimeout(ctx, 10*time.Second)
			err := conn.Write(writeCtx, websocket.MessageText, msg)
			wcancel()
			if err != nil {
				log.Printf("[webui] WebSocket write error: %v", err)
				return
			}
		case <-ticker.C:
			pingCtx, pcancel := context.WithTimeout(ctx, 10*time.Second)
			err := conn.Ping(pingCtx)
			pcancel()
			if err != nil {
				log.Printf("[webui] WebSocket ping failed: %v", err)
				return
			}
		}
	}
}

// fanOutEvents reads from the agent's Events channel and broadcasts
// each event as JSON to all connected WebSocket clients.
func (s *Server) fanOutEvents() {
	if s.agent == nil {
		return
	}
	for ev := range s.agent.EventsChan() {
		data, err := json.Marshal(ev)
		if err != nil {
			log.Printf("[webui] Failed to marshal event: %v", err)
			continue
		}
		s.hub.broadcast(data)
	}
}

// RegisterChannelScan tracks a channel-triggered scan for the dashboard.
func (s *Server) RegisterChannelScan(info *ChannelScanInfo) {
	s.channelScansMu.Lock()
	defer s.channelScansMu.Unlock()
	if s.channelScans == nil {
		s.channelScans = make(map[string]*ChannelScanInfo)
	}
	s.channelScans[info.SessionID] = info
}

// UnregisterChannelScan removes a completed channel scan from tracking.
func (s *Server) UnregisterChannelScan(sessionID string) {
	s.channelScansMu.Lock()
	defer s.channelScansMu.Unlock()
	delete(s.channelScans, sessionID)
}

// BroadcastEvent pushes an agent event to all connected WebSocket clients.
// This is used by the channel gateway to relay Discord/Slack scan events to the
// web dashboard without coupling the webui to a specific agent instance.
func (s *Server) BroadcastEvent(ev agent.Event) {
	data, err := json.Marshal(ev)
	if err != nil {
		log.Printf("[webui] Failed to marshal external event: %v", err)
		return
	}
	s.hub.broadcast(data)
}

// ── JSON helpers ───────────────────────────────────────────────────────────

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// corsMiddleware wraps an http.Handler and sets permissive CORS headers
// for development. Applied at the mux level so all routes get CORS.
func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ── Placeholder for agent control helpers ──────────────────────────────────

// sessionOrError returns the active session ID or writes an error response.
func (s *Server) sessionOrError(w http.ResponseWriter) string {
	sid := s.getSessionID()
	if sid == "" {
		writeError(w, http.StatusServiceUnavailable, "no active session")
		return ""
	}
	return sid
}
