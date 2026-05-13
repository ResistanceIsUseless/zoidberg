// Package store provides SQLite-backed persistence for sessions,
// findings, tool runs, raw output, and LLM call tracking.
package store

import (
	"bytes"
	"compress/zlib"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/pkg/audit"
	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

// Store wraps a SQLite database with typed CRUD methods.
type Store struct {
	db *sql.DB

	// EntityGraph is the unified entity graph backend (SQLite or Neo4j).
	// All entity, finding, enrichment, and tree operations route through here.
	EntityGraph EntityStore

	// AuditLog is an optional hash-chained JSONL audit logger.
	// When non-nil, SaveToolRun and SaveLLMCall also emit audit events.
	AuditLog *audit.Logger
}

// Session represents a single agent run.
type Session struct {
	ID              string    `json:"id"`
	Target          string    `json:"target"`
	Mode            string    `json:"mode"`
	Objective       string    `json:"objective"`
	Status          string    `json:"status"`
	Iteration       int       `json:"iteration"`
	TotalCost       float64   `json:"total_cost"`
	TotalTokens     int       `json:"total_tokens"`
	ConversationKey string    `json:"conversation_key,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Finding is a compressed piece of intelligence extracted from tool output.
type Finding struct {
	ID         int64     `json:"id"`
	SessionID  string    `json:"session_id"`
	EntityType string    `json:"entity_type"`
	Value      string    `json:"value"`
	SourceTool string    `json:"source_tool"`
	Confidence string    `json:"confidence"`
	Severity   string    `json:"severity,omitempty"` // critical/high/medium/low/info
	Metadata   string    `json:"metadata,omitempty"` // JSON blob
	CreatedAt  time.Time `json:"created_at"`
}

// ToolRun records a single tool execution.
type ToolRun struct {
	ID            int64     `json:"id"`
	SessionID     string    `json:"session_id"`
	Tool          string    `json:"tool"`
	Command       string    `json:"command"`
	Args          string    `json:"args,omitempty"` // JSON array
	ExitCode      int       `json:"exit_code"`
	DurationMs    int64     `json:"duration_ms"`
	FindingsCount int       `json:"findings_count"`
	Cost          float64   `json:"cost"`
	Tokens        int       `json:"tokens"`
	CreatedAt     time.Time `json:"created_at"`
}

// LLMCall records a single call to an LLM provider.
type LLMCall struct {
	ID               int64     `json:"id"`
	SessionID        string    `json:"session_id"`
	Tier             string    `json:"tier"`
	Provider         string    `json:"provider"`
	Model            string    `json:"model"`
	RequestedModel   string    `json:"requested_model,omitempty"`
	PromptTokens     int       `json:"prompt_tokens"`
	CompletionTokens int       `json:"completion_tokens"`
	Cost             float64   `json:"cost"`
	Purpose          string    `json:"purpose"`
	LatencyMs        int64     `json:"latency_ms"`
	FallbackProvider string    `json:"fallback_provider,omitempty"`
	PromptHash       string    `json:"prompt_hash,omitempty"`   // SHA-256 hash of prompt for dedup/lookup
	ResponseText     string    `json:"response_text,omitempty"` // truncated response for debugging
	ErrorText        string    `json:"error_text,omitempty"`    // non-empty if call failed
	IsError          bool      `json:"is_error"`                // true for failed calls
	CreatedAt        time.Time `json:"created_at"`
}

// EntityCount holds entity type to count mappings.
type EntityCount struct {
	EntityType string `json:"entity_type"`
	Count      int    `json:"count"`
}

// BadDecision records a tool selection that was rejected (e.g., type mismatch,
// tool not found). Fed back into the cheap LLM's prompt to prevent repeats.
type BadDecision struct {
	ID        int64     `json:"id"`
	SessionID string    `json:"session_id"`
	Tool      string    `json:"tool"`
	Target    string    `json:"target"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
}

// ToolMetricRow holds historical effectiveness data for a single tool
// aggregated across sessions for a target.
type ToolMetricRow struct {
	Tool          string  `json:"tool"`
	Runs          int     `json:"runs"`
	SuccessRate   float64 `json:"success_rate"`    // 0-1
	AvgYield      float64 `json:"avg_yield"`       // avg findings per successful run
	Timeouts      int     `json:"timeouts"`        // runs with exit_code == -1
	AvgDurationMs float64 `json:"avg_duration_ms"` // average duration in ms
}

// Reflection records an agent's self-evaluation after a tool execution.
type Reflection struct {
	ID           int64     `json:"id"`
	SessionID    string    `json:"session_id"`
	RunID        int64     `json:"run_id"`
	Tool         string    `json:"tool"`
	QualityScore float64   `json:"quality_score"`
	Issues       string    `json:"issues"`      // JSON array
	Suggestions  string    `json:"suggestions"` // JSON array
	ShouldRetry  bool      `json:"should_retry"`
	YieldEst     string    `json:"yield_estimate"`
	CreatedAt    time.Time `json:"created_at"`
}

// ReflectionRow is a compact reflection for context injection.
type ReflectionRow struct {
	Tool         string   `json:"tool"`
	QualityScore float64  `json:"quality_score"`
	Issues       []string `json:"issues"`
	Suggestions  []string `json:"suggestions"`
}

// Fix links a remediation recommendation to a specific vulnerability finding.
// Source distinguishes AI-generated from human-edited remediations.
type Fix struct {
	ID          int64  `json:"id"`
	SessionID   string `json:"session_id"`
	FindingID   int64  `json:"finding_id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Source      string `json:"source"` // "ai" or "manual"
	CVE         string `json:"cve,omitempty"`
	CreatedAt   string `json:"created_at"`
}

// ExploitAttempt records an exploitation attempt against a vulnerability.
type ExploitAttempt struct {
	ID        int64  `json:"id"`
	SessionID string `json:"session_id"`
	FindingID int64  `json:"finding_id,omitempty"`
	Tool      string `json:"tool"`
	Payload   string `json:"payload,omitempty"`
	Result    string `json:"result"`  // "success", "failure", "partial", "unknown"
	Success   bool   `json:"success"` // convenience boolean
	Notes     string `json:"notes,omitempty"`
	CreatedAt string `json:"created_at"`
}

// New opens (or creates) a SQLite database at path and runs migrations.
// graphCfg selects the entity graph backend; nil defaults to SQLite.
func New(path string, graphCfg *config.GraphStoreConfig) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open database %s: %w", path, err)
	}

	// Enable WAL mode for better concurrency. Falls back to DELETE mode
	// on filesystems that don't support shared memory mapping (e.g. iCloud Drive).
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		log.Printf("[store] WAL mode unavailable (%v) — falling back to DELETE journal mode", err)
		if _, err2 := db.Exec("PRAGMA journal_mode=DELETE"); err2 != nil {
			db.Close()
			return nil, fmt.Errorf("set journal mode: WAL failed (%v), DELETE failed (%w)", err, err2)
		}
	}

	// Set busy timeout so concurrent writers retry instead of failing
	// immediately with SQLITE_BUSY. Critical for parallel sub-agent execution
	// where multiple goroutines write findings simultaneously.
	if _, err := db.Exec("PRAGMA busy_timeout=5000"); err != nil {
		db.Close()
		return nil, fmt.Errorf("set busy_timeout: %w", err)
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}

	// Initialize entity graph backend.
	eg, err := NewEntityStore(s, graphCfg)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("init entity graph: %w", err)
	}
	s.EntityGraph = eg

	return s, nil
}

// NewEntityStore creates the appropriate EntityStore backend based on config.
// If graphCfg is nil or backend is "sqlite" (default), returns the SQLite adapter.
// If backend is "neo4j", returns the Neo4j backend (requires neo4j-go-driver).
func NewEntityStore(s *Store, graphCfg *config.GraphStoreConfig) (EntityStore, error) {
	if graphCfg == nil || graphCfg.Backend == "" || graphCfg.Backend == "sqlite" {
		return newSQLiteEntityStore(s), nil
	}
	if graphCfg.Backend == "neo4j" {
		return newNeo4jEntityStore(graphCfg.Neo4j)
	}
	return nil, fmt.Errorf("unknown graph_store backend: %q (supported: sqlite, neo4j)", graphCfg.Backend)
}

// Close closes the entity graph backend and the underlying database connection.
func (s *Store) Close() error {
	if s.EntityGraph != nil {
		s.EntityGraph.Close()
	}
	return s.db.Close()
}

// migrate creates all tables if they don't exist.
func (s *Store) migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS sessions (
		id          TEXT PRIMARY KEY,
		target      TEXT NOT NULL,
		mode        TEXT NOT NULL,
		objective   TEXT NOT NULL,
		status      TEXT DEFAULT 'running',
		iteration   INTEGER DEFAULT 0,
		total_cost  REAL DEFAULT 0,
		total_tokens INTEGER DEFAULT 0,
		conversation_key TEXT DEFAULT '',
		created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at  DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS findings (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		session_id  TEXT NOT NULL REFERENCES sessions(id),
		entity_type TEXT NOT NULL,
		value       TEXT NOT NULL,
		source_tool TEXT NOT NULL,
		confidence  TEXT DEFAULT 'medium',
		severity    TEXT DEFAULT '',
		metadata    TEXT,
		created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(session_id, entity_type, value)
	);
	CREATE INDEX IF NOT EXISTS idx_findings_session_type ON findings(session_id, entity_type);
	CREATE INDEX IF NOT EXISTS idx_findings_session_tool ON findings(session_id, source_tool);

	CREATE TABLE IF NOT EXISTS tool_runs (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		session_id  TEXT NOT NULL REFERENCES sessions(id),
		tool        TEXT NOT NULL,
		command     TEXT NOT NULL,
		args        TEXT,
		exit_code   INTEGER,
		duration_ms INTEGER,
		findings_count INTEGER DEFAULT 0,
		cost        REAL DEFAULT 0,
		tokens      INTEGER DEFAULT 0,
		created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS raw_output (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		run_id      INTEGER NOT NULL REFERENCES tool_runs(id),
		stdout      BLOB,
		stderr      BLOB,
		created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS llm_calls (
		id                INTEGER PRIMARY KEY AUTOINCREMENT,
		session_id        TEXT NOT NULL REFERENCES sessions(id),
		tier              TEXT NOT NULL,
		provider          TEXT NOT NULL,
		model             TEXT NOT NULL,
		requested_model   TEXT DEFAULT '',
		prompt_tokens     INTEGER,
		completion_tokens INTEGER,
		cost              REAL,
		purpose           TEXT,
		latency_ms        INTEGER DEFAULT 0,
		fallback_provider TEXT DEFAULT '',
		prompt_hash       TEXT DEFAULT '',
		response_text     TEXT DEFAULT '',
		error_text        TEXT DEFAULT '',
		is_error          INTEGER DEFAULT 0,
		created_at        DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS bad_decisions (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		session_id  TEXT NOT NULL REFERENCES sessions(id),
		tool        TEXT NOT NULL,
		target      TEXT,
		reason      TEXT NOT NULL,
		created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS session_memory (
		session_id   TEXT NOT NULL REFERENCES sessions(id),
		memory_type  TEXT NOT NULL,
		data         BLOB NOT NULL,
		updated_at   DATETIME DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (session_id, memory_type)
	);

	CREATE TABLE IF NOT EXISTS reflections (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		session_id    TEXT NOT NULL REFERENCES sessions(id),
		run_id        INTEGER REFERENCES tool_runs(id),
		tool          TEXT NOT NULL,
		quality_score REAL DEFAULT 0,
		issues        TEXT DEFAULT '[]',
		suggestions   TEXT DEFAULT '[]',
		should_retry  INTEGER DEFAULT 0,
		yield_estimate TEXT DEFAULT '',
		created_at    DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_reflections_session ON reflections(session_id, created_at);

	CREATE TABLE IF NOT EXISTS recon_nodes (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		session_id  TEXT NOT NULL REFERENCES sessions(id),
		node_type   TEXT NOT NULL,
		value       TEXT NOT NULL,
		parent_id   INTEGER REFERENCES recon_nodes(id),
		expanded    INTEGER DEFAULT 0,
		expanded_at DATETIME,
		expanded_by TEXT DEFAULT '',
		metadata    TEXT DEFAULT '{}',
		source_tool TEXT DEFAULT '',
		created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE UNIQUE INDEX IF NOT EXISTS idx_recon_unique
		ON recon_nodes(session_id, node_type, value, COALESCE(parent_id, 0));
	CREATE INDEX IF NOT EXISTS idx_recon_session ON recon_nodes(session_id, node_type);
	CREATE INDEX IF NOT EXISTS idx_recon_parent ON recon_nodes(parent_id);
	CREATE INDEX IF NOT EXISTS idx_recon_expanded ON recon_nodes(session_id, expanded);

	CREATE TABLE IF NOT EXISTS plans (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		session_id  TEXT NOT NULL REFERENCES sessions(id),
		revision    INTEGER NOT NULL DEFAULT 0,
		plan_json   TEXT NOT NULL,
		status      TEXT DEFAULT 'active',
		created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_plans_session ON plans(session_id, status);
	`
	_, err := s.db.Exec(schema)
	if err != nil {
		return err
	}

	// Add severity column to existing databases (idempotent).
	s.db.Exec("ALTER TABLE findings ADD COLUMN severity TEXT DEFAULT ''")

	// Add conversation_key column to sessions for per-conversation
	// scoping in chat surfaces (Discord/Slack). Default '' means
	// "unknown conversation" — used for CLI-initiated sessions.
	s.db.Exec("ALTER TABLE sessions ADD COLUMN conversation_key TEXT DEFAULT ''")
	s.db.Exec("CREATE INDEX IF NOT EXISTS idx_sessions_conversation ON sessions(conversation_key, updated_at DESC)")

	// Add LLM call logging columns to existing databases (idempotent).
	s.db.Exec("ALTER TABLE llm_calls ADD COLUMN latency_ms INTEGER DEFAULT 0")
	s.db.Exec("ALTER TABLE llm_calls ADD COLUMN fallback_provider TEXT DEFAULT ''")
	s.db.Exec("ALTER TABLE llm_calls ADD COLUMN prompt_hash TEXT DEFAULT ''")
	s.db.Exec("ALTER TABLE llm_calls ADD COLUMN response_text TEXT DEFAULT ''")
	s.db.Exec("ALTER TABLE llm_calls ADD COLUMN requested_model TEXT DEFAULT ''")
	s.db.Exec("ALTER TABLE llm_calls ADD COLUMN error_text TEXT DEFAULT ''")
	s.db.Exec("ALTER TABLE llm_calls ADD COLUMN is_error INTEGER DEFAULT 0")
	// Remediation fixes linked to specific vulnerability findings.
	// Source tracks whether the fix came from AI analysis or was manually
	// edited by a human operator. CVE field enables cross-referencing.
	s.db.Exec(`CREATE TABLE IF NOT EXISTS fixes (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		session_id   TEXT NOT NULL REFERENCES sessions(id),
		finding_id   INTEGER NOT NULL REFERENCES findings(id),
		title        TEXT NOT NULL,
		description  TEXT NOT NULL,
		source       TEXT DEFAULT 'ai',
		cve          TEXT DEFAULT '',
		created_at   DATETIME DEFAULT CURRENT_TIMESTAMP
	)`)
	s.db.Exec("CREATE INDEX IF NOT EXISTS idx_fixes_session ON fixes(session_id)")
	s.db.Exec("CREATE INDEX IF NOT EXISTS idx_fixes_finding ON fixes(finding_id)")

	// Exploit attempt tracking — records each time the agent or a manual
	// operator attempts to exploit a vulnerability. Separate from findings
	// because one finding may have multiple exploit attempts, and attempt
	// metadata (tool, payload, result) is richer than a finding's value.
	s.db.Exec(`CREATE TABLE IF NOT EXISTS exploit_attempts (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		session_id   TEXT NOT NULL REFERENCES sessions(id),
		finding_id   INTEGER REFERENCES findings(id),
		tool         TEXT NOT NULL,
		payload      TEXT DEFAULT '',
		result       TEXT DEFAULT 'unknown',
		success      INTEGER DEFAULT 0,
		notes        TEXT DEFAULT '',
		created_at   DATETIME DEFAULT CURRENT_TIMESTAMP
	)`)
	s.db.Exec("CREATE INDEX IF NOT EXISTS idx_exploits_session ON exploit_attempts(session_id)")
	s.db.Exec("CREATE INDEX IF NOT EXISTS idx_exploits_finding ON exploit_attempts(finding_id)")

	// Entity graph tables (Change 6).
	if err := s.migrateEntityGraph(); err != nil {
		return err
	}

	return nil
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

// CreateSession inserts a new session and returns its generated ID.
func (s *Store) CreateSession(target, mode, objective string) (string, error) {
	id := uuid.New().String()
	_, err := s.db.Exec(
		`INSERT INTO sessions (id, target, mode, objective) VALUES (?, ?, ?, ?)`,
		id, target, mode, objective,
	)
	if err != nil {
		return "", fmt.Errorf("create session: %w", err)
	}
	return id, nil
}

// GetSession retrieves a session by ID.
func (s *Store) GetSession(id string) (*Session, error) {
	row := s.db.QueryRow(
		`SELECT id, target, mode, objective, status, iteration,
		        total_cost, total_tokens, COALESCE(conversation_key, ''),
		        created_at, updated_at
		 FROM sessions WHERE id = ?`, id,
	)
	var sess Session
	err := row.Scan(
		&sess.ID, &sess.Target, &sess.Mode, &sess.Objective,
		&sess.Status, &sess.Iteration, &sess.TotalCost,
		&sess.TotalTokens, &sess.ConversationKey,
		&sess.CreatedAt, &sess.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("get session %s: %w", id, err)
	}
	return &sess, nil
}

// SetSessionConversationKey associates a session with a conversation
// (e.g., "discord:123456" or "slack:C012345"). Used by chat surfaces
// to scope ListSessionsByConversation queries. Empty key means "unknown".
func (s *Store) SetSessionConversationKey(id, key string) error {
	_, err := s.db.Exec(
		`UPDATE sessions SET conversation_key = ? WHERE id = ?`,
		key, id,
	)
	return err
}

// ListSessions returns recent sessions, optionally filtered by status.
// If status is empty, all sessions are returned. Results are ordered by
// updated_at descending. The limit parameter caps the number of rows.
func (s *Store) ListSessions(status string, limit int) ([]Session, error) {
	if limit <= 0 {
		limit = 20
	}

	var rows *sql.Rows
	var err error

	if status != "" {
		rows, err = s.db.Query(
			`SELECT id, target, mode, objective, status, iteration,
			        total_cost, total_tokens, COALESCE(conversation_key, ''),
			        created_at, updated_at
			 FROM sessions WHERE status = ?
			 ORDER BY updated_at DESC LIMIT ?`, status, limit,
		)
	} else {
		rows, err = s.db.Query(
			`SELECT id, target, mode, objective, status, iteration,
			        total_cost, total_tokens, COALESCE(conversation_key, ''),
			        created_at, updated_at
			 FROM sessions
			 ORDER BY updated_at DESC LIMIT ?`, limit,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close()

	var sessions []Session
	for rows.Next() {
		var sess Session
		if err := rows.Scan(
			&sess.ID, &sess.Target, &sess.Mode, &sess.Objective,
			&sess.Status, &sess.Iteration, &sess.TotalCost,
			&sess.TotalTokens, &sess.ConversationKey,
			&sess.CreatedAt, &sess.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan session: %w", err)
		}
		sessions = append(sessions, sess)
	}
	return sessions, rows.Err()
}

// ListSessionsByConversation returns sessions scoped to a specific
// conversation_key (e.g., "discord:1234"). Used by chat surfaces to
// avoid leaking session history across channels/conversations.
// If key is empty, returns sessions with empty conversation_key (the
// CLI-initiated bucket).
func (s *Store) ListSessionsByConversation(key string, limit int) ([]Session, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(
		`SELECT id, target, mode, objective, status, iteration,
		        total_cost, total_tokens, COALESCE(conversation_key, ''),
		        created_at, updated_at
		 FROM sessions WHERE COALESCE(conversation_key, '') = ?
		 ORDER BY updated_at DESC LIMIT ?`, key, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list sessions by conversation: %w", err)
	}
	defer rows.Close()

	var sessions []Session
	for rows.Next() {
		var sess Session
		if err := rows.Scan(
			&sess.ID, &sess.Target, &sess.Mode, &sess.Objective,
			&sess.Status, &sess.Iteration, &sess.TotalCost,
			&sess.TotalTokens, &sess.ConversationKey,
			&sess.CreatedAt, &sess.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan session: %w", err)
		}
		sessions = append(sessions, sess)
	}
	return sessions, rows.Err()
}

// UpdateSessionStatus sets the session status and updated_at timestamp.
func (s *Store) UpdateSessionStatus(id, status string) error {
	_, err := s.db.Exec(
		`UPDATE sessions SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		status, id,
	)
	return err
}

// PreviousScanSummary is a brief record of a prior scan on the same target.
type PreviousScanSummary struct {
	SessionID string
	Mode      string
	Status    string
	Iteration int
	Findings  int
	Cost      float64
	CreatedAt string
}

// GetPreviousScans returns prior sessions that scanned the same target.
// Used to warn users about duplicate scans at session start.
func (s *Store) GetPreviousScans(target string, limit int) ([]PreviousScanSummary, error) {
	if limit <= 0 {
		limit = 5
	}
	rows, err := s.db.Query(
		`SELECT s.id, s.mode, s.status, s.iteration, s.total_cost, s.created_at,
		        (SELECT COUNT(*) FROM findings f WHERE f.session_id = s.id) as finding_count
		 FROM sessions s
		 WHERE s.target = ?
		 ORDER BY s.created_at DESC
		 LIMIT ?`, target, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("get previous scans: %w", err)
	}
	defer rows.Close()

	var results []PreviousScanSummary
	for rows.Next() {
		var ps PreviousScanSummary
		if err := rows.Scan(&ps.SessionID, &ps.Mode, &ps.Status, &ps.Iteration,
			&ps.Cost, &ps.CreatedAt, &ps.Findings); err != nil {
			return nil, fmt.Errorf("scan previous scan: %w", err)
		}
		results = append(results, ps)
	}
	return results, rows.Err()
}

// IncrementIteration bumps the iteration counter for a session.
func (s *Store) IncrementIteration(id string) error {
	_, err := s.db.Exec(
		`UPDATE sessions SET iteration = iteration + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		id,
	)
	return err
}

// UpdateSessionCost adds cost and token counts to the session totals.
func (s *Store) UpdateSessionCost(id string, cost float64, tokens int) error {
	_, err := s.db.Exec(
		`UPDATE sessions SET total_cost = total_cost + ?, total_tokens = total_tokens + ?,
		 updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		cost, tokens, id,
	)
	return err
}

// SetSessionCost sets absolute cost and token totals for the session.
// Unlike UpdateSessionCost, this replaces (not increments) the values.
func (s *Store) SetSessionCost(id string, cost float64, tokens int) error {
	_, err := s.db.Exec(
		`UPDATE sessions SET total_cost = ?, total_tokens = ?,
		 updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		cost, tokens, id,
	)
	return err
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

// SaveFindings inserts a batch of findings, ignoring duplicates (UNIQUE constraint).
// Also dual-writes to the entities table for entity graph compatibility (Change 6.9).
func (s *Store) SaveFindings(sessionID string, findings []Finding) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(
		`INSERT OR IGNORE INTO findings (session_id, entity_type, value, source_tool, confidence, severity, metadata)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
	)
	if err != nil {
		return 0, fmt.Errorf("prepare insert: %w", err)
	}
	defer stmt.Close()

	// Dual-write: also insert into entities table for graph compatibility.
	entityStmt, err := tx.Prepare(
		`INSERT INTO entities (session_id, entity_type, value, parent_id, source_tool, confidence, severity, metadata, status)
		 VALUES (?, ?, ?, NULL, ?, ?, ?, ?, 'discovered')
		 ON CONFLICT(session_id, entity_type, value) DO UPDATE SET
		   metadata = CASE
		     WHEN excluded.metadata IS NOT NULL AND excluded.metadata != '' THEN excluded.metadata
		     ELSE entities.metadata
		   END,
		   updated_at = CURRENT_TIMESTAMP`)
	if err != nil {
		// Non-fatal: entities table may not exist in older DBs.
		entityStmt = nil
	}
	if entityStmt != nil {
		defer entityStmt.Close()
	}

	inserted := 0
	for _, f := range findings {
		res, err := stmt.Exec(sessionID, f.EntityType, f.Value, f.SourceTool, f.Confidence, f.Severity, f.Metadata)
		if err != nil {
			return inserted, fmt.Errorf("insert finding: %w", err)
		}
		n, _ := res.RowsAffected()
		inserted += int(n)

		// Dual-write to entities (best-effort, non-fatal).
		if entityStmt != nil {
			_, _ = entityStmt.Exec(sessionID, f.EntityType, f.Value, f.SourceTool, f.Confidence, f.Severity, f.Metadata)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	return inserted, nil
}

// GetEntityCounts returns finding counts grouped by entity type for a session.
func (s *Store) GetEntityCounts(sessionID string) ([]EntityCount, error) {
	rows, err := s.db.Query(
		`SELECT entity_type, COUNT(*) as count FROM findings
		 WHERE session_id = ? GROUP BY entity_type`,
		sessionID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var counts []EntityCount
	for rows.Next() {
		var ec EntityCount
		if err := rows.Scan(&ec.EntityType, &ec.Count); err != nil {
			return nil, err
		}
		counts = append(counts, ec)
	}
	return counts, rows.Err()
}

// GetNotableFindings returns the most recent N findings for a given entity type.
func (s *Store) GetNotableFindings(sessionID, entityType string, limit int) ([]Finding, error) {
	rows, err := s.db.Query(
		`SELECT id, session_id, entity_type, value, source_tool, confidence, severity, metadata, created_at
		 FROM findings WHERE session_id = ? AND entity_type = ?
		 ORDER BY created_at DESC LIMIT ?`,
		sessionID, entityType, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var findings []Finding
	for rows.Next() {
		var f Finding
		var meta, sev sql.NullString
		if err := rows.Scan(&f.ID, &f.SessionID, &f.EntityType, &f.Value,
			&f.SourceTool, &f.Confidence, &sev, &meta, &f.CreatedAt); err != nil {
			return nil, err
		}
		if sev.Valid {
			f.Severity = sev.String
		}
		if meta.Valid {
			f.Metadata = meta.String
		}
		findings = append(findings, f)
	}
	return findings, rows.Err()
}

// GetFindingByID returns a single finding by its primary key, or
// sql.ErrNoRows if no row matches. Used by the chat-mode `explain`
// handler to fetch a finding the user named by ID.
func (s *Store) GetFindingByID(id int64) (*Finding, error) {
	row := s.db.QueryRow(
		`SELECT id, session_id, entity_type, value, source_tool, confidence, severity, metadata, created_at
		 FROM findings WHERE id = ?`,
		id,
	)
	var f Finding
	var meta, sev sql.NullString
	if err := row.Scan(&f.ID, &f.SessionID, &f.EntityType, &f.Value,
		&f.SourceTool, &f.Confidence, &sev, &meta, &f.CreatedAt); err != nil {
		return nil, err
	}
	if sev.Valid {
		f.Severity = sev.String
	}
	if meta.Valid {
		f.Metadata = meta.String
	}
	return &f, nil
}

// GetAllFindings returns all findings for a session, ordered by entity type then value.
func (s *Store) GetAllFindings(sessionID string) ([]Finding, error) {
	rows, err := s.db.Query(
		`SELECT id, session_id, entity_type, value, source_tool, confidence, severity, metadata, created_at
		 FROM findings WHERE session_id = ?
		 ORDER BY entity_type, value`,
		sessionID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var findings []Finding
	for rows.Next() {
		var f Finding
		var meta, sev sql.NullString
		if err := rows.Scan(&f.ID, &f.SessionID, &f.EntityType, &f.Value,
			&f.SourceTool, &f.Confidence, &sev, &meta, &f.CreatedAt); err != nil {
			return nil, err
		}
		if sev.Valid {
			f.Severity = sev.String
		}
		if meta.Valid {
			f.Metadata = meta.String
		}
		findings = append(findings, f)
	}
	return findings, rows.Err()
}

// GetFindingValues returns distinct values for a given entity type in a session.
// Used to feed discovered entities (e.g. domains) as stdin to downstream tools.
func (s *Store) GetFindingValues(sessionID, entityType string, limit int) ([]string, error) {
	rows, err := s.db.Query(
		`SELECT DISTINCT value FROM findings
		 WHERE session_id = ? AND entity_type = ?
		 ORDER BY created_at ASC LIMIT ?`,
		sessionID, entityType, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var values []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		values = append(values, v)
	}
	return values, rows.Err()
}

// GetHostnamesForIP returns domain/subdomain values that are associated with
// the given IP address. It checks two sources:
//  1. Findings whose metadata JSON contains the IP (e.g., subscope stores A
//     records in metadata).
//  2. Domain/subdomain findings co-discovered by the same source_tool that
//     also produced the IP finding (same tool run correlation).
//
// This is used to prefer hostnames over bare IPs for web tools, since virtual
// hosting and SNI require the correct Host header.
func (s *Store) GetHostnamesForIP(sessionID, ip string, limit int) ([]string, error) {
	// Strategy 1: metadata contains the IP (most reliable — direct association).
	rows, err := s.db.Query(
		`SELECT DISTINCT value FROM findings
		 WHERE session_id = ? AND entity_type IN ('domain', 'subdomain')
		   AND metadata LIKE ?
		 ORDER BY created_at ASC LIMIT ?`,
		sessionID, "%"+ip+"%", limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	seen := make(map[string]bool)
	var hostnames []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		if !seen[v] {
			seen[v] = true
			hostnames = append(hostnames, v)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if len(hostnames) >= limit {
		return hostnames, nil
	}

	// Strategy 2: co-occurrence — same source_tool produced both the IP and
	// domain/subdomain findings. Less precise but catches tools that don't
	// store IPs in hostname metadata.
	rows2, err := s.db.Query(
		`SELECT DISTINCT f2.value FROM findings f1
		 JOIN findings f2 ON f1.session_id = f2.session_id AND f1.source_tool = f2.source_tool
		 WHERE f1.session_id = ? AND f1.entity_type = 'ip' AND f1.value = ?
		   AND f2.entity_type IN ('domain', 'subdomain')
		 ORDER BY f2.created_at ASC LIMIT ?`,
		sessionID, ip, limit,
	)
	if err != nil {
		return hostnames, nil // non-fatal: return what we have
	}
	defer rows2.Close()

	for rows2.Next() {
		var v string
		if err := rows2.Scan(&v); err != nil {
			break
		}
		if !seen[v] {
			seen[v] = true
			hostnames = append(hostnames, v)
			if len(hostnames) >= limit {
				break
			}
		}
	}

	return hostnames, nil
}

// CountNewFindingsSince counts findings created after the Nth-most-recent tool run.
// Used for stagnation detection.
func (s *Store) CountNewFindingsSince(sessionID string, runsBack int) (int, error) {
	var count int
	err := s.db.QueryRow(
		`SELECT COUNT(*) FROM findings WHERE session_id = ? AND created_at > (
			SELECT created_at FROM tool_runs WHERE session_id = ?
			ORDER BY created_at DESC LIMIT 1 OFFSET ?
		)`,
		sessionID, sessionID, runsBack,
	).Scan(&count)
	if err != nil {
		return 0, err
	}
	return count, nil
}

// GetSeverityCounts returns severity → count for a session's vulnerability findings.
func (s *Store) GetSeverityCounts(sessionID string) (map[string]int, error) {
	rows, err := s.db.Query(
		`SELECT severity, COUNT(*) FROM findings
		 WHERE session_id = ? AND entity_type = 'vulnerability' AND severity != ''
		 GROUP BY severity`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := make(map[string]int)
	for rows.Next() {
		var sev string
		var count int
		if err := rows.Scan(&sev, &count); err != nil {
			return nil, err
		}
		counts[sev] = count
	}
	return counts, rows.Err()
}

// GetFindingsBySeverity returns findings of a specific severity.
func (s *Store) GetFindingsBySeverity(sessionID, severity string, limit int) ([]Finding, error) {
	rows, err := s.db.Query(
		`SELECT id, session_id, entity_type, value, source_tool, confidence, severity, metadata, created_at
		 FROM findings WHERE session_id = ? AND severity = ?
		 ORDER BY entity_type, created_at DESC LIMIT ?`,
		sessionID, severity, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var findings []Finding
	for rows.Next() {
		var f Finding
		var meta, sev sql.NullString
		if err := rows.Scan(&f.ID, &f.SessionID, &f.EntityType, &f.Value,
			&f.SourceTool, &f.Confidence, &sev, &meta, &f.CreatedAt); err != nil {
			return nil, err
		}
		if sev.Valid {
			f.Severity = sev.String
		}
		if meta.Valid {
			f.Metadata = meta.String
		}
		findings = append(findings, f)
	}
	return findings, rows.Err()
}

// CountFindingsFiltered returns entity counts for findings whose value
// matches any of the provided glob patterns. Uses SQLite's native GLOB
// operator. When patterns is empty, falls back to counting all findings.
func (s *Store) CountFindingsFiltered(sessionID string, patterns []string) (map[string]int, error) {
	if len(patterns) == 0 {
		// Fall back to unfiltered counts.
		counts, err := s.GetEntityCounts(sessionID)
		if err != nil {
			return nil, err
		}
		m := make(map[string]int, len(counts))
		for _, ec := range counts {
			m[ec.EntityType] = ec.Count
		}
		return m, nil
	}

	// Build WHERE clause: value GLOB ? OR value GLOB ? ...
	clauses := make([]string, len(patterns))
	args := make([]interface{}, 0, len(patterns)+1)
	args = append(args, sessionID)
	for i, p := range patterns {
		clauses[i] = "value GLOB ?"
		args = append(args, p)
	}
	filterClause := strings.Join(clauses, " OR ")

	query := fmt.Sprintf(
		`SELECT entity_type, COUNT(*) FROM findings
		 WHERE session_id = ? AND (%s)
		 GROUP BY entity_type`, filterClause)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("count findings filtered: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]int)
	for rows.Next() {
		var entityType string
		var count int
		if err := rows.Scan(&entityType, &count); err != nil {
			return nil, err
		}
		counts[entityType] = count
	}
	return counts, rows.Err()
}

// FindingsMatching returns distinct finding values matching any of the
// glob patterns, deduplicated. Used to build filtered target lists for
// tools when a plan step has a target filter.
func (s *Store) FindingsMatching(sessionID string, patterns []string) ([]string, error) {
	if len(patterns) == 0 {
		return nil, nil
	}

	clauses := make([]string, len(patterns))
	args := make([]interface{}, 0, len(patterns)+1)
	args = append(args, sessionID)
	for i, p := range patterns {
		clauses[i] = "value GLOB ?"
		args = append(args, p)
	}
	filterClause := strings.Join(clauses, " OR ")

	query := fmt.Sprintf(
		`SELECT DISTINCT value FROM findings
		 WHERE session_id = ? AND (%s)
		 ORDER BY value`, filterClause)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("findings matching: %w", err)
	}
	defer rows.Close()

	var values []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		values = append(values, v)
	}
	return values, rows.Err()
}

// TargetAnnotation represents an annotation enrichment on a finding.
// Produced by subscope custom extractors (Change 5) that store metadata
// keys like "annotation:api_backend" or "annotation:high_value_target".
type TargetAnnotation struct {
	Value      string `json:"value"`      // domain, IP, or URL
	Annotation string `json:"annotation"` // e.g. "api_backend", "static_content"
	Priority   string `json:"priority"`   // "high", "low", etc. (from confidence)
}

// GetTargetAnnotations returns all annotation-enriched findings for a session.
// Annotations are stored as metadata keys with the "annotation:" prefix.
func (s *Store) GetTargetAnnotations(sessionID string) ([]TargetAnnotation, error) {
	rows, err := s.db.Query(
		`SELECT value, metadata, confidence FROM findings
		 WHERE session_id = ? AND metadata LIKE '%"annotation:%'
		 ORDER BY value`,
		sessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("get target annotations: %w", err)
	}
	defer rows.Close()

	var annotations []TargetAnnotation
	for rows.Next() {
		var value, metadata, confidence string
		if err := rows.Scan(&value, &metadata, &confidence); err != nil {
			return nil, err
		}

		// Parse metadata JSON to extract annotation keys.
		var meta map[string]interface{}
		if err := json.Unmarshal([]byte(metadata), &meta); err != nil {
			continue
		}
		for k := range meta {
			if strings.HasPrefix(k, "annotation:") {
				annotations = append(annotations, TargetAnnotation{
					Value:      value,
					Annotation: strings.TrimPrefix(k, "annotation:"),
					Priority:   confidence,
				})
			}
		}
	}
	return annotations, rows.Err()
}

// ---------------------------------------------------------------------------
// Tool Runs
// ---------------------------------------------------------------------------

// SaveToolRun records a tool execution and returns the generated run ID.
// Also emits a hash-chained audit event if AuditLog is configured.
func (s *Store) SaveToolRun(sessionID string, run ToolRun) (int64, error) {
	res, err := s.db.Exec(
		`INSERT INTO tool_runs (session_id, tool, command, args, exit_code, duration_ms, findings_count, cost, tokens)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sessionID, run.Tool, run.Command, run.Args, run.ExitCode,
		run.DurationMs, run.FindingsCount, run.Cost, run.Tokens,
	)
	if err != nil {
		return 0, fmt.Errorf("save tool run: %w", err)
	}
	id, _ := res.LastInsertId()

	// Emit audit event (best-effort — don't fail the save on audit error).
	if s.AuditLog != nil {
		exitCode := run.ExitCode
		e := audit.Event{
			SessionID:  sessionID,
			Actor:      "zoidberg",
			EventType:  "tool_call",
			Tool:       run.Tool,
			ArgsHash:   audit.HashArgs(run.Args),
			DurationMs: run.DurationMs,
			ExitCode:   &exitCode,
		}
		if err := s.AuditLog.Append(context.Background(), e); err != nil {
			log.Printf("[audit] emit tool_call event: %v", err)
		}
	}

	return id, nil
}

// GetToolsRun returns the distinct tool names that have been executed in a session.
func (s *Store) GetToolsRun(sessionID string) ([]string, error) {
	rows, err := s.db.Query(
		`SELECT DISTINCT tool FROM tool_runs WHERE session_id = ?`,
		sessionID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tools []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		tools = append(tools, t)
	}
	return tools, rows.Err()
}

// GetToolRuns returns all tool runs for a session ordered by time.
func (s *Store) GetToolRuns(sessionID string) ([]ToolRun, error) {
	rows, err := s.db.Query(
		`SELECT id, session_id, tool, command, args, exit_code, duration_ms,
		        findings_count, cost, tokens, created_at
		 FROM tool_runs WHERE session_id = ? ORDER BY created_at ASC`,
		sessionID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var runs []ToolRun
	for rows.Next() {
		var r ToolRun
		var args sql.NullString
		if err := rows.Scan(&r.ID, &r.SessionID, &r.Tool, &r.Command, &args,
			&r.ExitCode, &r.DurationMs, &r.FindingsCount, &r.Cost, &r.Tokens,
			&r.CreatedAt); err != nil {
			return nil, err
		}
		if args.Valid {
			r.Args = args.String
		}
		runs = append(runs, r)
	}
	return runs, rows.Err()
}

// ---------------------------------------------------------------------------
// Raw Output (compressed)
// ---------------------------------------------------------------------------

// SaveRawOutput stores zlib-compressed stdout/stderr for a tool run.
func (s *Store) SaveRawOutput(runID int64, stdout, stderr []byte) error {
	compStdout, err := compressBytes(stdout)
	if err != nil {
		return fmt.Errorf("compress stdout: %w", err)
	}
	compStderr, err := compressBytes(stderr)
	if err != nil {
		return fmt.Errorf("compress stderr: %w", err)
	}
	_, err = s.db.Exec(
		`INSERT INTO raw_output (run_id, stdout, stderr) VALUES (?, ?, ?)`,
		runID, compStdout, compStderr,
	)
	return err
}

// GetRawOutput retrieves and decompresses raw output for a tool run.
func (s *Store) GetRawOutput(runID int64) (stdout, stderr []byte, err error) {
	var compStdout, compStderr []byte
	err = s.db.QueryRow(
		`SELECT stdout, stderr FROM raw_output WHERE run_id = ?`, runID,
	).Scan(&compStdout, &compStderr)
	if err != nil {
		return nil, nil, err
	}

	stdout, err = decompressBytes(compStdout)
	if err != nil {
		return nil, nil, fmt.Errorf("decompress stdout: %w", err)
	}
	stderr, err = decompressBytes(compStderr)
	if err != nil {
		return nil, nil, fmt.Errorf("decompress stderr: %w", err)
	}
	return stdout, stderr, nil
}

// ---------------------------------------------------------------------------
// LLM Calls
// ---------------------------------------------------------------------------

// SaveLLMCall records an LLM invocation for cost tracking and debugging.
// Also emits a hash-chained audit event if AuditLog is configured.
func (s *Store) SaveLLMCall(sessionID string, call LLMCall) error {
	isError := 0
	if call.IsError {
		isError = 1
	}
	_, err := s.db.Exec(
		`INSERT INTO llm_calls (session_id, tier, provider, model, requested_model, prompt_tokens, completion_tokens, cost, purpose, latency_ms, fallback_provider, prompt_hash, response_text, error_text, is_error)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sessionID, call.Tier, call.Provider, call.Model, call.RequestedModel,
		call.PromptTokens, call.CompletionTokens, call.Cost, call.Purpose,
		call.LatencyMs, call.FallbackProvider, call.PromptHash, call.ResponseText,
		call.ErrorText, isError,
	)
	if err != nil {
		return err
	}

	// Emit audit event (best-effort).
	if s.AuditLog != nil {
		e := audit.Event{
			SessionID:   sessionID,
			Actor:       "zoidberg",
			EventType:   "model_route",
			ModelUsed:   call.Model,
			TaskProfile: call.Purpose,
			DurationMs:  call.LatencyMs,
		}
		if call.IsError {
			e.Err = call.ErrorText
		}
		if auditErr := s.AuditLog.Append(context.Background(), e); auditErr != nil {
			log.Printf("[audit] emit model_route event: %v", auditErr)
		}
	}

	return nil
}

// GetSessionCost returns the total cost and token count for a session.
func (s *Store) GetSessionCost(sessionID string) (cost float64, tokens int, err error) {
	err = s.db.QueryRow(
		`SELECT COALESCE(SUM(cost), 0), COALESCE(SUM(prompt_tokens + completion_tokens), 0)
		 FROM llm_calls WHERE session_id = ?`,
		sessionID,
	).Scan(&cost, &tokens)
	return
}

// GetLLMCalls returns all LLM calls for a session.
func (s *Store) GetLLMCalls(sessionID string) ([]LLMCall, error) {
	rows, err := s.db.Query(
		`SELECT id, session_id, tier, provider, model, COALESCE(requested_model, ''),
		        prompt_tokens, completion_tokens, cost, purpose,
		        COALESCE(latency_ms, 0), COALESCE(fallback_provider, ''),
		        COALESCE(prompt_hash, ''), COALESCE(response_text, ''),
		        COALESCE(error_text, ''), COALESCE(is_error, 0),
		        created_at
		 FROM llm_calls WHERE session_id = ? ORDER BY created_at ASC`,
		sessionID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var calls []LLMCall
	for rows.Next() {
		var c LLMCall
		var isError int
		if err := rows.Scan(&c.ID, &c.SessionID, &c.Tier, &c.Provider, &c.Model,
			&c.RequestedModel, &c.PromptTokens, &c.CompletionTokens, &c.Cost,
			&c.Purpose, &c.LatencyMs, &c.FallbackProvider, &c.PromptHash,
			&c.ResponseText, &c.ErrorText, &isError, &c.CreatedAt); err != nil {
			return nil, err
		}
		c.IsError = isError != 0
		calls = append(calls, c)
	}
	return calls, rows.Err()
}

// ---------------------------------------------------------------------------
// Bad Decisions (feedback loop for cheap LLM)
// ---------------------------------------------------------------------------

// SaveBadDecision records a tool selection that was rejected before execution.
func (s *Store) SaveBadDecision(sessionID, tool, target, reason string) error {
	_, err := s.db.Exec(
		`INSERT INTO bad_decisions (session_id, tool, target, reason)
		 VALUES (?, ?, ?, ?)`,
		sessionID, tool, target, reason,
	)
	return err
}

// RecentBadDecisions returns the last N bad decisions for a session,
// newest first. These are injected into the cheap LLM prompt to prevent
// the same mistake from repeating.
func (s *Store) RecentBadDecisions(sessionID string, limit int) ([]BadDecision, error) {
	rows, err := s.db.Query(
		`SELECT id, session_id, tool, COALESCE(target, ''), reason, created_at
		 FROM bad_decisions
		 WHERE session_id = ?
		 ORDER BY created_at DESC
		 LIMIT ?`,
		sessionID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var decisions []BadDecision
	for rows.Next() {
		var d BadDecision
		if err := rows.Scan(&d.ID, &d.SessionID, &d.Tool, &d.Target, &d.Reason, &d.CreatedAt); err != nil {
			return nil, err
		}
		decisions = append(decisions, d)
	}
	return decisions, rows.Err()
}

// ---------------------------------------------------------------------------
// Session Memory (for resume persistence)
// ---------------------------------------------------------------------------

// SaveMemory stores a serialized memory blob for a session.
// Uses INSERT OR REPLACE to upsert — each (session_id, memory_type) has one row.
func (s *Store) SaveMemory(sessionID, memoryType string, data []byte) error {
	compressed, err := compressBytes(data)
	if err != nil {
		return fmt.Errorf("compress memory %s: %w", memoryType, err)
	}
	_, err = s.db.Exec(
		`INSERT OR REPLACE INTO session_memory (session_id, memory_type, data, updated_at)
		 VALUES (?, ?, ?, CURRENT_TIMESTAMP)`,
		sessionID, memoryType, compressed,
	)
	if err != nil {
		return fmt.Errorf("save memory %s: %w", memoryType, err)
	}
	return nil
}

// LoadMemory retrieves a serialized memory blob for a session.
// Returns nil, nil if no memory of that type exists (not an error — just a fresh session).
func (s *Store) LoadMemory(sessionID, memoryType string) ([]byte, error) {
	var compressed []byte
	err := s.db.QueryRow(
		`SELECT data FROM session_memory WHERE session_id = ? AND memory_type = ?`,
		sessionID, memoryType,
	).Scan(&compressed)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load memory %s: %w", memoryType, err)
	}
	data, err := decompressBytes(compressed)
	if err != nil {
		return nil, fmt.Errorf("decompress memory %s: %w", memoryType, err)
	}
	return data, nil
}

// DeleteMemory removes all memory for a session (called on session completion).
func (s *Store) DeleteMemory(sessionID string) error {
	_, err := s.db.Exec(
		`DELETE FROM session_memory WHERE session_id = ?`, sessionID,
	)
	return err
}

// ---------------------------------------------------------------------------
// Tool Metrics (cross-session analytics)
// ---------------------------------------------------------------------------

// GetToolMetrics returns per-tool effectiveness metrics aggregated across
// all sessions for a given target. Used for cross-session intelligence.
func (s *Store) GetToolMetrics(target string) ([]ToolMetricRow, error) {
	rows, err := s.db.Query(`
		SELECT
			tr.tool,
			COUNT(*) as runs,
			CAST(SUM(CASE WHEN tr.exit_code = 0 THEN 1 ELSE 0 END) AS REAL) / COUNT(*) as success_rate,
			COALESCE(AVG(CASE WHEN tr.exit_code = 0 AND tr.findings_count > 0 THEN tr.findings_count END), 0) as avg_yield,
			SUM(CASE WHEN tr.exit_code = -1 THEN 1 ELSE 0 END) as timeouts,
			COALESCE(AVG(tr.duration_ms), 0) as avg_duration
		FROM tool_runs tr
		JOIN sessions s ON tr.session_id = s.id
		WHERE s.target = ?
		GROUP BY tr.tool
		HAVING runs >= 1
		ORDER BY runs DESC
	`, target)
	if err != nil {
		return nil, fmt.Errorf("get tool metrics: %w", err)
	}
	defer rows.Close()

	var metrics []ToolMetricRow
	for rows.Next() {
		var m ToolMetricRow
		if err := rows.Scan(&m.Tool, &m.Runs, &m.SuccessRate, &m.AvgYield,
			&m.Timeouts, &m.AvgDurationMs); err != nil {
			return nil, fmt.Errorf("scan tool metric: %w", err)
		}
		metrics = append(metrics, m)
	}
	return metrics, rows.Err()
}

// ---------------------------------------------------------------------------
// Reflections
// ---------------------------------------------------------------------------

// SaveReflection records an agent reflection result.
func (s *Store) SaveReflection(sessionID string, runID int64, tool string, qualityScore float64, issues, suggestions []string, shouldRetry bool, yieldEst string) error {
	issuesJSON, _ := json.Marshal(issues)
	suggestionsJSON, _ := json.Marshal(suggestions)
	retryInt := 0
	if shouldRetry {
		retryInt = 1
	}
	_, err := s.db.Exec(
		`INSERT INTO reflections (session_id, run_id, tool, quality_score, issues, suggestions, should_retry, yield_estimate)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		sessionID, runID, tool, qualityScore, string(issuesJSON), string(suggestionsJSON), retryInt, yieldEst,
	)
	return err
}

// GetRecentReflections returns the most recent N reflections for a session.
func (s *Store) GetRecentReflections(sessionID string, limit int) ([]ReflectionRow, error) {
	rows, err := s.db.Query(
		`SELECT tool, quality_score, issues, suggestions
		 FROM reflections WHERE session_id = ?
		 ORDER BY created_at DESC LIMIT ?`,
		sessionID, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("get recent reflections: %w", err)
	}
	defer rows.Close()

	var reflections []ReflectionRow
	for rows.Next() {
		var r ReflectionRow
		var issuesJSON, suggestionsJSON string
		if err := rows.Scan(&r.Tool, &r.QualityScore, &issuesJSON, &suggestionsJSON); err != nil {
			return nil, fmt.Errorf("scan reflection: %w", err)
		}
		json.Unmarshal([]byte(issuesJSON), &r.Issues)
		json.Unmarshal([]byte(suggestionsJSON), &r.Suggestions)
		reflections = append(reflections, r)
	}
	return reflections, rows.Err()
}

// ---------------------------------------------------------------------------
// Plans
// ---------------------------------------------------------------------------

// SavePlan stores an execution plan, superseding any previous active plan
// for the same session. Returns the new plan's row ID.
func (s *Store) SavePlan(sessionID string, revision int, planJSON string) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	// Mark any previous active plans as superseded.
	_, err = tx.Exec(
		`UPDATE plans SET status = 'superseded' WHERE session_id = ? AND status = 'active'`,
		sessionID,
	)
	if err != nil {
		return 0, fmt.Errorf("supersede old plans: %w", err)
	}

	res, err := tx.Exec(
		`INSERT INTO plans (session_id, revision, plan_json, status) VALUES (?, ?, ?, 'active')`,
		sessionID, revision, planJSON,
	)
	if err != nil {
		return 0, fmt.Errorf("insert plan: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}

	id, _ := res.LastInsertId()
	return id, nil
}

// GetActivePlan returns the currently active plan JSON for a session, or empty string if none.
func (s *Store) GetActivePlan(sessionID string) (string, int, error) {
	var planJSON string
	var revision int
	err := s.db.QueryRow(
		`SELECT plan_json, revision FROM plans WHERE session_id = ? AND status = 'active' ORDER BY id DESC LIMIT 1`,
		sessionID,
	).Scan(&planJSON, &revision)
	if err != nil {
		if err == sql.ErrNoRows {
			return "", 0, nil
		}
		return "", 0, fmt.Errorf("get active plan: %w", err)
	}
	return planJSON, revision, nil
}

// CompletePlan marks the active plan as completed for a session.
func (s *Store) CompletePlan(sessionID string) error {
	_, err := s.db.Exec(
		`UPDATE plans SET status = 'completed' WHERE session_id = ? AND status = 'active'`,
		sessionID,
	)
	return err
}

// ---------------------------------------------------------------------------
// Fixes (remediation linked to vulnerabilities)
// ---------------------------------------------------------------------------

// SaveFix stores a remediation recommendation linked to a finding.
func (s *Store) SaveFix(sessionID string, findingID int64, title, description, source, cve string) (int64, error) {
	if source == "" {
		source = "ai"
	}
	result, err := s.db.Exec(
		`INSERT INTO fixes (session_id, finding_id, title, description, source, cve)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		sessionID, findingID, title, description, source, cve,
	)
	if err != nil {
		return 0, fmt.Errorf("save fix: %w", err)
	}
	return result.LastInsertId()
}

// GetFixesForSession returns all fixes for a session.
func (s *Store) GetFixesForSession(sessionID string) ([]Fix, error) {
	rows, err := s.db.Query(
		`SELECT id, session_id, finding_id, title, description, source, cve, created_at
		 FROM fixes WHERE session_id = ? ORDER BY created_at`, sessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("get fixes: %w", err)
	}
	defer rows.Close()

	var fixes []Fix
	for rows.Next() {
		var f Fix
		if err := rows.Scan(&f.ID, &f.SessionID, &f.FindingID, &f.Title,
			&f.Description, &f.Source, &f.CVE, &f.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan fix: %w", err)
		}
		fixes = append(fixes, f)
	}
	return fixes, rows.Err()
}

// GetFixesForFinding returns fixes linked to a specific finding.
func (s *Store) GetFixesForFinding(findingID int64) ([]Fix, error) {
	rows, err := s.db.Query(
		`SELECT id, session_id, finding_id, title, description, source, cve, created_at
		 FROM fixes WHERE finding_id = ? ORDER BY created_at`, findingID,
	)
	if err != nil {
		return nil, fmt.Errorf("get fixes for finding: %w", err)
	}
	defer rows.Close()

	var fixes []Fix
	for rows.Next() {
		var f Fix
		if err := rows.Scan(&f.ID, &f.SessionID, &f.FindingID, &f.Title,
			&f.Description, &f.Source, &f.CVE, &f.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan fix: %w", err)
		}
		fixes = append(fixes, f)
	}
	return fixes, rows.Err()
}

// ---------------------------------------------------------------------------
// Exploit Attempts
// ---------------------------------------------------------------------------

// SaveExploitAttempt records an exploitation attempt.
func (s *Store) SaveExploitAttempt(sessionID string, findingID int64, tool, payload, result string, success bool, notes string) (int64, error) {
	res, err := s.db.Exec(
		`INSERT INTO exploit_attempts (session_id, finding_id, tool, payload, result, success, notes)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sessionID, findingID, tool, payload, result, boolToInt(success), notes,
	)
	if err != nil {
		return 0, fmt.Errorf("save exploit attempt: %w", err)
	}
	return res.LastInsertId()
}

// GetExploitAttempts returns all exploit attempts for a session.
func (s *Store) GetExploitAttempts(sessionID string) ([]ExploitAttempt, error) {
	rows, err := s.db.Query(
		`SELECT id, session_id, COALESCE(finding_id, 0), tool, payload, result, success, notes, created_at
		 FROM exploit_attempts WHERE session_id = ? ORDER BY created_at`, sessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("get exploit attempts: %w", err)
	}
	defer rows.Close()

	var attempts []ExploitAttempt
	for rows.Next() {
		var ea ExploitAttempt
		var successInt int
		if err := rows.Scan(&ea.ID, &ea.SessionID, &ea.FindingID, &ea.Tool,
			&ea.Payload, &ea.Result, &successInt, &ea.Notes, &ea.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan exploit attempt: %w", err)
		}
		ea.Success = successInt != 0
		attempts = append(attempts, ea)
	}
	return attempts, rows.Err()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func compressBytes(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decompressBytes(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	r, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}
