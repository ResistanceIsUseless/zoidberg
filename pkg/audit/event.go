package audit

import "time"

// Event is a single audit log entry. All fields except Hash are included
// in the hash computation.
type Event struct {
	Timestamp   time.Time `json:"ts"`
	SessionID   string    `json:"session_id"`
	Actor       string    `json:"actor"`                  // "zoidberg", "autotron", "fieldkit"
	EventType   string    `json:"event"`                  // "tool_call", "chain_step", "scope_check", "agent_turn", "model_route"
	Tool        string    `json:"tool,omitempty"`
	Target      string    `json:"target,omitempty"`
	ArgsHash    string    `json:"args_hash,omitempty"`     // "sha256:..."
	DurationMs  int64     `json:"duration_ms,omitempty"`
	BytesOut    int64     `json:"bytes_out,omitempty"`
	CacheID     string    `json:"cache_id,omitempty"`
	Worker      string    `json:"worker,omitempty"`
	ExitCode    *int      `json:"exit_code,omitempty"`
	Err         string    `json:"err,omitempty"`
	ModelUsed   string    `json:"model_used,omitempty"`
	TaskProfile string    `json:"task_profile,omitempty"`
	PrevHash    string    `json:"prev_hash"`
	Hash        string    `json:"hash"`
}
