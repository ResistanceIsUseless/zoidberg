package proto

import "time"

// Job represents a unit of work: a tool invocation or chain execution.
type Job struct {
	ID        string    `json:"id"`
	SessionID string    `json:"session_id"`
	Tool      string    `json:"tool"`
	Target    string    `json:"target"`
	Args      []string  `json:"args,omitempty"`
	Worker    string    `json:"worker"` // "local", "azure:eastus", etc.
	CreatedAt time.Time `json:"created_at"`
}

// Result is the outcome of a completed Job.
type Result struct {
	JobID         string        `json:"job_id"`
	ExitCode      int           `json:"exit_code"`
	OutputRef     string        `json:"output_ref"`      // path or object-store key
	FindingsCount int           `json:"findings_count"`
	BytesOut      int64         `json:"bytes_out"`
	Duration      time.Duration `json:"duration"`
	Err           string        `json:"err,omitempty"`
}
