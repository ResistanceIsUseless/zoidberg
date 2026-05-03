package proto

import "time"

// Status is the lifecycle state of an engagement session.
type Status string

const (
	StatusPending Status = "pending"
	StatusRunning Status = "running"
	StatusPaused  Status = "paused"
	StatusDone    Status = "done"
	StatusFailed  Status = "failed"
)

// Session identifies an engagement session across zoidberg, autotron,
// and fieldkit-mcp.
type Session struct {
	ID         string    `json:"id" yaml:"id"`
	Engagement string    `json:"engagement" yaml:"engagement"`
	Target     string    `json:"target" yaml:"target"`
	ScopePath  string    `json:"scope_path" yaml:"scope_path"`
	Status     Status    `json:"status" yaml:"status"`
	CreatedAt  time.Time `json:"created_at" yaml:"created_at"`
}
