package agent

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

// ── Task Registry ──────────────────────────────────────────────────────────
//
// Provides CRUD lifecycle management for all agents (main and sub).
// Inspired by Claude Code's TaskCreate/Get/List/Update/Output/Stop pattern
// (see docs/CLAW_CODE_ARCHITECTURE_ANALYSIS.md, Section 13).
//
// Thread-safe — all methods acquire locks. The coordinator, sub-agents,
// and UI consumers can all call these concurrently.

// TaskState represents the lifecycle state of a task.
type TaskState string

const (
	TaskPending   TaskState = "pending"
	TaskRunning   TaskState = "running"
	TaskComplete  TaskState = "complete"
	TaskFailed    TaskState = "failed"
	TaskCancelled TaskState = "cancelled"
)

// StopReason explains why a task stopped.
type StopReason string

const (
	StopCompleted    StopReason = "completed"
	StopBudget       StopReason = "budget_exhausted"
	StopMaxTurns     StopReason = "max_turns"
	StopGapClosed    StopReason = "gap_closed"
	StopToolsExhaust StopReason = "tools_exhausted"
	StopCancelled    StopReason = "cancelled"
	StopStagnation   StopReason = "stagnation"
	StopError        StopReason = "error"
)

// Task represents a unit of work assigned to a main agent or sub-agent.
type Task struct {
	ID         string
	AgentID    string // "main" or sub-agent ID
	GapType    string // the gap this task is investigating
	State      TaskState
	StopReason StopReason
	CreatedAt  time.Time
	StartedAt  time.Time
	FinishedAt time.Time
	Findings   int // total new findings produced
	Iterations int // total tool iterations completed
	LastTool   string
	Error      error
	Output     []TaskOutput
	cancel     func() // context cancel function for stopping the task
}

// TaskOutput records the result of a single tool execution within a task.
type TaskOutput struct {
	Tool     string
	Findings int
	Duration time.Duration
	Error    string
}

// IsTerminal returns true if the task is in a final state.
func (t *Task) IsTerminal() bool {
	return t.State == TaskComplete || t.State == TaskFailed || t.State == TaskCancelled
}

// TaskRegistrySummary provides aggregate statistics for UI display.
type TaskRegistrySummary struct {
	Total     int
	Pending   int
	Running   int
	Complete  int
	Failed    int
	Cancelled int
	Findings  int // total findings across all tasks
}

// TaskRegistry manages the lifecycle of all tasks. Thread-safe.
type TaskRegistry struct {
	mu    sync.RWMutex
	tasks map[string]*Task
	seq   int
}

// NewTaskRegistry creates an empty task registry.
func NewTaskRegistry() *TaskRegistry {
	return &TaskRegistry{
		tasks: make(map[string]*Task),
	}
}

// TaskCreate registers a new task for a gap type and returns its ID.
// The task starts in TaskPending state.
func (tr *TaskRegistry) TaskCreate(gapType string) string {
	tr.mu.Lock()
	defer tr.mu.Unlock()

	tr.seq++
	id := fmt.Sprintf("task-%d", tr.seq)

	tr.tasks[id] = &Task{
		ID:        id,
		GapType:   gapType,
		State:     TaskPending,
		CreatedAt: time.Now(),
		Output:    make([]TaskOutput, 0),
	}

	return id
}

// TaskGet returns a copy of the task with the given ID.
// Returns an error if the task doesn't exist.
func (tr *TaskRegistry) TaskGet(taskID string) (*Task, error) {
	tr.mu.RLock()
	defer tr.mu.RUnlock()

	t, ok := tr.tasks[taskID]
	if !ok {
		return nil, fmt.Errorf("task %q not found", taskID)
	}

	// Return a shallow copy to prevent data races on reads.
	copy := *t
	return &copy, nil
}

// TaskList returns all tasks matching the given state filters.
// If no filters are provided, all tasks are returned.
// Results are sorted by creation time (oldest first).
func (tr *TaskRegistry) TaskList(filters ...TaskState) []*Task {
	tr.mu.RLock()
	defer tr.mu.RUnlock()

	filterSet := make(map[TaskState]bool, len(filters))
	for _, f := range filters {
		filterSet[f] = true
	}

	var result []*Task
	for _, t := range tr.tasks {
		if len(filterSet) > 0 && !filterSet[t.State] {
			continue
		}
		copy := *t
		result = append(result, &copy)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].CreatedAt.Before(result[j].CreatedAt)
	})

	return result
}

// TaskUpdate applies a mutation function to the task atomically.
// Returns an error if the task doesn't exist.
func (tr *TaskRegistry) TaskUpdate(taskID string, update func(*Task)) error {
	tr.mu.Lock()
	defer tr.mu.Unlock()

	t, ok := tr.tasks[taskID]
	if !ok {
		return fmt.Errorf("task %q not found", taskID)
	}

	update(t)
	return nil
}

// TaskOutput appends a tool output record to the task.
// Also increments the task's findings count and iteration count.
func (tr *TaskRegistry) TaskAddOutput(taskID string, output TaskOutput) error {
	tr.mu.Lock()
	defer tr.mu.Unlock()

	t, ok := tr.tasks[taskID]
	if !ok {
		return fmt.Errorf("task %q not found", taskID)
	}

	t.Output = append(t.Output, output)
	t.Findings += output.Findings
	t.Iterations++
	t.LastTool = output.Tool
	return nil
}

// TaskStop transitions a task to a terminal state with the given reason.
// If the task has a cancel function, it is called to stop the associated context.
// Returns an error if the task doesn't exist or is already terminal.
func (tr *TaskRegistry) TaskStop(taskID string, reason StopReason) error {
	tr.mu.Lock()
	defer tr.mu.Unlock()

	t, ok := tr.tasks[taskID]
	if !ok {
		return fmt.Errorf("task %q not found", taskID)
	}

	if t.IsTerminal() {
		return fmt.Errorf("task %q already in terminal state %q", taskID, t.State)
	}

	t.FinishedAt = time.Now()
	t.StopReason = reason

	switch reason {
	case StopCancelled:
		t.State = TaskCancelled
	case StopError:
		t.State = TaskFailed
	default:
		t.State = TaskComplete
	}

	// Cancel the associated context if set.
	if t.cancel != nil {
		t.cancel()
	}

	return nil
}

// TaskSetCancel sets the cancel function for a task so TaskStop can cancel its context.
func (tr *TaskRegistry) TaskSetCancel(taskID string, cancel func()) error {
	tr.mu.Lock()
	defer tr.mu.Unlock()

	t, ok := tr.tasks[taskID]
	if !ok {
		return fmt.Errorf("task %q not found", taskID)
	}

	t.cancel = cancel
	return nil
}

// Summary returns aggregate statistics across all tasks.
func (tr *TaskRegistry) Summary() TaskRegistrySummary {
	tr.mu.RLock()
	defer tr.mu.RUnlock()

	var s TaskRegistrySummary
	for _, t := range tr.tasks {
		s.Total++
		s.Findings += t.Findings
		switch t.State {
		case TaskPending:
			s.Pending++
		case TaskRunning:
			s.Running++
		case TaskComplete:
			s.Complete++
		case TaskFailed:
			s.Failed++
		case TaskCancelled:
			s.Cancelled++
		}
	}
	return s
}

// ActiveCount returns the number of tasks currently running.
func (tr *TaskRegistry) ActiveCount() int {
	tr.mu.RLock()
	defer tr.mu.RUnlock()

	count := 0
	for _, t := range tr.tasks {
		if t.State == TaskRunning {
			count++
		}
	}
	return count
}

// HasActiveTaskForGap returns true if there's a running task for the given gap type.
func (tr *TaskRegistry) HasActiveTaskForGap(gapType string) bool {
	tr.mu.RLock()
	defer tr.mu.RUnlock()

	for _, t := range tr.tasks {
		if t.GapType == gapType && t.State == TaskRunning {
			return true
		}
	}
	return false
}
