package agent

import (
	"sync"
	"testing"
	"time"
)

// --- TaskRegistry CRUD ---

func TestTaskCreate(t *testing.T) {
	tr := NewTaskRegistry()

	id := tr.TaskCreate("port_scan")
	if id == "" {
		t.Fatal("TaskCreate returned empty ID")
	}

	task, err := tr.TaskGet(id)
	if err != nil {
		t.Fatalf("TaskGet(%q): %v", id, err)
	}

	if task.GapType != "port_scan" {
		t.Errorf("GapType = %q, want %q", task.GapType, "port_scan")
	}
	if task.State != TaskPending {
		t.Errorf("State = %q, want %q", task.State, TaskPending)
	}
	if task.CreatedAt.IsZero() {
		t.Error("CreatedAt is zero")
	}
}

func TestTaskCreate_SequentialIDs(t *testing.T) {
	tr := NewTaskRegistry()

	id1 := tr.TaskCreate("a")
	id2 := tr.TaskCreate("b")
	id3 := tr.TaskCreate("c")

	if id1 == id2 || id2 == id3 || id1 == id3 {
		t.Errorf("IDs should be unique: %q, %q, %q", id1, id2, id3)
	}
}

func TestTaskGet_NotFound(t *testing.T) {
	tr := NewTaskRegistry()

	_, err := tr.TaskGet("nonexistent")
	if err == nil {
		t.Error("TaskGet should return error for nonexistent ID")
	}
}

func TestTaskGet_ReturnsCopy(t *testing.T) {
	tr := NewTaskRegistry()
	id := tr.TaskCreate("test")

	task1, _ := tr.TaskGet(id)
	task1.GapType = "mutated"

	task2, _ := tr.TaskGet(id)
	if task2.GapType == "mutated" {
		t.Error("TaskGet should return a copy, not a reference to the original")
	}
}

func TestTaskList_NoFilter(t *testing.T) {
	tr := NewTaskRegistry()
	tr.TaskCreate("a")
	tr.TaskCreate("b")
	tr.TaskCreate("c")

	all := tr.TaskList()
	if len(all) != 3 {
		t.Errorf("TaskList() returned %d tasks, want 3", len(all))
	}
}

func TestTaskList_WithFilter(t *testing.T) {
	tr := NewTaskRegistry()
	id1 := tr.TaskCreate("a")
	tr.TaskCreate("b")

	tr.TaskUpdate(id1, func(t *Task) {
		t.State = TaskRunning
	})

	running := tr.TaskList(TaskRunning)
	if len(running) != 1 {
		t.Errorf("TaskList(TaskRunning) returned %d tasks, want 1", len(running))
	}
	if running[0].GapType != "a" {
		t.Errorf("Running task gap = %q, want %q", running[0].GapType, "a")
	}

	pending := tr.TaskList(TaskPending)
	if len(pending) != 1 {
		t.Errorf("TaskList(TaskPending) returned %d tasks, want 1", len(pending))
	}
}

func TestTaskList_SortedByCreation(t *testing.T) {
	tr := NewTaskRegistry()
	tr.TaskCreate("first")
	time.Sleep(time.Millisecond)
	tr.TaskCreate("second")
	time.Sleep(time.Millisecond)
	tr.TaskCreate("third")

	all := tr.TaskList()
	if len(all) != 3 {
		t.Fatalf("expected 3, got %d", len(all))
	}
	if all[0].GapType != "first" || all[1].GapType != "second" || all[2].GapType != "third" {
		t.Errorf("tasks not sorted by creation: %v, %v, %v",
			all[0].GapType, all[1].GapType, all[2].GapType)
	}
}

func TestTaskUpdate(t *testing.T) {
	tr := NewTaskRegistry()
	id := tr.TaskCreate("test")

	err := tr.TaskUpdate(id, func(t *Task) {
		t.State = TaskRunning
		t.AgentID = "sa-1-test"
		t.StartedAt = time.Now()
	})
	if err != nil {
		t.Fatalf("TaskUpdate: %v", err)
	}

	task, _ := tr.TaskGet(id)
	if task.State != TaskRunning {
		t.Errorf("State = %q, want %q", task.State, TaskRunning)
	}
	if task.AgentID != "sa-1-test" {
		t.Errorf("AgentID = %q, want %q", task.AgentID, "sa-1-test")
	}
}

func TestTaskUpdate_NotFound(t *testing.T) {
	tr := NewTaskRegistry()
	err := tr.TaskUpdate("nope", func(t *Task) {})
	if err == nil {
		t.Error("TaskUpdate should fail for nonexistent ID")
	}
}

func TestTaskAddOutput(t *testing.T) {
	tr := NewTaskRegistry()
	id := tr.TaskCreate("test")

	err := tr.TaskAddOutput(id, TaskOutput{Tool: "nmap", Findings: 5})
	if err != nil {
		t.Fatalf("TaskAddOutput: %v", err)
	}
	err = tr.TaskAddOutput(id, TaskOutput{Tool: "nuclei", Findings: 3})
	if err != nil {
		t.Fatalf("TaskAddOutput: %v", err)
	}

	task, _ := tr.TaskGet(id)
	if task.Findings != 8 {
		t.Errorf("Findings = %d, want 8", task.Findings)
	}
	if task.Iterations != 2 {
		t.Errorf("Iterations = %d, want 2", task.Iterations)
	}
	if task.LastTool != "nuclei" {
		t.Errorf("LastTool = %q, want %q", task.LastTool, "nuclei")
	}
	if len(task.Output) != 2 {
		t.Errorf("Output count = %d, want 2", len(task.Output))
	}
}

func TestTaskStop(t *testing.T) {
	tests := []struct {
		reason StopReason
		want   TaskState
	}{
		{StopCompleted, TaskComplete},
		{StopBudget, TaskComplete},
		{StopMaxTurns, TaskComplete},
		{StopGapClosed, TaskComplete},
		{StopToolsExhaust, TaskComplete},
		{StopStagnation, TaskComplete},
		{StopCancelled, TaskCancelled},
		{StopError, TaskFailed},
	}

	for _, tt := range tests {
		t.Run(string(tt.reason), func(t *testing.T) {
			tr := NewTaskRegistry()
			id := tr.TaskCreate("test")
			tr.TaskUpdate(id, func(t *Task) {
				t.State = TaskRunning
			})

			err := tr.TaskStop(id, tt.reason)
			if err != nil {
				t.Fatalf("TaskStop(%v): %v", tt.reason, err)
			}

			task, _ := tr.TaskGet(id)
			if task.State != tt.want {
				t.Errorf("State = %q, want %q", task.State, tt.want)
			}
			if task.StopReason != tt.reason {
				t.Errorf("StopReason = %q, want %q", task.StopReason, tt.reason)
			}
			if task.FinishedAt.IsZero() {
				t.Error("FinishedAt should be set")
			}
		})
	}
}

func TestTaskStop_CallsCancel(t *testing.T) {
	tr := NewTaskRegistry()
	id := tr.TaskCreate("test")
	tr.TaskUpdate(id, func(t *Task) {
		t.State = TaskRunning
	})

	cancelled := false
	tr.TaskSetCancel(id, func() { cancelled = true })

	tr.TaskStop(id, StopBudget)

	if !cancelled {
		t.Error("TaskStop should call the cancel function")
	}
}

func TestTaskStop_AlreadyTerminal(t *testing.T) {
	tr := NewTaskRegistry()
	id := tr.TaskCreate("test")
	tr.TaskUpdate(id, func(t *Task) {
		t.State = TaskRunning
	})
	tr.TaskStop(id, StopCompleted)

	err := tr.TaskStop(id, StopCancelled)
	if err == nil {
		t.Error("TaskStop on terminal task should return error")
	}
}

func TestIsTerminal(t *testing.T) {
	tests := []struct {
		state    TaskState
		terminal bool
	}{
		{TaskPending, false},
		{TaskRunning, false},
		{TaskComplete, true},
		{TaskFailed, true},
		{TaskCancelled, true},
	}

	for _, tt := range tests {
		task := &Task{State: tt.state}
		if got := task.IsTerminal(); got != tt.terminal {
			t.Errorf("IsTerminal(%q) = %v, want %v", tt.state, got, tt.terminal)
		}
	}
}

func TestSummary(t *testing.T) {
	tr := NewTaskRegistry()
	id1 := tr.TaskCreate("a")
	id2 := tr.TaskCreate("b")
	id3 := tr.TaskCreate("c")
	id4 := tr.TaskCreate("d")

	tr.TaskUpdate(id1, func(t *Task) { t.State = TaskRunning })
	tr.TaskUpdate(id2, func(t *Task) { t.State = TaskRunning })
	tr.TaskStop(id3, StopError)
	// id4 stays pending

	tr.TaskAddOutput(id1, TaskOutput{Findings: 10})
	tr.TaskAddOutput(id2, TaskOutput{Findings: 5})

	_ = id4 // suppress unused warning

	s := tr.Summary()
	if s.Total != 4 {
		t.Errorf("Total = %d, want 4", s.Total)
	}
	if s.Running != 2 {
		t.Errorf("Running = %d, want 2", s.Running)
	}
	if s.Failed != 1 {
		t.Errorf("Failed = %d, want 1", s.Failed)
	}
	if s.Pending != 1 {
		t.Errorf("Pending = %d, want 1", s.Pending)
	}
	if s.Findings != 15 {
		t.Errorf("Findings = %d, want 15", s.Findings)
	}
}

func TestActiveCount(t *testing.T) {
	tr := NewTaskRegistry()
	id1 := tr.TaskCreate("a")
	id2 := tr.TaskCreate("b")
	tr.TaskCreate("c") // stays pending

	tr.TaskUpdate(id1, func(t *Task) { t.State = TaskRunning })
	tr.TaskUpdate(id2, func(t *Task) { t.State = TaskRunning })

	if got := tr.ActiveCount(); got != 2 {
		t.Errorf("ActiveCount = %d, want 2", got)
	}

	tr.TaskStop(id1, StopCompleted)
	if got := tr.ActiveCount(); got != 1 {
		t.Errorf("ActiveCount after stop = %d, want 1", got)
	}
}

func TestHasActiveTaskForGap(t *testing.T) {
	tr := NewTaskRegistry()
	id := tr.TaskCreate("source_exposure")
	tr.TaskUpdate(id, func(t *Task) {
		t.State = TaskRunning
	})

	if !tr.HasActiveTaskForGap("source_exposure") {
		t.Error("should find active task for source_exposure")
	}
	if tr.HasActiveTaskForGap("db_exposed") {
		t.Error("should not find active task for db_exposed")
	}

	tr.TaskStop(id, StopCompleted)
	if tr.HasActiveTaskForGap("source_exposure") {
		t.Error("should not find active task after completion")
	}
}

// --- Concurrency ---

func TestTaskRegistry_Concurrent(t *testing.T) {
	tr := NewTaskRegistry()
	var wg sync.WaitGroup
	n := 50

	// Concurrent creates.
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr.TaskCreate("concurrent")
		}()
	}

	// Concurrent reads while creating.
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr.TaskList()
			tr.ActiveCount()
			tr.Summary()
		}()
	}

	wg.Wait()

	all := tr.TaskList()
	if len(all) != n {
		t.Errorf("expected %d tasks, got %d", n, len(all))
	}
}
