package agent

import (
	"sync"
	"testing"
)

// --- ActionQueue ---

func TestActionQueue_PushPop(t *testing.T) {
	q := NewActionQueue()

	q.Push(ActionSuggestion{
		Objective: "low priority",
		Priority:  3,
	})
	q.Push(ActionSuggestion{
		Objective: "critical",
		Priority:  1,
	})
	q.Push(ActionSuggestion{
		Objective: "high",
		Priority:  2,
	})

	if q.Len() != 3 {
		t.Fatalf("Len = %d, want 3", q.Len())
	}

	// Pop should return highest priority first.
	a1, ok := q.Pop()
	if !ok || a1.Objective != "critical" {
		t.Errorf("Pop 1: got %q, want %q", a1.Objective, "critical")
	}
	a2, ok := q.Pop()
	if !ok || a2.Objective != "high" {
		t.Errorf("Pop 2: got %q, want %q", a2.Objective, "high")
	}
	a3, ok := q.Pop()
	if !ok || a3.Objective != "low priority" {
		t.Errorf("Pop 3: got %q, want %q", a3.Objective, "low priority")
	}

	_, ok = q.Pop()
	if ok {
		t.Error("Pop from empty queue should return false")
	}
}

func TestActionQueue_Peek(t *testing.T) {
	q := NewActionQueue()

	_, ok := q.Peek()
	if ok {
		t.Error("Peek on empty queue should return false")
	}

	q.Push(ActionSuggestion{Objective: "test", Priority: 2})
	q.Push(ActionSuggestion{Objective: "top", Priority: 1})

	a, ok := q.Peek()
	if !ok || a.Objective != "top" {
		t.Errorf("Peek got %q, want %q", a.Objective, "top")
	}

	// Peek should not remove the item.
	if q.Len() != 2 {
		t.Errorf("Len after Peek = %d, want 2", q.Len())
	}
}

func TestActionQueue_Clear(t *testing.T) {
	q := NewActionQueue()
	q.Push(
		ActionSuggestion{Objective: "a", Priority: 1},
		ActionSuggestion{Objective: "b", Priority: 2},
	)
	q.Clear()
	if q.Len() != 0 {
		t.Errorf("Len after Clear = %d, want 0", q.Len())
	}
}

func TestActionQueue_StablePriority(t *testing.T) {
	q := NewActionQueue()
	q.Push(
		ActionSuggestion{Objective: "first-p2", Priority: 2},
		ActionSuggestion{Objective: "second-p2", Priority: 2},
		ActionSuggestion{Objective: "p1", Priority: 1},
	)

	a, _ := q.Pop()
	if a.Objective != "p1" {
		t.Errorf("first pop = %q, want p1", a.Objective)
	}
	// The two P2 items should both still be in the queue.
	if q.Len() != 2 {
		t.Errorf("remaining = %d, want 2", q.Len())
	}
}

func TestActionQueue_Concurrent(t *testing.T) {
	q := NewActionQueue()
	var wg sync.WaitGroup
	n := 100

	// Concurrent pushes.
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			q.Push(ActionSuggestion{
				Objective: "test",
				Priority:  (i % 3) + 1,
			})
		}(i)
	}

	// Concurrent pops.
	for i := 0; i < n/2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q.Pop()
		}()
	}

	// Concurrent reads.
	for i := 0; i < n/2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q.Len()
			q.Peek()
		}()
	}

	wg.Wait()
	// No panic = pass. Exact count is non-deterministic due to race between push/pop.
}

// ── ActionQueue serialization tests ────────────────────────────────────────

func TestActionQueue_MarshalRestore(t *testing.T) {
	q := NewActionQueue()
	q.Push(
		ActionSuggestion{Objective: "dump git", ToolHint: "git-dumper", Priority: 1, Reason: "exposed .git"},
		ActionSuggestion{Objective: "probe db", Priority: 3, Args: map[string]any{"target": "10.0.0.1", "port": "3306"}},
		ActionSuggestion{Objective: "test auth", Priority: 2},
	)

	data, err := q.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}

	// Restore into fresh queue.
	q2 := NewActionQueue()
	if err := q2.RestoreFrom(data); err != nil {
		t.Fatalf("RestoreFrom: %v", err)
	}

	if q2.Len() != 3 {
		t.Fatalf("Len = %d, want 3", q2.Len())
	}

	// Pop order should be by priority.
	a1, _ := q2.Pop()
	if a1.Objective != "dump git" || a1.ToolHint != "git-dumper" {
		t.Errorf("Pop 1: got %q (hint=%q), want 'dump git' (hint='git-dumper')", a1.Objective, a1.ToolHint)
	}
	a2, _ := q2.Pop()
	if a2.Objective != "test auth" || a2.Priority != 2 {
		t.Errorf("Pop 2: got %q (priority=%d), want 'test auth' (priority=2)", a2.Objective, a2.Priority)
	}
	a3, _ := q2.Pop()
	if a3.Objective != "probe db" {
		t.Errorf("Pop 3: got %q, want 'probe db'", a3.Objective)
	}
	// Verify Args survived serialization.
	if a3.Args["target"] != "10.0.0.1" {
		t.Errorf("Args[target] = %v, want '10.0.0.1'", a3.Args["target"])
	}
}

func TestActionQueue_MarshalEmpty(t *testing.T) {
	q := NewActionQueue()
	data, err := q.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}

	q2 := NewActionQueue()
	if err := q2.RestoreFrom(data); err != nil {
		t.Fatalf("RestoreFrom: %v", err)
	}
	if q2.Len() != 0 {
		t.Errorf("Len = %d, want 0", q2.Len())
	}
}

func TestActionQueue_RestoreCorruptData(t *testing.T) {
	q := NewActionQueue()
	err := q.RestoreFrom([]byte("invalid"))
	if err == nil {
		t.Error("expected error for corrupt data")
	}
}
