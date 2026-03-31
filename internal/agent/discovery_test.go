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
