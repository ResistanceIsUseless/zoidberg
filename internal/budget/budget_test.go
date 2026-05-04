package budget

import (
	"sync"
	"testing"
	"time"
)

func TestTrackerStatusTransitions(t *testing.T) {
	limit := Limit{
		MaxTokens:    1000,
		MaxUSD:       10.0,
		MaxToolCalls: 100,
		MaxWallClock: 1 * time.Hour,
		WarningFrac:  0.8,
		CriticalFrac: 0.95,
	}

	tr := NewTracker(limit)
	if s := tr.Check(); s != OK {
		t.Fatalf("initial status = %v, want OK", s)
	}

	// Push tokens to warning (800/1000 = 80%).
	tr.RecordTokens(800)
	if s := tr.Check(); s != Warning {
		t.Fatalf("after 800 tokens: status = %v, want Warning", s)
	}

	// Push tokens to critical (950/1000 = 95%).
	tr.RecordTokens(150)
	if s := tr.Check(); s != Critical {
		t.Fatalf("after 950 tokens: status = %v, want Critical", s)
	}

	// Exceed tokens.
	tr.RecordTokens(50)
	if s := tr.Check(); s != Exceeded {
		t.Fatalf("after 1000 tokens: status = %v, want Exceeded", s)
	}
}

func TestTrackerUSDDimension(t *testing.T) {
	tr := NewTracker(Limit{MaxUSD: 5.0, WarningFrac: 0.8, CriticalFrac: 0.95})

	tr.RecordUSD(3.5)
	if s := tr.Check(); s != OK {
		t.Fatalf("after $3.50: status = %v, want OK", s)
	}

	tr.RecordUSD(0.6) // total $4.10 = 82%
	if s := tr.Check(); s != Warning {
		t.Fatalf("after $4.10: status = %v, want Warning", s)
	}

	tr.RecordUSD(0.8) // total $4.90 = 98%
	if s := tr.Check(); s != Critical {
		t.Fatalf("after $4.90: status = %v, want Critical", s)
	}
}

func TestTrackerToolCalls(t *testing.T) {
	tr := NewTracker(Limit{MaxToolCalls: 10, WarningFrac: 0.8, CriticalFrac: 0.95})

	for i := 0; i < 7; i++ {
		tr.RecordToolCall()
	}
	if s := tr.Check(); s != OK {
		t.Fatalf("after 7 calls: status = %v, want OK", s)
	}

	tr.RecordToolCall() // 8/10 = 80%
	if s := tr.Check(); s != Warning {
		t.Fatalf("after 8 calls: status = %v, want Warning", s)
	}
}

func TestTrackerOnStatusChange(t *testing.T) {
	tr := NewTracker(Limit{MaxTokens: 100, WarningFrac: 0.8, CriticalFrac: 0.95})

	var transitions []Status
	tr.OnStatusChange(func(old, new Status) {
		transitions = append(transitions, new)
	})

	tr.RecordTokens(80) // → Warning
	tr.RecordTokens(5)  // still Warning, no transition
	tr.RecordTokens(11) // → Critical (96%)
	tr.RecordTokens(10) // → Exceeded (>100)

	want := []Status{Warning, Critical, Exceeded}
	if len(transitions) != len(want) {
		t.Fatalf("transitions = %v, want %v", transitions, want)
	}
	for i, s := range transitions {
		if s != want[i] {
			t.Errorf("transition[%d] = %v, want %v", i, s, want[i])
		}
	}
}

func TestTrackerConcurrentSafety(t *testing.T) {
	tr := NewTracker(Limit{MaxTokens: 100_000, MaxToolCalls: 100_000, WarningFrac: 0.99, CriticalFrac: 0.999})

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			tr.RecordTokens(10)
		}()
		go func() {
			defer wg.Done()
			tr.RecordToolCall()
		}()
		go func() {
			defer wg.Done()
			_ = tr.Check()
			_ = tr.Remaining()
		}()
	}
	wg.Wait()

	tokens, _, toolCalls, _ := tr.Snapshot()
	if tokens != 1000 {
		t.Errorf("tokens = %d, want 1000", tokens)
	}
	if toolCalls != 100 {
		t.Errorf("toolCalls = %d, want 100", toolCalls)
	}
}

func TestEstimateCost(t *testing.T) {
	cost := EstimateCost("claude-sonnet-4-6", 1_000_000, 0, 0)
	if cost < 2.99 || cost > 3.01 {
		t.Errorf("sonnet input cost = %f, want ~3.0", cost)
	}

	cost = EstimateCost("unknown-model", 1000, 1000, 0)
	if cost != 0 {
		t.Errorf("unknown model cost = %f, want 0", cost)
	}
}

func TestSnapshot(t *testing.T) {
	tr := NewTracker(Limit{MaxTokens: 10000})
	tr.RecordTokens(500)
	tr.RecordUSD(1.23)
	tr.RecordToolCall()
	tr.RecordToolCall()

	tokens, usd, calls, elapsed := tr.Snapshot()
	if tokens != 500 {
		t.Errorf("tokens = %d, want 500", tokens)
	}
	if usd != 1.23 {
		t.Errorf("usd = %f, want 1.23", usd)
	}
	if calls != 2 {
		t.Errorf("calls = %d, want 2", calls)
	}
	if elapsed <= 0 {
		t.Errorf("elapsed = %v, want > 0", elapsed)
	}
}

func TestNoLimitSetIsOK(t *testing.T) {
	tr := NewTracker(Limit{}) // all zeros
	tr.RecordTokens(999_999)
	tr.RecordUSD(999.0)
	if s := tr.Check(); s != OK {
		t.Fatalf("no-limit tracker: status = %v, want OK", s)
	}
}
