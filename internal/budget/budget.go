// Package budget tracks resource consumption across four dimensions:
// tokens, USD cost, tool calls, and wall-clock time. Thread-safe.
package budget

import (
	"fmt"
	"sync"
	"time"
)

// Status represents the budget health.
type Status int

const (
	OK       Status = iota // Under warning threshold.
	Warning                // Crossed warning threshold.
	Critical               // Crossed critical threshold.
	Exceeded               // Hard limit reached — must stop.
)

func (s Status) String() string {
	switch s {
	case OK:
		return "ok"
	case Warning:
		return "warning"
	case Critical:
		return "critical"
	case Exceeded:
		return "exceeded"
	default:
		return "unknown"
	}
}

// Limit defines hard caps and threshold fractions.
type Limit struct {
	MaxTokens    int           `yaml:"max_tokens"`
	MaxUSD       float64       `yaml:"max_usd"`
	MaxToolCalls int           `yaml:"max_tool_calls"`
	MaxWallClock time.Duration `yaml:"max_wall_clock"`

	// Threshold fractions (0.0–1.0). Applied to each dimension.
	WarningFrac  float64 `yaml:"warning_frac"`
	CriticalFrac float64 `yaml:"critical_frac"`
}

// DefaultLimit returns sensible defaults for a supervised session.
func DefaultLimit() Limit {
	return Limit{
		MaxTokens:    500_000,
		MaxUSD:       5.0,
		MaxToolCalls: 200,
		MaxWallClock: 30 * time.Minute,
		WarningFrac:  0.8,
		CriticalFrac: 0.95,
	}
}

// Tracker is a goroutine-safe budget tracker.
type Tracker struct {
	mu    sync.RWMutex
	limit Limit
	start time.Time

	tokens    int
	usd       float64
	toolCalls int

	lastStatus Status
	onChange   func(old, new Status)
}

// NewTracker creates a tracker with the given limits.
func NewTracker(limit Limit) *Tracker {
	if limit.WarningFrac == 0 {
		limit.WarningFrac = 0.8
	}
	if limit.CriticalFrac == 0 {
		limit.CriticalFrac = 0.95
	}
	return &Tracker{
		limit: limit,
		start: time.Now(),
	}
}

// OnStatusChange registers a callback fired when status transitions.
func (t *Tracker) OnStatusChange(fn func(old, new Status)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.onChange = fn
}

// RecordTokens adds token consumption.
func (t *Tracker) RecordTokens(n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tokens += n
	t.checkTransition()
}

// RecordUSD adds dollar cost.
func (t *Tracker) RecordUSD(amount float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.usd += amount
	t.checkTransition()
}

// RecordToolCall increments the tool call counter.
func (t *Tracker) RecordToolCall() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.toolCalls++
	t.checkTransition()
}

// Check returns the current budget status across all dimensions.
func (t *Tracker) Check() Status {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.status()
}

// Remaining returns human-readable remaining budget per dimension.
func (t *Tracker) Remaining() map[string]string {
	t.mu.RLock()
	defer t.mu.RUnlock()

	r := make(map[string]string)
	if t.limit.MaxTokens > 0 {
		rem := t.limit.MaxTokens - t.tokens
		r["tokens"] = fmt.Sprintf("%d / %d", rem, t.limit.MaxTokens)
	}
	if t.limit.MaxUSD > 0 {
		rem := t.limit.MaxUSD - t.usd
		r["usd"] = fmt.Sprintf("$%.4f / $%.2f", rem, t.limit.MaxUSD)
	}
	if t.limit.MaxToolCalls > 0 {
		rem := t.limit.MaxToolCalls - t.toolCalls
		r["tool_calls"] = fmt.Sprintf("%d / %d", rem, t.limit.MaxToolCalls)
	}
	if t.limit.MaxWallClock > 0 {
		elapsed := time.Since(t.start)
		rem := t.limit.MaxWallClock - elapsed
		r["wall_clock"] = fmt.Sprintf("%s / %s", rem.Round(time.Second), t.limit.MaxWallClock)
	}
	return r
}

// Snapshot returns current consumption values.
func (t *Tracker) Snapshot() (tokens int, usd float64, toolCalls int, elapsed time.Duration) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.tokens, t.usd, t.toolCalls, time.Since(t.start)
}

// status computes the worst status across all dimensions. Must hold at least RLock.
func (t *Tracker) status() Status {
	worst := OK
	worst = maxStatus(worst, t.dimStatus(float64(t.tokens), float64(t.limit.MaxTokens)))
	worst = maxStatus(worst, t.dimStatus(t.usd, t.limit.MaxUSD))
	worst = maxStatus(worst, t.dimStatus(float64(t.toolCalls), float64(t.limit.MaxToolCalls)))
	if t.limit.MaxWallClock > 0 {
		elapsed := time.Since(t.start)
		worst = maxStatus(worst, t.dimStatus(float64(elapsed), float64(t.limit.MaxWallClock)))
	}
	return worst
}

// dimStatus checks one dimension against thresholds.
func (t *Tracker) dimStatus(current, max float64) Status {
	if max <= 0 {
		return OK // no limit set
	}
	frac := current / max
	if frac >= 1.0 {
		return Exceeded
	}
	if frac >= t.limit.CriticalFrac {
		return Critical
	}
	if frac >= t.limit.WarningFrac {
		return Warning
	}
	return OK
}

// checkTransition fires the callback if status changed. Must hold write lock.
func (t *Tracker) checkTransition() {
	cur := t.status()
	if cur != t.lastStatus {
		old := t.lastStatus
		t.lastStatus = cur
		if t.onChange != nil {
			t.onChange(old, cur)
		}
	}
}

func maxStatus(a, b Status) Status {
	if b > a {
		return b
	}
	return a
}
