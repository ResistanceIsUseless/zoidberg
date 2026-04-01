package agent

import (
	"encoding/json"
	"testing"
	"time"
)

func TestNewFailureTracker(t *testing.T) {
	ft := newFailureTracker()
	if ft.maxConsecutive != 3 {
		t.Errorf("maxConsecutive = %d, want 3", ft.maxConsecutive)
	}
	if ft.blacklistTTL != 10*time.Minute {
		t.Errorf("blacklistTTL = %v, want 10m", ft.blacklistTTL)
	}
	if ft.MaxRetries() != 1 {
		t.Errorf("MaxRetries = %d, want 1", ft.MaxRetries())
	}
	if ft.GlobalFailureCount() != 0 {
		t.Errorf("GlobalFailureCount = %d, want 0", ft.GlobalFailureCount())
	}
}

func TestRecordFailure_IncrementsCounts(t *testing.T) {
	ft := newFailureTracker()

	ft.RecordFailure("nmap", "timeout")
	ft.RecordFailure("nmap", "timeout")

	if ft.GlobalFailureCount() != 2 {
		t.Errorf("GlobalFailureCount = %d, want 2", ft.GlobalFailureCount())
	}

	state := ft.failures["nmap"]
	if state.consecutiveFailures != 2 {
		t.Errorf("consecutiveFailures = %d, want 2", state.consecutiveFailures)
	}
	if state.totalFailures != 2 {
		t.Errorf("totalFailures = %d, want 2", state.totalFailures)
	}
	if state.lastError != "timeout" {
		t.Errorf("lastError = %q, want 'timeout'", state.lastError)
	}
}

func TestRecordFailure_BlacklistAfterThreshold(t *testing.T) {
	ft := newFailureTracker()

	// Not blacklisted after 2 failures.
	ft.RecordFailure("nmap", "err1")
	ft.RecordFailure("nmap", "err2")
	if ft.IsBlacklisted("nmap") {
		t.Error("nmap should not be blacklisted after 2 failures")
	}

	// Blacklisted after 3 (maxConsecutive).
	ft.RecordFailure("nmap", "err3")
	if !ft.IsBlacklisted("nmap") {
		t.Error("nmap should be blacklisted after 3 consecutive failures")
	}
}

func TestRecordSuccess_ResetsConsecutive(t *testing.T) {
	ft := newFailureTracker()

	ft.RecordFailure("nmap", "err1")
	ft.RecordFailure("nmap", "err2")
	ft.RecordSuccess("nmap")

	if ft.GlobalFailureCount() != 0 {
		t.Errorf("GlobalFailureCount = %d, want 0 after success", ft.GlobalFailureCount())
	}

	state := ft.failures["nmap"]
	if state.consecutiveFailures != 0 {
		t.Errorf("consecutiveFailures = %d, want 0 after success", state.consecutiveFailures)
	}
	// Total failures should persist.
	if state.totalFailures != 2 {
		t.Errorf("totalFailures = %d, want 2 (preserved)", state.totalFailures)
	}
}

func TestRecordSuccess_ClearsBlacklist(t *testing.T) {
	ft := newFailureTracker()

	ft.RecordFailure("nmap", "err1")
	ft.RecordFailure("nmap", "err2")
	ft.RecordFailure("nmap", "err3")
	if !ft.IsBlacklisted("nmap") {
		t.Fatal("expected blacklisted")
	}

	ft.RecordSuccess("nmap")
	if ft.IsBlacklisted("nmap") {
		t.Error("nmap should not be blacklisted after success")
	}
}

func TestIsBlacklisted_TTLExpiry(t *testing.T) {
	ft := newFailureTracker()
	ft.blacklistTTL = 1 * time.Millisecond // very short TTL for testing

	ft.RecordFailure("nmap", "err1")
	ft.RecordFailure("nmap", "err2")
	ft.RecordFailure("nmap", "err3")
	if !ft.IsBlacklisted("nmap") {
		t.Fatal("expected blacklisted immediately")
	}

	time.Sleep(5 * time.Millisecond)

	// TTL expired.
	if ft.IsBlacklisted("nmap") {
		t.Error("nmap should be unblacklisted after TTL expiry")
	}

	// After TTL expiry, consecutive failures should be maxConsecutive-1
	// so one more failure re-blacklists immediately.
	ft.RecordFailure("nmap", "err4")
	if !ft.IsBlacklisted("nmap") {
		t.Error("nmap should be re-blacklisted after 1 failure post-TTL expiry")
	}
}

func TestIsBlacklisted_UnknownTool(t *testing.T) {
	ft := newFailureTracker()
	if ft.IsBlacklisted("ghost") {
		t.Error("unknown tool should not be blacklisted")
	}
}

func TestFilterBlacklisted(t *testing.T) {
	ft := newFailureTracker()

	ft.RecordFailure("nmap", "err1")
	ft.RecordFailure("nmap", "err2")
	ft.RecordFailure("nmap", "err3")

	tools := []string{"subfinder", "nmap", "httpx"}
	filtered := ft.FilterBlacklisted(tools)

	if len(filtered) != 2 {
		t.Fatalf("filtered = %d, want 2", len(filtered))
	}
	for _, name := range filtered {
		if name == "nmap" {
			t.Error("nmap should have been filtered out")
		}
	}
}

func TestFilterBlacklisted_Empty(t *testing.T) {
	ft := newFailureTracker()
	filtered := ft.FilterBlacklisted(nil)
	if len(filtered) != 0 {
		t.Errorf("expected empty, got %d", len(filtered))
	}
}

func TestGlobalFailureCount_MultipleTools(t *testing.T) {
	ft := newFailureTracker()

	ft.RecordFailure("nmap", "err1")
	ft.RecordFailure("subfinder", "err2")
	ft.RecordFailure("httpx", "err3")

	if ft.GlobalFailureCount() != 3 {
		t.Errorf("GlobalFailureCount = %d, want 3", ft.GlobalFailureCount())
	}

	// Any success resets global counter.
	ft.RecordSuccess("nmap")
	if ft.GlobalFailureCount() != 0 {
		t.Errorf("GlobalFailureCount = %d, want 0 after success", ft.GlobalFailureCount())
	}
}

func TestRecordSuccess_NoopForUnknown(t *testing.T) {
	ft := newFailureTracker()
	ft.RecordSuccess("unknown_tool") // should not panic
	if ft.GlobalFailureCount() != 0 {
		t.Errorf("GlobalFailureCount = %d, want 0", ft.GlobalFailureCount())
	}
}

func TestStatus(t *testing.T) {
	ft := newFailureTracker()

	ft.RecordFailure("nmap", "err1")
	ft.RecordFailure("nmap", "err2")
	ft.RecordFailure("nmap", "err3")

	status := ft.Status()
	blacklisted := status["blacklisted_tools"].([]string)
	if len(blacklisted) != 1 || blacklisted[0] != "nmap" {
		t.Errorf("blacklisted = %v, want [nmap]", blacklisted)
	}
	if status["consecutive_global_failures"].(int) != 3 {
		t.Errorf("global failures = %v, want 3", status["consecutive_global_failures"])
	}
}

// ── Yield tracker tests ────────────────────────────────────────────────────

func TestNewYieldTracker(t *testing.T) {
	yt := newYieldTracker()
	if yt.maxZeroYield != 2 {
		t.Errorf("maxZeroYield = %d, want 2", yt.maxZeroYield)
	}
	if yt.maxLowYield != 3 {
		t.Errorf("maxLowYield = %d, want 3", yt.maxLowYield)
	}
	if yt.lowYieldThreshold != 5 {
		t.Errorf("lowYieldThreshold = %d, want 5", yt.lowYieldThreshold)
	}
}

func TestYieldTracker_ZeroYieldExhaustion(t *testing.T) {
	yt := newYieldTracker()

	// First zero-yield: not exhausted yet.
	yt.RecordZeroYield("nmap", "port")
	if yt.IsExhausted("nmap", "port") {
		t.Error("nmap should not be exhausted after 1 zero-yield")
	}

	// Second zero-yield: exhausted.
	yt.RecordZeroYield("nmap", "port")
	if !yt.IsExhausted("nmap", "port") {
		t.Error("nmap should be exhausted after 2 zero-yield runs")
	}
}

func TestYieldTracker_DiminishingReturns(t *testing.T) {
	yt := newYieldTracker()

	// Simulate subscope pattern: high first run, then declining.
	yt.RecordYield("subscope", "domain", 214) // high yield — resets counter
	if yt.IsExhausted("subscope", "domain") {
		t.Error("subscope should not be exhausted after high-yield run")
	}

	// Three consecutive low-yield runs (below threshold of 5).
	yt.RecordYield("subscope", "domain", 4)
	if yt.IsExhausted("subscope", "domain") {
		t.Error("subscope should not be exhausted after 1 low-yield run")
	}

	yt.RecordYield("subscope", "domain", 3)
	if yt.IsExhausted("subscope", "domain") {
		t.Error("subscope should not be exhausted after 2 low-yield runs")
	}

	yt.RecordYield("subscope", "domain", 1)
	if !yt.IsExhausted("subscope", "domain") {
		t.Error("subscope should be exhausted after 3 consecutive low-yield runs")
	}
}

func TestYieldTracker_HighYieldResetsCounter(t *testing.T) {
	yt := newYieldTracker()

	// Two low-yield runs.
	yt.RecordYield("subscope", "domain", 3)
	yt.RecordYield("subscope", "domain", 2)

	// Then a high yield — should reset the counter.
	yt.RecordYield("subscope", "domain", 50)
	if yt.IsExhausted("subscope", "domain") {
		t.Error("subscope should not be exhausted after high-yield run")
	}

	// Need 3 more consecutive low-yield runs to exhaust again.
	yt.RecordYield("subscope", "domain", 1)
	yt.RecordYield("subscope", "domain", 2)
	if yt.IsExhausted("subscope", "domain") {
		t.Error("subscope should not be exhausted after 2 low-yield runs")
	}

	yt.RecordYield("subscope", "domain", 1)
	if !yt.IsExhausted("subscope", "domain") {
		t.Error("subscope should be exhausted after 3 low-yield runs")
	}
}

func TestYieldTracker_HighYieldUnExhausts(t *testing.T) {
	yt := newYieldTracker()

	// Exhaust via low yields.
	yt.RecordYield("subscope", "domain", 2)
	yt.RecordYield("subscope", "domain", 1)
	yt.RecordYield("subscope", "domain", 3)
	if !yt.IsExhausted("subscope", "domain") {
		t.Fatal("expected exhausted after 3 low-yield runs")
	}

	// High yield should un-exhaust.
	yt.RecordYield("subscope", "domain", 20)
	if yt.IsExhausted("subscope", "domain") {
		t.Error("subscope should be un-exhausted after high-yield run")
	}
}

func TestYieldTracker_FilterExhausted(t *testing.T) {
	yt := newYieldTracker()

	yt.RecordZeroYield("nmap", "port")
	yt.RecordZeroYield("nmap", "port")

	tools := []string{"subfinder", "nmap", "httpx"}
	filtered := yt.FilterExhausted(tools, "port")

	if len(filtered) != 2 {
		t.Fatalf("filtered = %d, want 2", len(filtered))
	}
	for _, name := range filtered {
		if name == "nmap" {
			t.Error("nmap should have been filtered out")
		}
	}
}

func TestYieldTracker_AllExhausted(t *testing.T) {
	yt := newYieldTracker()

	yt.RecordZeroYield("nmap", "port")
	yt.RecordZeroYield("nmap", "port")
	yt.RecordZeroYield("masscan", "port")
	yt.RecordZeroYield("masscan", "port")

	if !yt.AllExhausted([]string{"nmap", "masscan"}, "port") {
		t.Error("all tools should be exhausted")
	}
	if yt.AllExhausted([]string{"nmap", "httpx"}, "port") {
		t.Error("not all tools should be exhausted (httpx is fresh)")
	}
}

func TestYieldTracker_SeparateGapTypes(t *testing.T) {
	yt := newYieldTracker()

	// Exhaust nmap for port gap.
	yt.RecordZeroYield("nmap", "port")
	yt.RecordZeroYield("nmap", "port")

	if !yt.IsExhausted("nmap", "port") {
		t.Error("nmap should be exhausted for port gap")
	}
	if yt.IsExhausted("nmap", "domain") {
		t.Error("nmap should NOT be exhausted for domain gap")
	}
}

func TestYieldTracker_YieldSummary(t *testing.T) {
	yt := newYieldTracker()

	yt.RecordYield("subscope", "domain", 100)
	yt.RecordYield("subscope", "domain", 8)
	yt.RecordYield("subscope", "domain", 4)

	summary := yt.YieldSummary()
	if summary == "" {
		t.Error("expected non-empty yield summary")
	}
	if !contains(summary, "subscope:domain") {
		t.Errorf("summary should contain tool:gap key, got: %s", summary)
	}
}

func TestClassifyTrend(t *testing.T) {
	tests := []struct {
		name    string
		history []int
		want    string
	}{
		{"declining", []int{200, 100, 8, 4}, "declining"},
		{"stable", []int{10, 12, 11, 10}, "stable"},
		{"growing", []int{1, 2, 10, 20}, "growing"},
		{"single", []int{5}, "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyTrend(tt.history)
			if got != tt.want {
				t.Errorf("classifyTrend(%v) = %q, want %q", tt.history, got, tt.want)
			}
		})
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsHelper(s, substr))
}

func containsHelper(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// ── Serialization tests ────────────────────────────────────────────────────

func TestFailureTracker_MarshalRestore(t *testing.T) {
	ft := newFailureTracker()
	ft.RecordFailure("nmap", "timeout")
	ft.RecordFailure("nmap", "timeout")
	ft.RecordFailure("nmap", "timeout") // blacklisted
	ft.RecordFailure("subfinder", "dns error")

	data, err := ft.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}

	// Verify JSON is valid.
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	// Restore into fresh tracker.
	ft2 := newFailureTracker()
	if err := ft2.RestoreFrom(data); err != nil {
		t.Fatalf("RestoreFrom: %v", err)
	}

	// Verify state.
	if ft2.GlobalFailureCount() != 4 {
		t.Errorf("GlobalFailureCount = %d, want 4", ft2.GlobalFailureCount())
	}
	if !ft2.IsBlacklisted("nmap") {
		t.Error("nmap should be blacklisted after restore")
	}
	if ft2.IsBlacklisted("subfinder") {
		t.Error("subfinder should not be blacklisted (only 1 failure)")
	}
	if ft2.failures["nmap"].totalFailures != 3 {
		t.Errorf("nmap totalFailures = %d, want 3", ft2.failures["nmap"].totalFailures)
	}
	if ft2.failures["subfinder"].lastError != "dns error" {
		t.Errorf("subfinder lastError = %q, want 'dns error'", ft2.failures["subfinder"].lastError)
	}
}

func TestFailureTracker_RestoreCorruptData(t *testing.T) {
	ft := newFailureTracker()
	err := ft.RestoreFrom([]byte("not json"))
	if err == nil {
		t.Error("expected error for corrupt data")
	}
}

func TestYieldTracker_MarshalRestore(t *testing.T) {
	yt := newYieldTracker()

	// Build up some yield history and exhaustion.
	yt.RecordYield("subscope", "domain", 200)
	yt.RecordYield("subscope", "domain", 8)
	yt.RecordYield("subscope", "domain", 4)
	yt.RecordZeroYield("nmap", "port")
	yt.RecordZeroYield("nmap", "port") // exhausted

	data, err := yt.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}

	// Restore into fresh tracker.
	yt2 := newYieldTracker()
	if err := yt2.RestoreFrom(data); err != nil {
		t.Fatalf("RestoreFrom: %v", err)
	}

	// Verify exhaustion state.
	if !yt2.IsExhausted("nmap", "port") {
		t.Error("nmap should be exhausted for port gap after restore")
	}
	if yt2.IsExhausted("subscope", "domain") {
		t.Error("subscope should not be exhausted after restore")
	}

	// Verify yield history is preserved.
	summary := yt2.YieldSummary()
	if summary == "" {
		t.Error("expected non-empty yield summary after restore")
	}
	if !contains(summary, "subscope:domain") {
		t.Errorf("summary should contain subscope:domain, got: %s", summary)
	}
}

func TestYieldTracker_RestoreCorruptData(t *testing.T) {
	yt := newYieldTracker()
	err := yt.RestoreFrom([]byte("{bad"))
	if err == nil {
		t.Error("expected error for corrupt data")
	}
}

func TestYieldTracker_RestoreNilMaps(t *testing.T) {
	// Restore from a valid but empty state — should not panic.
	yt := newYieldTracker()
	data := []byte(`{"low_yield_counts":null,"yield_history":null,"exhausted_tools":null,"serialized_at":"2025-01-01T00:00:00Z"}`)
	if err := yt.RestoreFrom(data); err != nil {
		t.Fatalf("RestoreFrom: %v", err)
	}
	// Should still work with default empty maps.
	if yt.IsExhausted("anything", "any") {
		t.Error("nothing should be exhausted after restoring nil state")
	}
}
