package agent

import (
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
