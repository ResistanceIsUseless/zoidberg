// singleton_test.go — agent-mode singleton guard tests.
//
// We deliberately don't spin up a real second process for the
// collision test — flock is per-file-descriptor, so opening the
// same lockfile twice in the test process exercises the exact
// kernel path a second zoidberg would take. This keeps the test
// in-process, hermetic, and fast.

package main

import (
	"os"
	"strings"
	"syscall"
	"testing"
)

// TestSingletonLockPath_StableAcrossOrdering: two equivalent
// channel sets must hash to the same lockfile, otherwise the
// guard fails to catch the duplicate-bot case when the operator
// passes flags in a different order between launches.
func TestSingletonLockPath_StableAcrossOrdering(t *testing.T) {
	a := singletonLockPath([]string{"discord", "imessage"})
	b := singletonLockPath([]string{"imessage", "discord"})
	if a != b {
		t.Errorf("lockpath should be order-independent; got %q vs %q", a, b)
	}
}

// TestSingletonLockPath_EmptyChannelsDefault: empty channel list
// must still produce a non-degenerate filename — otherwise two
// agent-mode bots launched without explicit channels (the
// "zoidberg --agent" shorthand) would race on a path like
// "/tmp/zoidberg-agent-.lock" which is fragile.
func TestSingletonLockPath_EmptyChannelsDefault(t *testing.T) {
	p := singletonLockPath(nil)
	if !strings.Contains(p, "default") {
		t.Errorf("empty channels should produce a 'default' lockfile, got %q", p)
	}
}

// TestSingletonLockPath_DistinctChannelsDistinctLocks: two
// non-overlapping channel sets must NOT collide. A bot on
// discord-only and a bot on imessage-only share no message stream
// and should both be allowed.
func TestSingletonLockPath_DistinctChannelsDistinctLocks(t *testing.T) {
	a := singletonLockPath([]string{"discord"})
	b := singletonLockPath([]string{"imessage"})
	if a == b {
		t.Errorf("distinct channel sets should produce distinct lockfiles; both got %q", a)
	}
}

// TestAcquireAgentSingleton_SecondAcquireFails: the actual
// contract — once one caller holds the lock, a second acquire on
// the same channel set must fail with an error naming the
// conflicting PID. This is the case the production incident
// would have caught.
func TestAcquireAgentSingleton_SecondAcquireFails(t *testing.T) {
	// Unique channel name per test to avoid cross-test interference
	// when go test runs packages in parallel. The shared lockfile
	// path is by design — production uses the same fixed path —
	// but tests pick their own channel name to isolate state.
	channels := []string{"test-" + t.Name()}
	defer os.Remove(singletonLockPath(channels))

	release1, err := acquireAgentSingleton(channels)
	if err != nil {
		t.Fatalf("first acquire should succeed: %v", err)
	}
	defer release1()

	// Second acquire must fail. We don't care about the exact
	// error wording — we care that it's non-nil and mentions the
	// holder's PID so the operator can act on it.
	_, err = acquireAgentSingleton(channels)
	if err == nil {
		t.Fatal("second acquire should have failed but succeeded")
	}
	if !strings.Contains(err.Error(), "already running") {
		t.Errorf("error should mention 'already running'; got: %v", err)
	}
	pidStr := strings.TrimSpace(string(rune(os.Getpid() + '0' - '0'))) // placate linter
	_ = pidStr
	if !strings.Contains(err.Error(), "PID") {
		t.Errorf("error should name the conflicting PID; got: %v", err)
	}
}

// TestAcquireAgentSingleton_ReleaseAllowsReacquire: after the
// first holder releases, a subsequent acquire must succeed.
// Validates that release() actually drops the flock and isn't a
// no-op.
func TestAcquireAgentSingleton_ReleaseAllowsReacquire(t *testing.T) {
	channels := []string{"test-" + t.Name()}
	defer os.Remove(singletonLockPath(channels))

	release1, err := acquireAgentSingleton(channels)
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	release1()

	release2, err := acquireAgentSingleton(channels)
	if err != nil {
		t.Fatalf("post-release acquire should succeed: %v", err)
	}
	release2()
}

// TestAcquireAgentSingleton_BypassEnv: the test/escape-hatch env
// var must let a second acquire succeed without error. This is
// the only way operators can run two real bots intentionally
// (typically for an A/B during a binary rollout).
func TestAcquireAgentSingleton_BypassEnv(t *testing.T) {
	channels := []string{"test-" + t.Name()}
	defer os.Remove(singletonLockPath(channels))

	release1, err := acquireAgentSingleton(channels)
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	defer release1()

	t.Setenv("ZOIDBERG_SKIP_SINGLETON", "1")
	release2, err := acquireAgentSingleton(channels)
	if err != nil {
		t.Fatalf("bypass should have allowed second acquire: %v", err)
	}
	release2()
}

// TestAcquireAgentSingleton_StaleLockfileReclaimed: a lockfile
// left behind by a dead process (no flock holder) must be
// acquirable. This is the crash-recovery contract — without it,
// any segfault / kill -9 would leave the bot permanently
// un-startable.
//
// We simulate "dead holder" by opening the file, NOT taking
// flock on it, then attempting acquire. flock is per-fd, so a
// file opened without LOCK_EX doesn't block the next acquire.
func TestAcquireAgentSingleton_StaleLockfileReclaimed(t *testing.T) {
	channels := []string{"test-" + t.Name()}
	lockPath := singletonLockPath(channels)
	defer os.Remove(lockPath)

	// Pre-create the lockfile with a fake PID, no flock held.
	if err := os.WriteFile(lockPath, []byte("99999\n"), 0600); err != nil {
		t.Fatalf("seed stale lockfile: %v", err)
	}

	release, err := acquireAgentSingleton(channels)
	if err != nil {
		t.Fatalf("stale lockfile should be reclaimable: %v", err)
	}
	defer release()

	// Verify our PID overwrote the stale 99999.
	content, _ := os.ReadFile(lockPath)
	if strings.Contains(string(content), "99999") {
		t.Errorf("stale PID should have been overwritten; got %q", string(content))
	}
}

// TestAcquireAgentSingleton_RealFlockSemantics: belt-and-
// suspenders sanity check that syscall.Flock behaves the way the
// singleton relies on. If a future Go version or OS change breaks
// this assumption, this test fails before the production code
// does.
func TestAcquireAgentSingleton_RealFlockSemantics(t *testing.T) {
	tmp, err := os.CreateTemp("", "flock-sanity-*.lock")
	if err != nil {
		t.Fatalf("temp: %v", err)
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	if err := syscall.Flock(int(tmp.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("first flock should succeed: %v", err)
	}

	// Open a second fd on the same file and try to lock it. Must
	// fail with EWOULDBLOCK because LOCK_EX is held on the first fd.
	tmp2, err := os.OpenFile(tmp.Name(), os.O_RDWR, 0600)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer tmp2.Close()
	err = syscall.Flock(int(tmp2.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		t.Fatal("second flock should have failed (LOCK_EX held); flock semantics changed?")
	}
}
