// singleton.go — agent-mode singleton guard.
//
// Why this exists: agent-mode bots connect to Discord (or any push
// channel) and consume every message in the configured channels.
// When two zoidberg processes are running with the same --channel
// set, each one independently picks up the same user command and
// fires a duplicate scan. Symptoms include:
//
//   - "Starting <mode> scan on …" posted twice in chat
//   - Two tier-1 plan events with different chain counts (when the
//     two processes are different binary versions)
//   - Doubled Neo4j write pressure (parsers hammering the same
//     UpsertFinding rows from two distinct sessions)
//   - The /tmp/zoidberg-discord.pid file pointing at only one of
//     the processes, hiding the second from any pid-based ops
//
// The failure is silent: nothing in the bot itself notices the
// duplicate because Discord's gateway has no concept of "this
// connection is also subscribed elsewhere". Operators only catch
// it when they spot the chat duplication, which we did on
// 2026-06-04 after a stale 6-day-old bot kept running through
// three rebuild cycles. This file makes the same mistake fail
// loudly at startup.
//
// Mechanism: advisory file lock via syscall.Flock (LOCK_EX |
// LOCK_NB) on a lockfile keyed by the channel set. flock is
// auto-released by the kernel when the holding process exits or
// crashes, so a stale lockfile from a previous unclean shutdown
// never blocks startup — unlike a naive "if pidfile exists, bail"
// scheme. The lockfile content is the PID of the current holder,
// updated atomically on acquire, so when the lock IS held the new
// process can name the conflicting PID in its error message
// instead of just saying "something else has it".
//
// Scope: per-channel-set. Two bots running --channel discord and
// --channel imessage respectively share no message stream and
// should both be allowed; the lockfile name encodes the sorted
// channel set so they get distinct locks. Two bots both running
// --channel discord (the actual incident) collide on the same
// lockfile and the second one fails to acquire.
//
// Bypass: ZOIDBERG_SKIP_SINGLETON=1. Intended for testing only —
// two real agent processes on the same channel set will duplicate
// every message they receive.

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// acquireAgentSingleton takes an exclusive advisory lock on a
// lockfile keyed to the supplied channel set. Returns a release
// function that closes the file (and thereby releases the lock)
// on shutdown.
//
// channels may be empty — that case still acquires a lock (with
// key "default") so two agent-mode processes with no explicit
// channels don't both run. Callers that want to skip the check
// entirely should test for ZOIDBERG_SKIP_SINGLETON before calling.
//
// The returned error, when non-nil, is fully self-describing:
// includes the lockfile path, the conflicting PID (read from the
// lockfile contents, may be stale if the holder crashed mid-write),
// and the conflicting process's command line if `ps` can resolve
// it. Callers should print it and exit non-zero — there's no
// reasonable recovery.
func acquireAgentSingleton(channels []string) (release func(), err error) {
	if os.Getenv("ZOIDBERG_SKIP_SINGLETON") != "" {
		// Testing escape hatch. Logged at the call site so operators
		// can tell from startup output that the guard was bypassed.
		return func() {}, nil
	}

	lockPath := singletonLockPath(channels)

	// O_CREATE | O_RDWR — we read the PID of the holder when the
	// lock is contended, and write our own PID after acquire.
	// 0600 because the file contains a PID, not a secret, but
	// world-readable serves no purpose either.
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("singleton: open lockfile %s: %w", lockPath, err)
	}

	// LOCK_NB makes the syscall non-blocking — we want to fail
	// fast with a descriptive error, not hang silently waiting
	// for the other bot to die. LOCK_EX ensures only one holder
	// at a time (no reader/writer split needed — every agent is
	// both).
	if lerr := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); lerr != nil {
		// Read the existing PID so the error names the conflict.
		// Stale data is fine — we surface it caveated, the operator
		// can verify with `ps`.
		holderPID, holderCmd := readLockHolder(f)
		f.Close()
		msg := fmt.Sprintf("another zoidberg agent is already running (lockfile: %s)", lockPath)
		if holderPID > 0 {
			msg += fmt.Sprintf("\n  conflicting PID: %d", holderPID)
			if holderCmd != "" {
				msg += fmt.Sprintf("\n  command: %s", holderCmd)
			}
			msg += fmt.Sprintf("\n  kill it with: kill %d", holderPID)
		}
		msg += "\n  bypass (testing only): ZOIDBERG_SKIP_SINGLETON=1"
		return nil, fmt.Errorf("%s", msg)
	}

	// Lock acquired. Overwrite the file with our PID so the next
	// would-be holder can name us in its error. Truncate first
	// because the previous holder may have written a longer PID
	// (5 digits vs 4) and leftover bytes would corrupt the next
	// read.
	if err := f.Truncate(0); err != nil {
		// Best-effort: lock is held, the PID record is just
		// degraded. Don't fail startup over it.
		_, _ = f.Seek(0, 0)
	}
	_, _ = f.Seek(0, 0)
	_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
	_ = f.Sync()

	// release closes the file, which the kernel uses as the signal
	// to drop the flock. We deliberately don't os.Remove the
	// lockfile — leaving it lets the next process print "lockfile
	// exists, contents say PID X" with the right PID after a
	// clean shutdown, and removing it races with concurrent
	// acquire attempts.
	return func() { _ = f.Close() }, nil
}

// singletonLockPath builds a per-channel-set lockfile path under
// os.TempDir so it survives across shells and respects the OS's
// scratch convention. The key is a sorted, comma-joined channel
// list so order of --channel flags doesn't produce distinct keys
// (--channel discord --channel imessage and --channel imessage
// --channel discord both hash to the same lock).
//
// Empty channel set is represented as "default" rather than the
// empty string so the filename is non-degenerate.
func singletonLockPath(channels []string) string {
	key := "default"
	if len(channels) > 0 {
		sorted := make([]string, len(channels))
		copy(sorted, channels)
		sort.Strings(sorted)
		key = strings.Join(sorted, ",")
	}
	// Strip path separators defensively — channel names come from
	// flag input and shouldn't contain `/`, but a lockfile named
	// "foo/bar.lock" would silently expand to a subdirectory and
	// fail to open. Replacing rather than rejecting keeps startup
	// robust.
	key = strings.ReplaceAll(key, string(filepath.Separator), "_")
	return filepath.Join(os.TempDir(), "zoidberg-agent-"+key+".lock")
}

// readLockHolder pulls the PID written by the previous holder and
// resolves its current command line via `ps`, when available.
// Returns (0, "") on any error — best-effort enrichment, never
// fatal. f is rewound after reading so callers can still write to
// it afterward without seeking.
func readLockHolder(f *os.File) (int, string) {
	if _, err := f.Seek(0, 0); err != nil {
		return 0, ""
	}
	buf := make([]byte, 32) // PIDs are ≤7 digits + newline
	n, _ := f.Read(buf)
	if n == 0 {
		return 0, ""
	}
	pidStr := strings.TrimSpace(string(buf[:n]))
	var pid int
	if _, err := fmt.Sscanf(pidStr, "%d", &pid); err != nil || pid <= 0 {
		return 0, ""
	}
	// ps -o command= -p <pid> prints the bare command line, no
	// header. Empty output means the PID is dead (lockfile is
	// stale but flock contradicted that — race we tolerate).
	out, err := exec.Command("ps", "-o", "command=", "-p", fmt.Sprintf("%d", pid)).Output()
	if err != nil {
		return pid, ""
	}
	cmd := strings.TrimSpace(string(out))
	return pid, cmd
}
