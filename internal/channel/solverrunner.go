// solverrunner.go — adapter that lets chat-mode scans run through the
// solver (Claude Code with bash + skills) while keeping the existing
// agent.Runner interface that gateway.go's relayEvents and lifecycle
// machinery already understand.
//
// Why this exists: chat-mode scans used to construct an agent.Runner
// that picks tools from a fixed registry — a tool chain with an LLM
// router on top. That pattern produces shallow results because the
// LLM never sees raw tool output and never gets to run ad-hoc probes
// (curl headers, fingerprint, pivot). The solver path runs Claude
// Code with bash and standing skills, which behaves like a real
// pentester. This adapter wraps solver.Run in the agent.Runner shape
// so the switch is transparent to everything downstream.
package channel

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
	"github.com/ResistanceIsUseless/zoidberg/internal/budget"
	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/launcher"
	"github.com/ResistanceIsUseless/zoidberg/internal/skills"
	"github.com/ResistanceIsUseless/zoidberg/internal/solver"
)

// solverBackedRunner implements agent.Runner by delegating to solver.Run.
// Stream events from Claude Code are translated into agent.Event values
// pushed onto the events channel; relayEvents in gateway.go consumes
// them exactly as it consumes events from the legacy agent loop.
type solverBackedRunner struct {
	target    string
	mode      string
	objective string
	cfg       *config.Config
	skills    []skills.Skill
	auditDir  string
	chainsDir string
	logger    *slog.Logger

	events chan agent.Event

	// scopeFilePath is the temp scope file written at Run() time and
	// removed when Run() returns. Empty until Run() starts.
	scopeFilePath string

	// findingsLastSize tracks how much of $AUDIT_DIR/findings.jsonl
	// the tailer has already consumed. Goroutine-local to the tailer.
	findingsLastSize int64
}

// newSolverRunner constructs a runner that, on Run(), invokes solver.Run
// with stream callbacks wired into the events channel. The same router
// shape (agent.Runner interface) means gateway.go's relayEvents and
// lifecycle code don't change.
func newSolverRunner(
	target, mode, objective string,
	cfg *config.Config,
	skillCatalog []skills.Skill,
	auditDir, chainsDir string,
	logger *slog.Logger,
) *solverBackedRunner {
	if logger == nil {
		logger = slog.Default()
	}
	return &solverBackedRunner{
		target:    target,
		mode:      mode,
		objective: objective,
		cfg:       cfg,
		skills:    skillCatalog,
		auditDir:  auditDir,
		chainsDir: chainsDir,
		logger:    logger,
		// Buffered to absorb bursts of tool_started / cost_update events
		// without blocking the launcher's stream parser. relayEvents
		// drains this channel in a tight loop.
		events: make(chan agent.Event, 64),
	}
}

// EventsChan satisfies agent.Runner. Returned channel is closed when
// Run() returns (cleanup handled in Run's defer).
func (r *solverBackedRunner) EventsChan() chan agent.Event { return r.events }

// Run satisfies agent.Runner. Builds a solver.Config from the runner's
// fields, wires stream callbacks that translate launcher events into
// agent.Event values, spawns the findings file tailer, and blocks until
// solver.Run returns or ctx is cancelled.
func (r *solverBackedRunner) Run(ctx context.Context, sessionID string) error {
	defer close(r.events)

	// Write a per-session scope file with the user's target as the only
	// in-scope domain. Removed in defer. This replaces the in-config
	// scope DSL the agent loop reads from cfg.Scope — fieldkit-mcp
	// expects a file path via FIELDKIT_SCOPE_FILE.
	scopePath, cleanup, err := r.writeTempScope()
	if err != nil {
		r.emit(agent.Event{
			Type: "error",
			Data: agent.EventError{Message: fmt.Sprintf("scope file: %v", err)},
		})
		return fmt.Errorf("solverBackedRunner: scope file: %w", err)
	}
	r.scopeFilePath = scopePath
	defer cleanup()

	// Spawn the findings tailer. It polls $AUDIT_DIR/findings.jsonl
	// every 2s and emits findings_new events when new lines appear.
	// The playbook skill instructs Claude to append to this file as the
	// source of truth for downstream phases and chat-mode live updates.
	tailCtx, tailCancel := context.WithCancel(ctx)
	defer tailCancel()
	go r.tailFindings(tailCtx, sessionID)

	// Capture Claude's stderr into a ring buffer instead of discarding
	// it. When claude exits non-zero (auth missing, MCP config bad,
	// argument error, quota exceeded, …) the user previously saw only
	// "claude exited: exit status 1" with no diagnostic — turning a
	// 30-second debug into a 30-minute one. The buffer is bounded so a
	// chatty subprocess can't OOM the bot. We surface the tail on
	// failure via an error event + structured log.
	stderrBuf := newRingBuffer(8 * 1024)

	// Build the solver config. Skills, audit dir, scope path are wired
	// from the runner; budget converts from cfg.Budget to budget.Limit;
	// stream callbacks translate launcher events to agent.Events.
	solverCfg := solver.Config{
		Goal:        r.buildGoal(),
		Target:      r.target,
		ScopePath:   scopePath,
		BudgetLimit: r.budgetLimit(),
		Skills:      r.skills,
		AuditDir:    r.auditDir,
		ChainsDir:   r.chainsDir,
		Logger:      r.logger,
		// Discard subprocess stdout — Claude Code's raw stream-json
		// output would otherwise flood the bot's terminal; the audit
		// log + stream callbacks already capture what we need.
		// Stderr goes to the ring buffer so we can attribute exits.
		Stdout: io.Discard,
		Stderr: stderrBuf,
		StreamCallbacks: &launcher.StreamParser{
			OnToolCall: func(tc launcher.ToolCall) {
				r.emit(agent.Event{
					Type: "tool_started",
					Data: agent.EventToolSelected{
						Tool:   tc.Name,
						Reason: "claude-code",
					},
				})
			},
			OnCost: func(c launcher.CostUpdate) {
				r.emit(agent.Event{
					Type: "cost_update",
					Data: agent.EventCostUpdate{
						Tokens:       c.InputTokens + c.OutputTokens,
						SessionTotal: c.CostUSD,
					},
				})
			},
			OnResult: func(res launcher.StreamResult) {
				r.emit(agent.Event{
					Type: "session_done",
					Data: agent.EventDone{
						Reason: fmt.Sprintf(
							"completed in %d turns ($%.4f, %.1fs)",
							res.NumTurns, res.CostUSD, res.Duration,
						),
					},
				})
			},
		},
	}

	// solver.Run blocks until Claude Code exits or ctx is cancelled.
	// The Result is intentionally discarded — the chat-mode done
	// summary is built from the DB by gateway.go's startScan goroutine
	// after this returns, so nothing here needs the Result fields.
	_, runErr := solver.Run(ctx, solverCfg)
	if runErr != nil {
		// Surface Claude's stderr tail to the operator. Without this,
		// every solver failure looks like "exit status 1" in the chat
		// channel. Structured log so the WebUI / journalctl gets the
		// full ring; the agent.Event carries a clipped version for
		// the user-facing transcript.
		tail := stderrBuf.String()
		if tail != "" {
			r.logger.Error("solver subprocess stderr",
				"session_id", sessionID,
				"target", r.target,
				"err", runErr,
				"stderr", tail)
			snippet := tail
			if len(snippet) > 1000 {
				snippet = "…" + snippet[len(snippet)-1000:]
			}
			r.emit(agent.Event{
				Type: "error",
				Data: agent.EventError{
					Message: fmt.Sprintf("%v\n--- claude stderr (tail) ---\n%s", runErr, snippet),
				},
			})
		} else {
			r.emit(agent.Event{
				Type: "error",
				Data: agent.EventError{
					Message: fmt.Sprintf("%v (no stderr captured — check claude binary, MCP config at %s, and auth)", runErr, r.scopeFilePath),
				},
			})
		}
	}
	return runErr
}

// emit pushes an event onto the channel without blocking. If the
// consumer (relayEvents) is slow, events are dropped — the audit log
// is the durable record, the channel is just for live UI. Dropping a
// cost_update is acceptable; a session_done drop would be worse, but
// the channel buffer (64) is sized to absorb bursts.
func (r *solverBackedRunner) emit(ev agent.Event) {
	select {
	case r.events <- ev:
	default:
		r.logger.Warn("solverBackedRunner: event dropped (consumer slow)",
			"type", ev.Type)
	}
}

// buildGoal constructs the goal prompt passed to Claude Code. The
// playbook skill consumes this; if the user didn't provide an
// objective, gateway.go already filled in a comprehensive default.
func (r *solverBackedRunner) buildGoal() string {
	return fmt.Sprintf(
		"Mode: %s\nTarget: %s\nObjective: %s\n\n"+
			"Follow the pentest-investigation-playbook skill. "+
			"Append every confirmed finding to $AUDIT_DIR/findings.jsonl "+
			"as one JSON object per line so downstream phases and the "+
			"chat-mode live updates can consume them.",
		r.mode, r.target, r.objective,
	)
}

// budgetLimit converts the global config Budget into the per-session
// budget.Limit shape solver expects. Wall-clock parsing is lenient:
// invalid values fall through to a 30-minute default.
func (r *solverBackedRunner) budgetLimit() budget.Limit {
	wall := 30 * time.Minute
	if r.cfg != nil && r.cfg.Budget.MaxWallClock != "" {
		if d, err := time.ParseDuration(r.cfg.Budget.MaxWallClock); err == nil {
			wall = d
		}
	}
	return budget.Limit{
		MaxTokens:    r.cfg.Budget.MaxTokensPerSession,
		MaxUSD:       r.cfg.Budget.MaxCostPerSession,
		MaxToolCalls: r.cfg.Budget.MaxToolCalls,
		MaxWallClock: wall,
		WarningFrac:  r.cfg.Budget.WarningThreshold,
		CriticalFrac: r.cfg.Budget.CriticalThreshold,
	}
}

// writeTempScope serializes a single-target scope as YAML to a temp
// file and returns its path plus a cleanup function. fieldkit-mcp
// reads this file via FIELDKIT_SCOPE_FILE; the launcher sets that env.
//
// The scope grants the target itself plus its wildcard subdomain pattern
// (matching pkg/scope.FromTarget semantics). active_enabled is taken
// from the global config so chat-mode honors the operator's standing
// pentest mode setting.
func (r *solverBackedRunner) writeTempScope() (string, func(), error) {
	dir, err := os.MkdirTemp("", "zoidberg-chat-scope-*")
	if err != nil {
		return "", func() {}, fmt.Errorf("mkdir temp: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }

	// Wildcard pattern is added only for hostnames, not IPs/CIDRs.
	// pkg/scope.LooksLikeTarget would tell us the type, but a simple
	// check on dot-presence + non-numeric is enough here.
	wildcard := ""
	if isLikelyHostname(r.target) {
		wildcard = fmt.Sprintf("\n  - \"*.%s\"", r.target)
	}

	// active_enabled mirrors the global default. Operators who want
	// strictly passive chat scans can set this to false in config.
	// Both cfg and cfg.Scope can be nil — Config.Scope is a pointer
	// (*ScopeConfig) and is omitempty in YAML, so a config without a
	// scope: block leaves it nil. Guard both before dereferencing.
	active := true
	if r.cfg != nil && r.cfg.Scope != nil && r.cfg.Scope.BlockDestructive {
		// BlockDestructive is the closest existing flag — when true,
		// the operator is signalling caution; flip active off so
		// chat scans default to passive.
		active = false
	}

	yaml := fmt.Sprintf(
		"engagement: chat-session-%d\n"+
			"domains:\n"+
			"  - \"%s\"%s\n"+
			"excluded_domains: []\n"+
			"cidrs: []\n"+
			"excluded_cidrs: []\n"+
			"active_enabled: %v\n"+
			"allowed_ports: [80, 443, 8080, 8443]\n"+
			"dry_run: false\n"+
			"rate_limit:\n"+
			"  rps: 10\n"+
			"  burst: 25\n",
		time.Now().Unix(), r.target, wildcard, active,
	)

	path := filepath.Join(dir, "scope.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("write scope: %w", err)
	}
	return path, cleanup, nil
}

// defaultAuditDir returns ~/.zoidberg/audit, matching the path used by
// solve_cmd.go and the fleet logger. Falls back to /tmp if the home
// directory can't be resolved (rare; the audit log is still useful for
// the findings tailer even in that case).
func defaultAuditDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), "zoidberg-audit")
	}
	return filepath.Join(home, ".zoidberg", "audit")
}

// isLikelyHostname returns true if the target looks like a hostname
// rather than an IP or CIDR. Cheap heuristic: contains a dot, has at
// least one alphabetic character. Doesn't need to be perfect — IPs and
// CIDRs simply don't get the wildcard pattern, which is correct.
func isLikelyHostname(target string) bool {
	hasAlpha := false
	for _, ch := range target {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') {
			hasAlpha = true
			break
		}
	}
	return hasAlpha && len(target) > 0
}

// tailFindings polls $AUDIT_DIR/findings.jsonl every 2 seconds. New
// lines are parsed as JSON, grouped by entity_type, and emitted as a
// single findings_new event per polling tick. relayEvents already
// batches findings_new across a 5s window for Discord, so this keeps
// the chat update cadence reasonable.
//
// The polling approach (vs. inotify/fsnotify) is intentional: cross-
// platform, no extra dependency, and the 2s tick is well within human
// "feels live" tolerance. Trading some latency for portability.
func (r *solverBackedRunner) tailFindings(ctx context.Context, sessionID string) {
	if r.auditDir == "" {
		return
	}
	path := filepath.Join(r.auditDir, "findings.jsonl")

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.tailFindingsOnce(path)
		}
	}
}

// tailFindingsOnce reads any new bytes appended since the last poll
// and emits a findings_new event if at least one valid JSON record
// was parsed. Errors (file missing, partial line, malformed JSON) are
// silently absorbed — the audit log itself is the source of truth.
func (r *solverBackedRunner) tailFindingsOnce(path string) {
	info, err := os.Stat(path)
	if err != nil {
		return // file may not exist yet (LLM hasn't appended anything)
	}
	if info.Size() == r.findingsLastSize {
		return // no new data
	}
	if info.Size() < r.findingsLastSize {
		// File was rotated/truncated. Reset and re-read from start.
		r.findingsLastSize = 0
	}

	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	if _, err := f.Seek(r.findingsLastSize, 0); err != nil {
		return
	}

	counts := make(map[string]int)
	total := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var rec struct {
			EntityType string `json:"entity_type"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &rec); err == nil && rec.EntityType != "" {
			counts[rec.EntityType]++
			total++
		}
	}

	r.findingsLastSize = info.Size()

	if total > 0 {
		r.emit(agent.Event{
			Type: "findings_new",
			Data: agent.EventFindingsNew{
				Count: total,
				Types: counts,
			},
		})
	}
}

// ringBuffer is a fixed-size byte sink that retains the most recent
// `cap` bytes written to it. Used to capture Claude Code's stderr
// without unbounded growth — a misconfigured launcher could otherwise
// fill memory with retry/error spam, and a healthy run produces tens
// of MB of progress output. Only the tail matters for diagnosing
// exit failures.
//
// Not goroutine-safe. The launcher writes from a single goroutine
// (the subprocess attendant) and we only read after Run returns, so
// no synchronisation is needed.
type ringBuffer struct {
	buf []byte
	cap int
}

func newRingBuffer(cap int) *ringBuffer {
	if cap <= 0 {
		cap = 4 * 1024
	}
	return &ringBuffer{cap: cap}
}

// Write appends p, dropping older bytes if the total would exceed
// cap. Always returns len(p), nil — io.Writer contract requires we
// never short-write a logging sink.
func (r *ringBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if n >= r.cap {
		// Single write larger than capacity: keep only the tail.
		r.buf = append(r.buf[:0], p[n-r.cap:]...)
		return n, nil
	}
	if len(r.buf)+n > r.cap {
		// Drop enough head bytes to fit p in the tail.
		drop := len(r.buf) + n - r.cap
		r.buf = r.buf[drop:]
	}
	r.buf = append(r.buf, p...)
	return n, nil
}

// String returns the current buffer contents as a string. Safe to
// call after the writer has stopped.
func (r *ringBuffer) String() string { return string(r.buf) }
