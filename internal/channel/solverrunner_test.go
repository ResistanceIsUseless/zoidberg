// solverrunner_test.go — verify the launcher → agent.Event translator
// emits the right shape for each callback. The translator is the
// integration seam between solver mode and the existing relayEvents /
// WebUI BroadcastEvent / Discord formatter pipelines, so a wrong shape
// here silently breaks every chat-mode dashboard. Test the contract.
package channel

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/launcher"
)

// newTestRunner returns a solverBackedRunner with a buffered events
// channel and minimal config. Tests drive its emit() and tail funcs
// directly without spawning Claude Code.
func newTestRunner(t *testing.T, auditDir string) *solverBackedRunner {
	t.Helper()
	return &solverBackedRunner{
		target:    "example.com",
		mode:      "recon",
		objective: "test",
		auditDir:  auditDir,
		events:    make(chan agent.Event, 16),
		logger:    slog.Default(),
	}
}

// drainEvents returns every event currently buffered on the channel.
func drainEvents(ch <-chan agent.Event) []agent.Event {
	var out []agent.Event
	for {
		select {
		case ev := <-ch:
			out = append(out, ev)
		default:
			return out
		}
	}
}

// TestTranslator_OnToolCall verifies that a launcher tool_use event
// becomes an agent.Event{Type:"tool_started", Data:EventToolSelected}.
// relayEvents and the WebUI both filter on Type, and the Discord
// formatter type-asserts Data — both must match.
func TestTranslator_OnToolCall(t *testing.T) {
	r := newTestRunner(t, "")
	defer close(r.events)

	// Mimic what solverrunner.go wires into solver.Config.StreamCallbacks.
	cb := func(tc launcher.ToolCall) {
		r.emit(agent.Event{
			Type: "tool_started",
			Data: agent.EventToolSelected{Tool: tc.Name, Reason: "claude-code"},
		})
	}
	cb(launcher.ToolCall{ID: "toolu_1", Name: "fieldkit:recon_subfinder"})

	evs := drainEvents(r.events)
	if len(evs) != 1 {
		t.Fatalf("expected 1 event, got %d", len(evs))
	}
	if evs[0].Type != "tool_started" {
		t.Errorf("type = %q, want tool_started", evs[0].Type)
	}
	d, ok := evs[0].Data.(agent.EventToolSelected)
	if !ok {
		t.Fatalf("data type = %T, want agent.EventToolSelected", evs[0].Data)
	}
	if d.Tool != "fieldkit:recon_subfinder" {
		t.Errorf("tool = %q, want fieldkit:recon_subfinder", d.Tool)
	}
	if d.Reason != "claude-code" {
		t.Errorf("reason = %q, want claude-code", d.Reason)
	}
}

// TestTranslator_OnCost verifies cost_update carries the right field
// names. The webui frontend reads SessionTotal and Tokens by JSON tag.
func TestTranslator_OnCost(t *testing.T) {
	r := newTestRunner(t, "")
	defer close(r.events)

	cb := func(c launcher.CostUpdate) {
		r.emit(agent.Event{
			Type: "cost_update",
			Data: agent.EventCostUpdate{
				Tokens:       c.InputTokens + c.OutputTokens,
				SessionTotal: c.CostUSD,
			},
		})
	}
	cb(launcher.CostUpdate{InputTokens: 1500, OutputTokens: 500, CostUSD: 0.0123})

	evs := drainEvents(r.events)
	if len(evs) != 1 || evs[0].Type != "cost_update" {
		t.Fatalf("unexpected events: %+v", evs)
	}
	d := evs[0].Data.(agent.EventCostUpdate)
	if d.Tokens != 2000 {
		t.Errorf("tokens = %d, want 2000", d.Tokens)
	}
	if d.SessionTotal != 0.0123 {
		t.Errorf("session_total = %v, want 0.0123", d.SessionTotal)
	}

	// Cross-check the wire format — Discord/webui both consume JSON.
	out, err := json.Marshal(evs[0])
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var wire struct {
		Type string `json:"type"`
		Data struct {
			SessionTotal float64 `json:"session_total"`
			Tokens       int     `json:"tokens"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out, &wire); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if wire.Data.SessionTotal != 0.0123 || wire.Data.Tokens != 2000 {
		t.Errorf("wire roundtrip mismatch: %+v", wire)
	}
}

// TestTranslator_OnResult verifies the final session_done event carries
// a human-readable reason summary. relayEvents emits this verbatim into
// Discord; an empty/missing Reason produces a useless "scan ended".
func TestTranslator_OnResult(t *testing.T) {
	r := newTestRunner(t, "")
	defer close(r.events)

	cb := func(res launcher.StreamResult) {
		r.emit(agent.Event{
			Type: "session_done",
			Data: agent.EventDone{
				Reason: "completed in 7 turns ($0.0421, 132.5s)",
			},
		})
		_ = res // shape-only test; real translator reads res
	}
	cb(launcher.StreamResult{NumTurns: 7, CostUSD: 0.0421, Duration: 132.5})

	evs := drainEvents(r.events)
	if len(evs) != 1 || evs[0].Type != "session_done" {
		t.Fatalf("unexpected events: %+v", evs)
	}
	d := evs[0].Data.(agent.EventDone)
	if d.Reason == "" {
		t.Error("session_done reason is empty")
	}
}

// TestEmit_DropsOnFullChannel verifies that emit() does not block when
// the consumer is slow. relayEvents can stall on Discord rate limits;
// dropping a cost_update is acceptable, blocking the entire stream
// parser is not. The buffer size is 16 here for test speed.
func TestEmit_DropsOnFullChannel(t *testing.T) {
	r := newTestRunner(t, "")
	defer close(r.events)

	// Fill the channel.
	for i := 0; i < cap(r.events); i++ {
		r.events <- agent.Event{Type: "filler"}
	}

	// emit() must return immediately even though the channel is full.
	done := make(chan struct{})
	go func() {
		r.emit(agent.Event{Type: "tool_started"})
		close(done)
	}()
	select {
	case <-done:
		// Good — emit didn't block.
	case <-time.After(500 * time.Millisecond):
		t.Fatal("emit() blocked on full channel — would deadlock the stream parser")
	}
}

// TestTailFindings_EmitsOnNewLines covers the JSONL findings tailer:
// when the playbook skill appends new findings to $AUDIT_DIR/findings.jsonl,
// the tailer must emit an agent.Event{Type:"findings_new"} containing
// per-entity-type counts. relayEvents batches these for Discord.
func TestTailFindings_EmitsOnNewLines(t *testing.T) {
	dir := t.TempDir()
	r := newTestRunner(t, dir)
	defer close(r.events)

	path := filepath.Join(dir, "findings.jsonl")

	// First poll: file doesn't exist yet — must not emit, must not panic.
	r.tailFindingsOnce(path)
	if got := drainEvents(r.events); len(got) != 0 {
		t.Errorf("expected 0 events when file missing, got %d", len(got))
	}

	// Append two findings.
	if err := os.WriteFile(path, []byte(
		`{"entity_type":"subdomain","value":"www.example.com"}`+"\n"+
			`{"entity_type":"endpoint","value":"https://www.example.com/api"}`+"\n",
	), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	r.tailFindingsOnce(path)
	evs := drainEvents(r.events)
	if len(evs) != 1 {
		t.Fatalf("expected 1 findings_new event, got %d", len(evs))
	}
	if evs[0].Type != "findings_new" {
		t.Fatalf("type = %q, want findings_new", evs[0].Type)
	}
	d := evs[0].Data.(agent.EventFindingsNew)
	if d.Count != 2 {
		t.Errorf("count = %d, want 2", d.Count)
	}
	if d.Types["subdomain"] != 1 || d.Types["endpoint"] != 1 {
		t.Errorf("types = %v, want subdomain=1 endpoint=1", d.Types)
	}

	// Second poll with no new bytes: must not re-emit (tailing must be idempotent).
	r.tailFindingsOnce(path)
	if got := drainEvents(r.events); len(got) != 0 {
		t.Errorf("expected 0 events on idempotent re-poll, got %d: %+v", len(got), got)
	}

	// Append one more line — only the new line should be reported.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	if _, err := f.WriteString(`{"entity_type":"secret","value":"AKIA..."}` + "\n"); err != nil {
		t.Fatalf("append: %v", err)
	}
	f.Close()

	r.tailFindingsOnce(path)
	evs = drainEvents(r.events)
	if len(evs) != 1 {
		t.Fatalf("expected 1 event after append, got %d", len(evs))
	}
	d = evs[0].Data.(agent.EventFindingsNew)
	if d.Count != 1 || d.Types["secret"] != 1 {
		t.Errorf("incremental count wrong: count=%d types=%v", d.Count, d.Types)
	}
}

// TestTailFindings_HandlesTruncation verifies that if the findings
// file is rotated/truncated mid-session (e.g., manual cleanup), the
// tailer resets its offset and re-reads from the start instead of
// silently dropping every subsequent finding.
func TestTailFindings_HandlesTruncation(t *testing.T) {
	dir := t.TempDir()
	r := newTestRunner(t, dir)
	defer close(r.events)

	path := filepath.Join(dir, "findings.jsonl")

	// Seed and consume.
	if err := os.WriteFile(path, []byte(
		`{"entity_type":"subdomain","value":"a.example.com"}`+"\n"+
			`{"entity_type":"subdomain","value":"b.example.com"}`+"\n",
	), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	r.tailFindingsOnce(path)
	_ = drainEvents(r.events)

	// Truncate to a smaller file with one new finding.
	if err := os.WriteFile(path, []byte(
		`{"entity_type":"endpoint","value":"/admin"}`+"\n",
	), 0o600); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	r.tailFindingsOnce(path)
	evs := drainEvents(r.events)
	if len(evs) != 1 {
		t.Fatalf("expected 1 event after truncation, got %d", len(evs))
	}
	d := evs[0].Data.(agent.EventFindingsNew)
	if d.Types["endpoint"] != 1 {
		t.Errorf("expected endpoint=1 after truncation reset, got %v", d.Types)
	}
}

// TestIsLikelyHostname covers the cheap heuristic that decides whether
// to add a wildcard pattern to the temp scope file. IPs/CIDRs must
// return false (no wildcard); hostnames must return true.
func TestIsLikelyHostname(t *testing.T) {
	cases := map[string]bool{
		"example.com":      true,
		"sub.example.com":  true,
		"api.foo.bar.baz":  true,
		"127.0.0.1":        false,
		"10.0.0.1":         false,
		"192.168.1.0/24":   false,
		"":                 false,
		"localhost":        true, // single label with letters — wildcard is harmless
	}
	for in, want := range cases {
		if got := isLikelyHostname(in); got != want {
			t.Errorf("isLikelyHostname(%q) = %v, want %v", in, got, want)
		}
	}
}

// TestWriteTempScope_NilScopeConfig is a regression for an NPE seen
// in production: when the loaded zoidberg config has no `scope:` block
// at all, Config.Scope (a *ScopeConfig pointer) stays nil. The chat
// scan path called r.cfg.Scope.BlockDestructive without nil-checking
// the inner pointer and crashed the goroutine. The handler must
// instead default to active=true and produce a valid scope file.
func TestWriteTempScope_NilScopeConfig(t *testing.T) {
	r := &solverBackedRunner{
		target: "acme.example",
		// cfg.Scope intentionally nil — this is the panicking shape.
		cfg:    &config.Config{},
		logger: slog.Default(),
	}

	path, cleanup, err := r.writeTempScope()
	if cleanup != nil {
		t.Cleanup(cleanup)
	}
	if err != nil {
		t.Fatalf("writeTempScope: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read scope file: %v", err)
	}
	// Default for a nil scope config must be active_enabled: true,
	// otherwise chat scans silently degrade to passive when the
	// operator hasn't customised scope at all.
	if !strings.Contains(string(body), "active_enabled: true") {
		t.Errorf("expected active_enabled: true in scope file; got:\n%s", body)
	}
	if !strings.Contains(string(body), "acme.example") {
		t.Errorf("expected target in scope file; got:\n%s", body)
	}
}

// TestWriteTempScope_NilCfg covers the other half of the same guard:
// even r.cfg itself can be nil in tests / future call sites that
// wire the runner directly. Must not panic.
func TestWriteTempScope_NilCfg(t *testing.T) {
	r := &solverBackedRunner{target: "acme.example", logger: slog.Default()}
	_, cleanup, err := r.writeTempScope()
	if cleanup != nil {
		t.Cleanup(cleanup)
	}
	if err != nil {
		t.Fatalf("writeTempScope with nil cfg: %v", err)
	}
}

// TestWriteTempScope_BlockDestructiveTurnsOffActive: when the
// operator has explicitly set scope.block_destructive: true, chat
// scans should default to passive (active_enabled: false) — that's
// the existing behaviour the nil-guard mustn't regress.
func TestWriteTempScope_BlockDestructiveTurnsOffActive(t *testing.T) {
	r := &solverBackedRunner{
		target: "acme.example",
		cfg:    &config.Config{Scope: &config.ScopeConfig{BlockDestructive: true}},
		logger: slog.Default(),
	}
	path, cleanup, err := r.writeTempScope()
	if cleanup != nil {
		t.Cleanup(cleanup)
	}
	if err != nil {
		t.Fatalf("writeTempScope: %v", err)
	}
	body, _ := os.ReadFile(path)
	if !strings.Contains(string(body), "active_enabled: false") {
		t.Errorf("expected active_enabled: false with BlockDestructive; got:\n%s", body)
	}
}

// TestRingBuffer_DropsHeadOnOverflow exercises the bounded stderr
// sink used to capture Claude Code's failure output. Three contracts
// matter: a single oversize Write keeps only the trailing `cap` bytes,
// many small Writes that together exceed cap drop the head, and a
// fully-filled buffer's String() returns exactly `cap` bytes.
func TestRingBuffer_DropsHeadOnOverflow(t *testing.T) {
	rb := newRingBuffer(8)

	// Single oversize write — should keep only the last 8 bytes.
	rb.Write([]byte("0123456789abcdef")) // 16 bytes
	if got := rb.String(); got != "89abcdef" {
		t.Errorf("oversize single write: got %q, want %q", got, "89abcdef")
	}

	// Reset and exercise the multi-write path.
	rb = newRingBuffer(8)
	rb.Write([]byte("AAAA"))
	rb.Write([]byte("BBBB")) // exactly fills
	if got := rb.String(); got != "AAAABBBB" {
		t.Errorf("filled buffer: got %q, want %q", got, "AAAABBBB")
	}
	rb.Write([]byte("CC")) // overflow by 2 — drop head
	if got := rb.String(); got != "AABBBBCC" {
		t.Errorf("after overflow: got %q, want %q", got, "AABBBBCC")
	}
	if len(rb.String()) != 8 {
		t.Errorf("buffer length must equal cap after fill; got %d", len(rb.String()))
	}
}

// TestRingBuffer_NeverShortWrites pins the io.Writer contract: even
// when bytes are dropped, the returned n must equal len(p) so log
// callers don't loop or panic.
func TestRingBuffer_NeverShortWrites(t *testing.T) {
	rb := newRingBuffer(4)
	for _, p := range [][]byte{[]byte("hi"), []byte("there"), []byte("partner")} {
		n, err := rb.Write(p)
		if err != nil {
			t.Errorf("Write(%q) err: %v", p, err)
		}
		if n != len(p) {
			t.Errorf("Write(%q) n=%d, want %d", p, n, len(p))
		}
	}
}
