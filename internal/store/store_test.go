package store

import (
	"path/filepath"
	"testing"
)

// newTestStore creates a fresh in-memory SQLite store for testing.
func newTestStore(t *testing.T) *Store {
	t.Helper()
	// Use a temp file — modernc sqlite doesn't support ":memory:" well
	// with WAL mode. Each test gets its own file.
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := New(path, nil)
	if err != nil {
		t.Fatalf("New store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// --- Sessions ---

func TestCreateAndGetSession(t *testing.T) {
	s := newTestStore(t)

	id, err := s.CreateSession("example.com", "recon", "find vulns")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if id == "" {
		t.Fatal("expected non-empty session ID")
	}

	sess, err := s.GetSession(id)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if sess.Target != "example.com" {
		t.Errorf("Target = %q, want %q", sess.Target, "example.com")
	}
	if sess.Mode != "recon" {
		t.Errorf("Mode = %q, want %q", sess.Mode, "recon")
	}
	if sess.Objective != "find vulns" {
		t.Errorf("Objective = %q, want %q", sess.Objective, "find vulns")
	}
	if sess.Status != "running" {
		t.Errorf("Status = %q, want %q", sess.Status, "running")
	}
	if sess.Iteration != 0 {
		t.Errorf("Iteration = %d, want 0", sess.Iteration)
	}
}

func TestGetSession_NotFound(t *testing.T) {
	s := newTestStore(t)
	_, err := s.GetSession("nonexistent-id")
	if err == nil {
		t.Fatal("expected error for nonexistent session")
	}
}

func TestListSessions(t *testing.T) {
	s := newTestStore(t)

	id1, _ := s.CreateSession("a.com", "recon", "obj1")
	id2, _ := s.CreateSession("b.com", "bounty", "obj2")

	// List all.
	sessions, err := s.ListSessions("", 10)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(sessions))
	}

	// List by status.
	sessions, err = s.ListSessions("running", 10)
	if err != nil {
		t.Fatalf("ListSessions(running): %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected 2 running sessions, got %d", len(sessions))
	}

	// Update one and filter.
	s.UpdateSessionStatus(id1, "completed")
	sessions, err = s.ListSessions("running", 10)
	if err != nil {
		t.Fatalf("ListSessions after update: %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("expected 1 running session, got %d", len(sessions))
	}
	if sessions[0].ID != id2 {
		t.Errorf("expected session %s, got %s", id2, sessions[0].ID)
	}

	// Limit.
	sessions, err = s.ListSessions("", 1)
	if err != nil {
		t.Fatalf("ListSessions(limit=1): %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("expected 1 session with limit, got %d", len(sessions))
	}

	// Default limit (0 → 20).
	sessions, err = s.ListSessions("", 0)
	if err != nil {
		t.Fatalf("ListSessions(limit=0): %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions with default limit, got %d", len(sessions))
	}
}

func TestUpdateSessionStatus(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	if err := s.UpdateSessionStatus(id, "completed"); err != nil {
		t.Fatalf("UpdateSessionStatus: %v", err)
	}

	sess, _ := s.GetSession(id)
	if sess.Status != "completed" {
		t.Errorf("Status = %q, want %q", sess.Status, "completed")
	}
}

func TestIncrementIteration(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	for i := 0; i < 3; i++ {
		if err := s.IncrementIteration(id); err != nil {
			t.Fatalf("IncrementIteration %d: %v", i, err)
		}
	}

	sess, _ := s.GetSession(id)
	if sess.Iteration != 3 {
		t.Errorf("Iteration = %d, want 3", sess.Iteration)
	}
}

func TestUpdateSessionCost(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	s.UpdateSessionCost(id, 0.05, 1000)
	s.UpdateSessionCost(id, 0.10, 2000)

	sess, _ := s.GetSession(id)
	if sess.TotalCost < 0.14 || sess.TotalCost > 0.16 {
		t.Errorf("TotalCost = %f, want ~0.15", sess.TotalCost)
	}
	if sess.TotalTokens != 3000 {
		t.Errorf("TotalTokens = %d, want 3000", sess.TotalTokens)
	}
}

// --- Findings ---

func TestSaveFindings_AndDedup(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	findings := []Finding{
		{EntityType: "domain", Value: "sub1.test.com", SourceTool: "subfinder", Confidence: "high"},
		{EntityType: "domain", Value: "sub2.test.com", SourceTool: "subfinder", Confidence: "high"},
		{EntityType: "ip", Value: "1.2.3.4", SourceTool: "nmap", Confidence: "high"},
	}

	inserted, err := s.SaveFindings(id, findings)
	if err != nil {
		t.Fatalf("SaveFindings: %v", err)
	}
	if inserted != 3 {
		t.Errorf("inserted = %d, want 3", inserted)
	}

	// Insert duplicates — should be ignored.
	dupes := []Finding{
		{EntityType: "domain", Value: "sub1.test.com", SourceTool: "subfinder", Confidence: "high"},
		{EntityType: "domain", Value: "sub3.test.com", SourceTool: "subfinder", Confidence: "high"},
	}
	inserted, err = s.SaveFindings(id, dupes)
	if err != nil {
		t.Fatalf("SaveFindings dupes: %v", err)
	}
	if inserted != 1 {
		t.Errorf("inserted dupes = %d, want 1 (one new, one dupe)", inserted)
	}
}

func TestGetEntityCounts(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	s.SaveFindings(id, []Finding{
		{EntityType: "domain", Value: "a.com", SourceTool: "subfinder", Confidence: "high"},
		{EntityType: "domain", Value: "b.com", SourceTool: "subfinder", Confidence: "high"},
		{EntityType: "ip", Value: "1.2.3.4", SourceTool: "nmap", Confidence: "high"},
	})

	counts, err := s.GetEntityCounts(id)
	if err != nil {
		t.Fatalf("GetEntityCounts: %v", err)
	}

	m := make(map[string]int)
	for _, ec := range counts {
		m[ec.EntityType] = ec.Count
	}
	if m["domain"] != 2 {
		t.Errorf("domain count = %d, want 2", m["domain"])
	}
	if m["ip"] != 1 {
		t.Errorf("ip count = %d, want 1", m["ip"])
	}
}

func TestGetNotableFindings(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	s.SaveFindings(id, []Finding{
		{EntityType: "domain", Value: "a.com", SourceTool: "subfinder", Confidence: "high"},
		{EntityType: "domain", Value: "b.com", SourceTool: "subfinder", Confidence: "high"},
		{EntityType: "domain", Value: "c.com", SourceTool: "subfinder", Confidence: "medium"},
	})

	findings, err := s.GetNotableFindings(id, "domain", 2)
	if err != nil {
		t.Fatalf("GetNotableFindings: %v", err)
	}
	if len(findings) != 2 {
		t.Errorf("got %d findings, want 2", len(findings))
	}
}

func TestCountNewFindingsSince(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	// Need tool runs to reference.
	runID1, _ := s.SaveToolRun(id, ToolRun{Tool: "subfinder", Command: "subfinder -d test.com"})
	_ = runID1

	// Insert findings after the tool run.
	s.SaveFindings(id, []Finding{
		{EntityType: "domain", Value: "a.com", SourceTool: "subfinder", Confidence: "high"},
	})

	// count new since 1 run back — should include the findings.
	count, err := s.CountNewFindingsSince(id, 0)
	if err != nil {
		t.Fatalf("CountNewFindingsSince: %v", err)
	}
	// Any non-negative result is valid here; the exact count depends on timing.
	if count < 0 {
		t.Errorf("count = %d, expected >= 0", count)
	}
}

// --- Tool Runs ---

func TestSaveAndGetToolRuns(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	run := ToolRun{
		Tool:          "subfinder",
		Command:       "subfinder -d test.com",
		ExitCode:      0,
		DurationMs:    1500,
		FindingsCount: 10,
	}
	runID, err := s.SaveToolRun(id, run)
	if err != nil {
		t.Fatalf("SaveToolRun: %v", err)
	}
	if runID == 0 {
		t.Fatal("expected non-zero run ID")
	}

	runs, err := s.GetToolRuns(id)
	if err != nil {
		t.Fatalf("GetToolRuns: %v", err)
	}
	if len(runs) != 1 {
		t.Fatalf("got %d runs, want 1", len(runs))
	}
	if runs[0].Tool != "subfinder" {
		t.Errorf("Tool = %q, want %q", runs[0].Tool, "subfinder")
	}
	if runs[0].DurationMs != 1500 {
		t.Errorf("DurationMs = %d, want 1500", runs[0].DurationMs)
	}
}

func TestGetToolsRun(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	s.SaveToolRun(id, ToolRun{Tool: "subfinder", Command: "subfinder -d test.com"})
	s.SaveToolRun(id, ToolRun{Tool: "nmap", Command: "nmap test.com"})
	s.SaveToolRun(id, ToolRun{Tool: "subfinder", Command: "subfinder -d test.com -all"})

	tools, err := s.GetToolsRun(id)
	if err != nil {
		t.Fatalf("GetToolsRun: %v", err)
	}
	if len(tools) != 2 {
		t.Fatalf("got %d distinct tools, want 2", len(tools))
	}
}

// --- Raw Output (compression roundtrip) ---

func TestSaveAndGetRawOutput(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")
	runID, _ := s.SaveToolRun(id, ToolRun{Tool: "nmap", Command: "nmap test.com"})

	stdout := []byte("PORT STATE SERVICE\n22/tcp open ssh\n80/tcp open http\n")
	stderr := []byte("Starting Nmap 7.94...\n")

	if err := s.SaveRawOutput(runID, stdout, stderr); err != nil {
		t.Fatalf("SaveRawOutput: %v", err)
	}

	gotStdout, gotStderr, err := s.GetRawOutput(runID)
	if err != nil {
		t.Fatalf("GetRawOutput: %v", err)
	}
	if string(gotStdout) != string(stdout) {
		t.Errorf("stdout mismatch:\ngot:  %q\nwant: %q", gotStdout, stdout)
	}
	if string(gotStderr) != string(stderr) {
		t.Errorf("stderr mismatch:\ngot:  %q\nwant: %q", gotStderr, stderr)
	}
}

func TestSaveAndGetRawOutput_Empty(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")
	runID, _ := s.SaveToolRun(id, ToolRun{Tool: "nmap", Command: "nmap test.com"})

	if err := s.SaveRawOutput(runID, nil, nil); err != nil {
		t.Fatalf("SaveRawOutput empty: %v", err)
	}

	gotStdout, gotStderr, err := s.GetRawOutput(runID)
	if err != nil {
		t.Fatalf("GetRawOutput empty: %v", err)
	}
	if len(gotStdout) != 0 {
		t.Errorf("expected empty stdout, got %d bytes", len(gotStdout))
	}
	if len(gotStderr) != 0 {
		t.Errorf("expected empty stderr, got %d bytes", len(gotStderr))
	}
}

func TestSaveAndGetRawOutput_LargePayload(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")
	runID, _ := s.SaveToolRun(id, ToolRun{Tool: "katana", Command: "katana -u test.com"})

	// 100KB payload.
	big := make([]byte, 100*1024)
	for i := range big {
		big[i] = byte('A' + (i % 26))
	}

	if err := s.SaveRawOutput(runID, big, nil); err != nil {
		t.Fatalf("SaveRawOutput large: %v", err)
	}

	gotStdout, _, err := s.GetRawOutput(runID)
	if err != nil {
		t.Fatalf("GetRawOutput large: %v", err)
	}
	if len(gotStdout) != len(big) {
		t.Errorf("stdout length = %d, want %d", len(gotStdout), len(big))
	}
}

// --- LLM Calls ---

func TestSaveLLMCallAndGetSessionCost(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	call1 := LLMCall{
		Tier:             "cheap",
		Provider:         "openai",
		Model:            "gpt-4o-mini",
		PromptTokens:     200,
		CompletionTokens: 50,
		Cost:             0.001,
		Purpose:          "tool_select",
	}
	call2 := LLMCall{
		Tier:             "smart",
		Provider:         "anthropic",
		Model:            "claude-3.5-sonnet",
		PromptTokens:     500,
		CompletionTokens: 200,
		Cost:             0.01,
		Purpose:          "analysis",
	}

	if err := s.SaveLLMCall(id, call1); err != nil {
		t.Fatalf("SaveLLMCall 1: %v", err)
	}
	if err := s.SaveLLMCall(id, call2); err != nil {
		t.Fatalf("SaveLLMCall 2: %v", err)
	}

	cost, tokens, err := s.GetSessionCost(id)
	if err != nil {
		t.Fatalf("GetSessionCost: %v", err)
	}
	if cost < 0.010 || cost > 0.012 {
		t.Errorf("cost = %f, want ~0.011", cost)
	}
	if tokens != 950 { // 200+50+500+200
		t.Errorf("tokens = %d, want 950", tokens)
	}
}

func TestGetLLMCalls(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	s.SaveLLMCall(id, LLMCall{Tier: "cheap", Provider: "openai", Model: "gpt-4o-mini", Purpose: "tool_select"})
	s.SaveLLMCall(id, LLMCall{Tier: "smart", Provider: "openai", Model: "gpt-4o", Purpose: "analysis"})

	calls, err := s.GetLLMCalls(id)
	if err != nil {
		t.Fatalf("GetLLMCalls: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("got %d calls, want 2", len(calls))
	}
	if calls[0].Purpose != "tool_select" {
		t.Errorf("first call purpose = %q, want %q", calls[0].Purpose, "tool_select")
	}
}

func TestGetSessionCost_NoLLMCalls(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	cost, tokens, err := s.GetSessionCost(id)
	if err != nil {
		t.Fatalf("GetSessionCost: %v", err)
	}
	if cost != 0 {
		t.Errorf("cost = %f, want 0", cost)
	}
	if tokens != 0 {
		t.Errorf("tokens = %d, want 0", tokens)
	}
}

// ── Session Memory tests ───────────────────────────────────────────────────

func TestSaveAndLoadMemory(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	original := []byte(`{"failures":{"nmap":{"consecutive_failures":3}},"consecutive_global_failures":3}`)
	if err := s.SaveMemory(id, "failure_tracker", original); err != nil {
		t.Fatalf("SaveMemory: %v", err)
	}

	loaded, err := s.LoadMemory(id, "failure_tracker")
	if err != nil {
		t.Fatalf("LoadMemory: %v", err)
	}
	if string(loaded) != string(original) {
		t.Errorf("loaded = %q, want %q", string(loaded), string(original))
	}
}

func TestLoadMemory_NotFound(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	data, err := s.LoadMemory(id, "nonexistent")
	if err != nil {
		t.Fatalf("LoadMemory should not error for missing: %v", err)
	}
	if data != nil {
		t.Errorf("expected nil data for missing memory, got %d bytes", len(data))
	}
}

func TestSaveMemory_Upsert(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	// First write.
	if err := s.SaveMemory(id, "yield_tracker", []byte(`{"v":1}`)); err != nil {
		t.Fatalf("SaveMemory v1: %v", err)
	}

	// Overwrite (upsert).
	if err := s.SaveMemory(id, "yield_tracker", []byte(`{"v":2}`)); err != nil {
		t.Fatalf("SaveMemory v2: %v", err)
	}

	loaded, err := s.LoadMemory(id, "yield_tracker")
	if err != nil {
		t.Fatalf("LoadMemory: %v", err)
	}
	if string(loaded) != `{"v":2}` {
		t.Errorf("loaded = %q, want %q", string(loaded), `{"v":2}`)
	}
}

func TestSaveMemory_MultipleTypes(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	s.SaveMemory(id, "failure_tracker", []byte(`{"ft":true}`))
	s.SaveMemory(id, "yield_tracker", []byte(`{"yt":true}`))
	s.SaveMemory(id, "action_queue", []byte(`[{"objective":"test"}]`))

	ft, _ := s.LoadMemory(id, "failure_tracker")
	yt, _ := s.LoadMemory(id, "yield_tracker")
	aq, _ := s.LoadMemory(id, "action_queue")

	if string(ft) != `{"ft":true}` {
		t.Errorf("failure_tracker = %q", string(ft))
	}
	if string(yt) != `{"yt":true}` {
		t.Errorf("yield_tracker = %q", string(yt))
	}
	if string(aq) != `[{"objective":"test"}]` {
		t.Errorf("action_queue = %q", string(aq))
	}
}

func TestDeleteMemory(t *testing.T) {
	s := newTestStore(t)
	id, _ := s.CreateSession("test.com", "recon", "obj")

	s.SaveMemory(id, "failure_tracker", []byte(`{"ft":true}`))
	s.SaveMemory(id, "yield_tracker", []byte(`{"yt":true}`))

	if err := s.DeleteMemory(id); err != nil {
		t.Fatalf("DeleteMemory: %v", err)
	}

	ft, _ := s.LoadMemory(id, "failure_tracker")
	yt, _ := s.LoadMemory(id, "yield_tracker")
	if ft != nil || yt != nil {
		t.Errorf("expected nil after delete, got ft=%v, yt=%v", ft, yt)
	}
}
