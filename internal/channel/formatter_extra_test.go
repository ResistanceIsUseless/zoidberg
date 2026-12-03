package channel

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

func TestFormatFindingLine_RendersSeverityToolValidator(t *testing.T) {
	f := store.Finding{
		EntityType: "vuln",
		Value:      "Reflected XSS in /search?q",
		SourceTool: "nuclei",
		Confidence: "high",
		Severity:   "high",
		Metadata:   `{"validator_status":"tp","validator_confidence":0.9}`,
	}
	got := formatFindingLine(f)
	for _, want := range []string{"[HIGH]", "vuln:", "Reflected XSS", "nuclei", "conf=high", "tp"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

func TestValidatorVerdictFromMetadata_Variants(t *testing.T) {
	cases := map[string]string{
		"":                                              "",
		`{}`:                                            "",
		`{"other":"x"}`:                                 "",
		`{"validator_status":"tp"}`:                     "tp",
		`{"validator_status":"FP"}`:                     "fp",
		`{"a":1,"validator_status":"tp","b":2}`:         "tp",
		`{"validator_status":"unknown"}`:                "",
		`{"validator_status":""}`:                       "",
	}
	for in, want := range cases {
		if got := validatorVerdictFromMetadata(in); got != want {
			t.Errorf("input=%q got=%q want=%q", in, got, want)
		}
	}
}

func TestSortBySeverity_OrdersHighestFirst(t *testing.T) {
	fs := []store.Finding{
		{Severity: "info"},
		{Severity: "critical"},
		{Severity: "low"},
		{Severity: ""},
		{Severity: "high"},
		{Severity: "medium"},
	}
	sortBySeverity(fs)
	want := []string{"critical", "high", "medium", "low", "info", ""}
	for i, w := range want {
		if fs[i].Severity != w {
			t.Errorf("position %d: got %q want %q (full=%v)", i, fs[i].Severity, w, fs)
		}
	}
}

func TestTruncateForChat(t *testing.T) {
	if got := truncateForChat("abc", 10); got != "abc" {
		t.Errorf("short: got %q", got)
	}
	got := truncateForChat("abcdefghij", 5)
	if got != "abcd…" {
		t.Errorf("long: got %q", got)
	}
}

// Silence "imported and not used" if time stays unused.
var _ = time.Now

// TestReadRecentFindingsJSONL_PlaybookShape covers the fallback path
// used when the playbook writes findings directly to findings.jsonl
// without populating the DB. Each record should map onto a synthetic
// store.Finding so the same formatFindingLine renderer applies.
func TestReadRecentFindingsJSONL_PlaybookShape(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/findings.jsonl"
	body := `{"ts":null,"severity":"medium","title":"CORS Wildcard","target":"https://get.cbord.com","source_tool":"nuclei","confidence":"high","validator_status":"tp","validator_reason":"confirmed","validator_confidence":0.88}` + "\n" +
		`{"ts":null,"severity":"low","title":"HSTS Missing","target":"https://x.example"}` + "\n" +
		`{"not_a_finding":true}` + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	got := readRecentFindingsJSONL(dir, time.Time{})
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2 (full=%+v)", len(got), got)
	}

	// First record: full payload, validator verdict embedded.
	rendered := formatFindingLine(got[0])
	for _, want := range []string{"[MEDIUM]", "CORS Wildcard", "get.cbord.com", "nuclei", "conf=high", "tp"} {
		if !contains(rendered, want) {
			t.Errorf("first record missing %q in %q", want, rendered)
		}
	}

	// Second record: no validator info; line should still render.
	rendered2 := formatFindingLine(got[1])
	for _, want := range []string{"[LOW]", "HSTS Missing", "x.example"} {
		if !contains(rendered2, want) {
			t.Errorf("second record missing %q in %q", want, rendered2)
		}
	}
}

// TestReadRecentFindingsJSONL_MtimeShortCircuit ensures we don't
// re-scan the entire findings.jsonl every batch tick when nothing has
// been appended since the batch armed.
func TestReadRecentFindingsJSONL_MtimeShortCircuit(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/findings.jsonl"
	if err := os.WriteFile(path, []byte(`{"severity":"high","title":"old"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	// since = far in the future relative to file mtime.
	future := time.Now().Add(10 * time.Minute)
	got := readRecentFindingsJSONL(dir, future)
	if len(got) != 0 {
		t.Errorf("expected mtime-based short-circuit, got %d findings", len(got))
	}
}

// helper to keep formatter_extra_test.go self-contained (the package's
// other test files may not import strings.Contains directly in scope).
func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// TestReadFindingsJSONLForTarget_FiltersAndRenders ensures the
// "show findings" fallback used by handleQuery returns only records
// matching the session's target hostname. Without this, a query like
// "show findings for cbord.com" would also surface findings from
// previous campuscloud sessions in the shared findings.jsonl.
func TestReadFindingsJSONLForTarget_FiltersAndRenders(t *testing.T) {
	dir := t.TempDir()
	body := `{"severity":"medium","title":"CORS Wildcard","target":"https://get.cbord.com"}` + "\n" +
		`{"severity":"low","title":"HSTS Missing","target":"https://liquidfiles.cbord.com"}` + "\n" +
		`{"severity":"high","title":"Old Campuscloud Issue","target":"https://x.campuscloud.io"}` + "\n"
	if err := os.WriteFile(dir+"/findings.jsonl", []byte(body), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	got := readFindingsJSONLForTarget(dir, "cbord.com", "")
	if len(got) != 2 {
		t.Fatalf("got %d findings filtered by cbord.com, want 2", len(got))
	}
	for _, f := range got {
		if !contains(f.Value, "cbord.com") {
			t.Errorf("non-matching record leaked into filtered output: %s", f.Value)
		}
	}

	// Empty filter returns everything.
	all := readFindingsJSONLForTarget(dir, "", "")
	if len(all) != 3 {
		t.Errorf("empty filter: got %d, want 3", len(all))
	}
}

// TestReadFindingsJSONLForTarget_SessionIDGate documents the
// session-id filtering rule that prevents cross-session
// contamination — the bug behind the live cbhzdev.com run where 4
// historical findings from prior "stdio" Claude-MCP sessions were
// displayed as if they belonged to a new dispatcher session that
// actually produced zero findings.
//
// Contract:
//   - Records with a matching session_id pass through.
//   - Records with a non-matching session_id are dropped.
//   - Records with NO session_id are dropped when a session-id
//     filter is active (can't be safely attributed to this run).
//   - Empty session-id filter disables the gate entirely
//     (back-compat for ad-hoc queries without a session anchor).
func TestReadFindingsJSONLForTarget_SessionIDGate(t *testing.T) {
	dir := t.TempDir()
	body := `{"severity":"high","title":"Current Run Finding","target":"https://x.example.com","session_id":"current-uuid"}` + "\n" +
		`{"severity":"low","title":"Old Run Finding","target":"https://x.example.com","session_id":"stdio"}` + "\n" +
		`{"severity":"low","title":"Anonymous Record","target":"https://x.example.com"}` + "\n"
	if err := os.WriteFile(dir+"/findings.jsonl", []byte(body), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	scoped := readFindingsJSONLForTarget(dir, "example.com", "current-uuid")
	if len(scoped) != 1 {
		t.Fatalf("session-scoped: got %d, want 1 (only current run)", len(scoped))
	}
	if !contains(scoped[0].Value, "Current Run Finding") {
		t.Errorf("expected current-run finding, got %s", scoped[0].Value)
	}

	unscoped := readFindingsJSONLForTarget(dir, "example.com", "")
	if len(unscoped) != 3 {
		t.Errorf("unscoped: got %d, want 3 (back-compat: no session filter)", len(unscoped))
	}
}
