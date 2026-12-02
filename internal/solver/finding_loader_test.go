package solver

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func TestReadAuditFindingsMapsVRTAndLegacyRecords(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "findings.jsonl")
	content := `{"target":"https://example.com/fetch","vrt_category":"server_security_misconfiguration.ssrf.internal","title":"SSRF"}` + "\n" +
		`{"class":"SQL injection","url":"https://example.com/search","parameter":"q","method":"POST"}` + "\n" +
		`{"target":"https://example.com/other","vrt_category":"unknown.category"}` + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write findings: %v", err)
	}

	findings, err := readAuditFindings(dir, slog.Default())
	if err != nil {
		t.Fatalf("readAuditFindings: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
	if findings[0].Class != "ssrf" || findings[0].URL != "https://example.com/fetch" {
		t.Errorf("VRT finding mapped incorrectly: %+v", findings[0])
	}
	if findings[1].Class != "sqli" || findings[1].URL != "https://example.com/search" ||
		findings[1].Param != "q" || findings[1].Method != "POST" {
		t.Errorf("legacy finding mapped incorrectly: %+v", findings[1])
	}
}

func TestReadAuditFindingsMissingFileIsEmpty(t *testing.T) {
	findings, err := readAuditFindings(t.TempDir(), slog.Default())
	if err != nil {
		t.Fatalf("readAuditFindings: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("got %d findings, want none", len(findings))
	}
}

func TestMergeFindingsDeduplicatesRecords(t *testing.T) {
	first := Finding{Class: "SSRF", URL: "https://example.com/fetch", Param: "url", Method: "GET"}
	duplicate := Finding{Class: "ssrf", URL: "https://example.com/fetch", Param: "url", Method: "get"}
	additional := Finding{Class: "xss", URL: "https://example.com/search", Param: "q"}

	got := mergeFindings([]Finding{first}, []Finding{duplicate, additional})
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(got), got)
	}
	if got[0].Class != first.Class || got[0].URL != first.URL ||
		got[1].Class != additional.Class || got[1].URL != additional.URL {
		t.Fatalf("merged findings = %+v, want first and additional", got)
	}
}
