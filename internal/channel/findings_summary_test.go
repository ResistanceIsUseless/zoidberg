package channel

import (
	"strings"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// TestRenderFindingsSummary_RichLayout pins the structure of the
// chat-mode findings report. It builds a fixture that exercises all
// three signal tiers (high/surface/low) plus severity tagging and
// asserts the visible sections, sample values, and drill-down hint
// land in the rendered output. If any section title or sample value
// drops, this test catches it before the user sees a regressed
// summary in chat.
func TestRenderFindingsSummary_RichLayout(t *testing.T) {
	session := &store.Session{
		ID: "test-session", Target: "acme.example",
		Mode: "recon", Iteration: 12,
	}

	findings := []store.Finding{
		// High-signal: secrets (with severity), misconfigs, info disclosure
		{EntityType: "secret", Value: "AKIAEXAMPLEKEY", SourceTool: "gitleaks", Severity: "high"},
		{EntityType: "secret", Value: "AKIAOTHERKEY", SourceTool: "gitleaks", Severity: "high"},
		{EntityType: "misconfiguration", Value: "S3 bucket public read", SourceTool: "nuclei", Severity: "medium"},
		{EntityType: "info_disclosure", Value: "exposed .git/config", SourceTool: "feroxbuster", Severity: "low"},

		// Surface tier
		{EntityType: "subdomain", Value: "api.acme.example", SourceTool: "subfinder"},
		{EntityType: "subdomain", Value: "www.acme.example", SourceTool: "subfinder"},
		{EntityType: "ip", Value: "10.0.0.1", SourceTool: "dnsx"},
		{EntityType: "port", Value: "443", SourceTool: "naabu"},

		// Low-signal: should be rolled into "Other"
		{EntityType: "raw", Value: "noise", SourceTool: "x"},
		{EntityType: "fingerprint", Value: "fp1", SourceTool: "x"},
	}

	counts := []store.EntityCount{
		{EntityType: "secret", Count: 2},
		{EntityType: "misconfiguration", Count: 1},
		{EntityType: "info_disclosure", Count: 1},
		{EntityType: "subdomain", Count: 2},
		{EntityType: "ip", Count: 1},
		{EntityType: "port", Count: 1},
		{EntityType: "raw", Count: 1},
		{EntityType: "fingerprint", Count: 1},
	}

	out := renderFindingsSummary(session, findings, counts)

	mustContain(t, out, "Findings for `acme.example`")
	mustContain(t, out, "iteration 12")

	// Severity breakdown line.
	mustContain(t, out, "**By severity:**")
	mustContain(t, out, "high 2")
	mustContain(t, out, "medium 1")
	mustContain(t, out, "low 1")

	// Highlights section + sample values.
	mustContain(t, out, "**Highlights**")
	mustContain(t, out, "Secrets")
	mustContain(t, out, "AKIAEXAMPLEKEY")
	mustContain(t, out, "Misconfigurations")
	mustContain(t, out, "S3 bucket public read")
	mustContain(t, out, "Information disclosure")
	mustContain(t, out, "exposed .git/config")

	// Attack surface inventory + samples.
	mustContain(t, out, "**Attack surface**")
	mustContain(t, out, "2 subdomains")
	mustContain(t, out, "1 IPs")
	mustContain(t, out, "1 ports")
	mustContain(t, out, "api.acme.example")

	// Low-signal rolled-up line.
	mustContain(t, out, "**Other**")
	mustContain(t, out, "1 raw")
	mustContain(t, out, "1 fingerprint")

	// Drill-down hint.
	mustContain(t, out, "show <type>")
}

// TestRenderFindingsSummary_NoSeveritiesNoSection: a recon-only scan
// with no severity-tagged findings must not render an empty severity
// header.
func TestRenderFindingsSummary_NoSeveritiesNoSection(t *testing.T) {
	session := &store.Session{ID: "s", Target: "acme.example", Iteration: 1}
	findings := []store.Finding{
		{EntityType: "subdomain", Value: "api.acme.example", SourceTool: "subfinder"},
	}
	counts := []store.EntityCount{{EntityType: "subdomain", Count: 1}}

	out := renderFindingsSummary(session, findings, counts)
	if strings.Contains(out, "By severity") {
		t.Errorf("severity section rendered for severity-less findings:\n%s", out)
	}
	if !strings.Contains(out, "**Attack surface**") {
		t.Errorf("expected attack-surface section; got:\n%s", out)
	}
}

// TestRenderFindingsSummary_TruncatesLongValues guards the per-line
// runelimits in the highlights section so a single 5KB raw value
// can't blow the message past Discord's 2000-char limit.
func TestRenderFindingsSummary_TruncatesLongValues(t *testing.T) {
	long := strings.Repeat("X", 500)
	session := &store.Session{ID: "s", Target: "acme.example", Iteration: 1}
	findings := []store.Finding{
		{EntityType: "secret", Value: long, SourceTool: "x", Severity: "high"},
	}
	counts := []store.EntityCount{{EntityType: "secret", Count: 1}}

	out := renderFindingsSummary(session, findings, counts)
	// The highlight value cap is 110 runes; ensure the raw 500-char
	// blob did not survive verbatim.
	if strings.Contains(out, long) {
		t.Errorf("expected long highlight value to be truncated, but full string survived in:\n%s", out)
	}
	mustContain(t, out, "…")
}

// TestSampleValues_DedupsAndCaps verifies the helper used by the
// renderer collapses duplicate values (the findings table is dual-
// writeable, so identical values can appear twice) and respects the
// caller's cap.
func TestSampleValues_DedupsAndCaps(t *testing.T) {
	findings := []store.Finding{
		{Value: "a"}, {Value: "a"}, {Value: "b"},
		{Value: ""}, {Value: "  "}, // blanks are skipped
		{Value: "c"}, {Value: "d"}, {Value: "e"}, {Value: "f"},
	}
	got := sampleValues(findings, 3)
	want := []string{"a", "b", "c"}
	if len(got) != len(want) {
		t.Fatalf("len(sampleValues)=%d, want %d (got=%v)", len(got), len(want), got)
	}
	for i, v := range want {
		if got[i] != v {
			t.Errorf("sampleValues[%d]=%q, want %q", i, got[i], v)
		}
	}
}

// TestClassifyEntityType_UnknownIsLow ensures the low-signal default
// kicks in for entity types added by future parsers we haven't seen
// yet — keeps the chat output compact instead of polluting Highlights
// with mystery types.
func TestClassifyEntityType_UnknownIsLow(t *testing.T) {
	tier, label, _ := classifyEntityType("brand_new_type")
	if tier != tierLow {
		t.Errorf("unknown type tier = %v, want tierLow", tier)
	}
	if label != "brand_new_type" {
		t.Errorf("unknown label = %q, want passthrough", label)
	}
}

// mustContain is a small helper used across the gateway summary
// tests. Centralising it here avoids the verbose t.Errorf+stop pattern
// at every assertion site.
func mustContain(t *testing.T, body, sub string) {
	t.Helper()
	if !strings.Contains(body, sub) {
		t.Errorf("expected body to contain %q; got:\n%s", sub, body)
	}
}
