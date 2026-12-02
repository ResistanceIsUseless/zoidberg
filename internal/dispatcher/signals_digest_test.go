package dispatcher

import (
	"strings"
	"testing"

	"github.com/resistanceisuseless/autotron/graph"
)

// TestSignalsDigest_StableUnderReordering proves that two snapshots
// with identical content but different slice orderings produce the
// same digest. This is the property the Tier-2/3 loop relies on:
// Neo4j's MATCH ordering isn't guaranteed across calls, and we'd
// false-positive on "signals changed" if the digest depended on
// slice order.
func TestSignalsDigest_StableUnderReordering(t *testing.T) {
	a := Signals{
		Findings: []graph.FindingSummary{
			{ID: "fa"}, {ID: "fb"}, {ID: "fc"},
		},
		URLs: []URLSignal{
			{URL: "https://x.test/a"}, {URL: "https://x.test/b"},
		},
		Technologies: []TechSignal{
			{Name: "Jenkins", Version: "2.0"}, {Name: "Jetty", Version: "9.4"},
		},
		Services: []ServiceSignal{
			{FQDN: "x.test", Port: 80}, {FQDN: "x.test", Port: 443},
		},
	}
	b := Signals{
		Findings: []graph.FindingSummary{
			{ID: "fc"}, {ID: "fa"}, {ID: "fb"},
		},
		URLs: []URLSignal{
			{URL: "https://x.test/b"}, {URL: "https://x.test/a"},
		},
		Technologies: []TechSignal{
			{Name: "Jetty", Version: "9.4"}, {Name: "Jenkins", Version: "2.0"},
		},
		Services: []ServiceSignal{
			{FQDN: "x.test", Port: 443}, {FQDN: "x.test", Port: 80},
		},
	}
	if signalsDigest(a) != signalsDigest(b) {
		t.Fatalf("digest must be stable under reordering: %s vs %s",
			signalsDigest(a), signalsDigest(b))
	}
}

// TestSignalsDigest_ChangesOnNewFinding confirms that adding a
// single Finding (the canonical "iteration N produced new evidence"
// signal) flips the digest. Without this, Tier-3 would never
// detect that capture-derived findings warrant another proposer
// pass.
func TestSignalsDigest_ChangesOnNewFinding(t *testing.T) {
	base := Signals{
		Findings: []graph.FindingSummary{{ID: "fa"}},
		URLs:     []URLSignal{{URL: "https://x.test/"}},
	}
	with := Signals{
		Findings: []graph.FindingSummary{{ID: "fa"}, {ID: "fb-new"}},
		URLs:     []URLSignal{{URL: "https://x.test/"}},
	}
	if signalsDigest(base) == signalsDigest(with) {
		t.Fatal("digest must change when a new finding appears")
	}
}

// TestSignalsDigest_ChangesOnVersionBump catches the case where a
// rerun of httpx -tech-detect upgrades a known technology's
// version (e.g. "Jenkins 2.0" → "Jenkins 2.541.2"). The proposer
// keys CVE picks off Technology.Version, so a version change is
// material loop input even when finding count is unchanged.
func TestSignalsDigest_ChangesOnVersionBump(t *testing.T) {
	a := Signals{Technologies: []TechSignal{{Name: "Jenkins", Version: "2.0"}}}
	b := Signals{Technologies: []TechSignal{{Name: "Jenkins", Version: "2.541.2"}}}
	if signalsDigest(a) == signalsDigest(b) {
		t.Fatal("digest must change when a tech version bumps")
	}
}

// TestSignalsDigest_EmptyIsEmptyString locks in the contract the
// loop driver depends on: an empty Signals (no findings, no URLs,
// no techs, no services) hashes to "" so iteration-1 with prior=""
// always proceeds (vs. accidentally matching a deterministic
// hash-of-empty-strings and short-circuiting before the proposer
// even sees the empty graph).
func TestSignalsDigest_EmptyIsEmptyString(t *testing.T) {
	if got := signalsDigest(Signals{}); got != "" {
		t.Fatalf("expected empty string for empty signals, got %q", got)
	}
}

// TestSignalsDigest_LengthAndPrefix sanity-checks the output shape:
// a 16-char lowercase hex string (sha256 truncated). Defensive — a
// future change that switches the hash algo or trim length should
// be a deliberate decision, not an accidental consequence of a
// refactor.
func TestSignalsDigest_LengthAndPrefix(t *testing.T) {
	got := signalsDigest(Signals{
		Findings: []graph.FindingSummary{{ID: "fa"}},
	})
	if len(got) != 16 {
		t.Fatalf("expected 16-char digest, got %q (len=%d)", got, len(got))
	}
	for _, c := range got {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Fatalf("digest must be lowercase hex, got %q", got)
		}
	}
}

// TestSignalsDigest_FindingIDOnly verifies findings are hashed by
// ID alone and not Title/Severity. Title churn (e.g. nuclei
// updating template wording) shouldn't flap the digest — only
// genuine new-finding-ID growth should.
func TestSignalsDigest_FindingIDOnly(t *testing.T) {
	a := Signals{Findings: []graph.FindingSummary{
		{ID: "fa", Title: "old wording", Severity: "low"},
	}}
	b := Signals{Findings: []graph.FindingSummary{
		{ID: "fa", Title: "completely different wording", Severity: "high"},
	}}
	if signalsDigest(a) != signalsDigest(b) {
		t.Fatal("digest must ignore finding title/severity churn")
	}
}
