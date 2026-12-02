package dispatcher

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
)

// chainsDir resolves the real autotron chains directory relative
// to the zoidberg repo. Tests that need to LoadCatalog or
// Validate against shipped YAMLs use this so they exercise the
// actual contract operators see in production. Falls back with
// t.Skip when the sibling dir is missing (e.g. CI without the
// monorepo clone).
func chainsDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("../../../autotron/chains")
	if err != nil {
		t.Skipf("autotron chains dir unreachable: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "technique-jwt.yaml")); err != nil {
		t.Skipf("autotron technique-jwt.yaml missing: %v", err)
	}
	return dir
}

// TestLoadCatalog_TechniqueAndValidate confirms the catalog finds
// all the YAML files shipped in autotron under the two prefixes we
// expose to the Tier-2 proposer. If autotron renames or moves these
// chains, this test breaks loudly — which is what we want, because
// the proposer's prompt is built from this catalog.
func TestLoadCatalog_TechniqueAndValidate(t *testing.T) {
	cat, err := LoadCatalog(chainsDir(t), "technique-", "validate-")
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	if cat.Len() == 0 {
		t.Fatal("catalog empty — autotron chains missing?")
	}
	// Spot-check a couple of well-known chains and their inputs.
	jwt, ok := cat.Get("technique-jwt")
	if !ok {
		t.Fatal("expected technique-jwt in catalog")
	}
	wantKeys := []string{"url", "token", "auth_header"}
	for _, k := range wantKeys {
		if _, ok := jwt.Inputs[k]; !ok {
			t.Errorf("technique-jwt missing input %q (got %v)", k, jwt.Inputs)
		}
	}
	// validate-* should also be present.
	if _, ok := cat.Get("validate-rce"); !ok {
		t.Error("expected validate-rce in catalog")
	}
}

// TestLoadCatalog_RejectsEmptyDirAndPrefix covers the two
// programmer-error cases that should fail fast rather than silently
// returning an empty catalog (which would skip Tier-2 with no
// signal to the operator).
func TestLoadCatalog_RejectsEmptyArgs(t *testing.T) {
	if _, err := LoadCatalog("", "technique-"); err == nil {
		t.Error("expected error for empty dir")
	}
	if _, err := LoadCatalog(chainsDir(t)); err == nil {
		t.Error("expected error for empty prefix list")
	}
}

// TestCatalog_Validate covers the contract Tier-2 relies on for
// hallucination resistance:
//
//   - missing chain name → reject
//   - missing required input → reject
//   - all inputs present (even empty strings) → accept
//   - extra inputs → accept (chains tolerate unknown keys)
func TestCatalog_Validate(t *testing.T) {
	cat, err := LoadCatalog(chainsDir(t), "technique-")
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	tests := []struct {
		name    string
		inv     ChainInvocation
		wantErr string // substring; empty = expect nil
	}{
		{
			name:    "unknown chain",
			inv:     ChainInvocation{Name: "technique-prototype-pollution"},
			wantErr: "not in catalog",
		},
		{
			name: "jwt missing token",
			inv: ChainInvocation{
				Name:   "technique-jwt",
				Inputs: map[string]string{"url": "https://x", "auth_header": "Bearer"},
			},
			wantErr: "missing required inputs",
		},
		{
			name: "jwt all inputs present",
			inv: ChainInvocation{
				Name: "technique-jwt",
				Inputs: map[string]string{
					"url":         "https://x",
					"token":       "abc",
					"auth_header": "Bearer",
				},
			},
		},
		{
			name: "jwt with empty-string token still accepted",
			// The chain template guards `{{ if .Inputs.token }}`, so
			// empty is a valid choice. We reject only missing keys.
			inv: ChainInvocation{
				Name: "technique-jwt",
				Inputs: map[string]string{
					"url":         "https://x",
					"token":       "",
					"auth_header": "Bearer",
				},
			},
		},
		{
			name: "extra inputs ignored",
			inv: ChainInvocation{
				Name: "technique-jwt",
				Inputs: map[string]string{
					"url":         "https://x",
					"token":       "abc",
					"auth_header": "Bearer",
					"extra_junk":  "ignored",
				},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := cat.Validate(tc.inv)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Errorf("expected error containing %q, got nil", tc.wantErr)
				return
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q missing substring %q", err, tc.wantErr)
			}
		})
	}
}

// TestPathHints verifies the URL hint extraction the Tier-2 signal
// gatherer uses to bias URL ordering. Without this, the proposer
// would see URLs in arbitrary order and waste prompt budget on
// uninteresting static asset paths.
//
// Key invariant: matching is segment-based, not substring, so
// "oauth" doesn't double-fire as both "oauth" and "auth".
func TestPathHints(t *testing.T) {
	cases := []struct {
		url  string
		want []string
	}{
		{"https://api.example.com/oauth/authorize?client_id=x", []string{"oauth"}},
		{"https://x.example.com/login", []string{"login"}},
		{"https://x.example.com/admin/users", []string{"admin"}},
		{"https://x.example.com/api/v1/users", []string{"api"}},
		{"https://x.example.com/auth/callback", []string{"auth", "callback"}},
		{"https://x.example.com/static/logo.png", nil},
		{"https://x.example.com/", nil},
		{"not a url at all", nil},
	}
	for _, c := range cases {
		got := pathHints(c.url)
		// Sort both sides defensively so changes to pathHintTokens
		// ordering don't break the assertion.
		sort.Strings(got)
		want := append([]string(nil), c.want...)
		sort.Strings(want)
		if !equalStringSlice(got, want) {
			t.Errorf("pathHints(%q) = %v, want %v", c.url, got, c.want)
		}
	}
}

// TestHostMatchesTarget covers the suffix-boundary check that
// prevents notcbord.com matching target=cbord.com. Bugs here would
// pollute Tier-2 signals with URLs from unrelated hosts.
func TestHostMatchesTarget(t *testing.T) {
	cases := []struct {
		host, target string
		want         bool
	}{
		{"cbord.com", "cbord.com", true},
		{"api.cbord.com", "cbord.com", true},
		{"deep.sub.cbord.com", "cbord.com", true},
		{"notcbord.com", "cbord.com", false}, // suffix without dot
		{"cbordcom.io", "cbord.com", false},
		{"", "cbord.com", false},
		{"cbord.com", "", false},
		{"CBORD.COM", "cbord.com", true}, // case-insensitive
	}
	for _, c := range cases {
		if got := hostMatchesTarget(c.host, c.target); got != c.want {
			t.Errorf("hostMatchesTarget(%q, %q) = %v, want %v", c.host, c.target, got, c.want)
		}
	}
}

// TestNormalizeSignalHost mirrors the channel package's
// normalizeHost test — the dispatcher has its own copy on purpose
// (avoid cross-package import) so we pin it here independently.
func TestNormalizeSignalHost(t *testing.T) {
	cases := []struct{ in, want string }{
		{"example.com", "example.com"},
		{"EXAMPLE.com", "example.com"},
		{"https://example.com/path", "example.com"},
		{"https://example.com:8443/x", "example.com"},
		{"  example.com  ", "example.com"},
		{"", ""},
	}
	for _, c := range cases {
		if got := normalizeSignalHost(c.in); got != c.want {
			t.Errorf("normalizeSignalHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestSortURLSignals locks in the priority ordering the proposer
// sees. URLs with path hints come first, then URLs with query
// params, then everything else. Within each band insertion order
// is preserved (stable sort).
func TestSortURLSignals(t *testing.T) {
	in := []URLSignal{
		{URL: "https://x/plain", PathHints: nil, HasQueryParams: false},
		{URL: "https://x/api/users", PathHints: []string{"api"}},
		{URL: "https://x/search?q=1", HasQueryParams: true},
		{URL: "https://x/static", PathHints: nil},
		{URL: "https://x/oauth/token", PathHints: []string{"oauth"}},
	}
	sortURLSignals(in)
	gotURLs := make([]string, len(in))
	for i, u := range in {
		gotURLs[i] = u.URL
	}
	want := []string{
		"https://x/api/users",    // hints
		"https://x/oauth/token",  // hints
		"https://x/search?q=1",   // query params
		"https://x/plain",        // nothing
		"https://x/static",       // nothing
	}
	if !equalStringSlice(gotURLs, want) {
		t.Errorf("sortURLSignals order:\n got: %v\nwant: %v", gotURLs, want)
	}
}

// TestRunTier2_ProposerNilSkipsCleanly confirms Tier-2 is a no-op
// when the proposer hook isn't wired. This is the default rollout
// state — Tier 1 ships first, Tier 2 wires in solverrunner later.
// Without this guarantee, callers without a proposer would see a
// spurious "tier-2 skipped" warning every session.
func TestRunTier2_ProposerNilSkipsCleanly(t *testing.T) {
	var events []agent.Event
	var mu sync.Mutex
	s := sharedScope{
		logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
		emit: func(e agent.Event) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, e)
		},
		graph: nil, // doesn't matter, proposer-nil short-circuits first
	}
	names, err := runTier2(context.Background(), Config{}, s)
	if err != nil {
		t.Errorf("expected nil err with no proposer, got %v", err)
	}
	if names != nil {
		t.Errorf("expected nil chain names, got %v", names)
	}
	if len(events) != 0 {
		t.Errorf("expected no events emitted, got %d", len(events))
	}
}

// TestRunTier2_RequiresGraphForSignals confirms the early-out when
// Neo4j is unavailable: we can't gather signals without a graph,
// and the proposer would have no context to act on, so we skip
// with a non-fatal error.
func TestRunTier2_RequiresGraphForSignals(t *testing.T) {
	s := sharedScope{
		logger: slog.Default(),
		emit:   func(agent.Event) {},
		graph:  nil,
	}
	cfg := Config{
		ProposeFollowups: func(context.Context, Signals, Catalog) ([]ChainInvocation, error) {
			t.Fatal("proposer must not be called when graph is nil")
			return nil, nil
		},
	}
	_, err := runTier2(context.Background(), cfg, s)
	if err == nil || !strings.Contains(err.Error(), "neo4j") {
		t.Errorf("expected neo4j-unavailable error, got %v", err)
	}
}

// TestSelectInvocations exercises the validation + cap logic the
// Tier-2 executor uses to filter proposer output before execution.
// This is the hallucination-resistance layer — a chatty LLM that
// proposes 8 chains with 2 fake names and 1 missing-input should
// get filtered to the valid ones (capped at max). Pure function,
// no I/O, so we cover edge cases cheaply.
func TestSelectInvocations(t *testing.T) {
	cat, err := LoadCatalog(chainsDir(t), "technique-", "validate-")
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	jwtInputs := map[string]string{"url": "https://x", "token": "abc", "auth_header": "Bearer"}
	ssrfInputs := map[string]string{"url": "https://x", "param": "u", "callback": "https://oob"}
	idorInputs := map[string]string{"url": "https://x", "own_id": "1", "auth_header": "Bearer", "id_param": "id"}

	t.Run("all valid, under cap", func(t *testing.T) {
		accepted, dropped := selectInvocations(cat, []ChainInvocation{
			{Name: "technique-jwt", Inputs: jwtInputs},
			{Name: "technique-ssrf-deep", Inputs: ssrfInputs},
		}, 3)
		if len(accepted) != 2 {
			t.Errorf("accepted=%d, want 2", len(accepted))
		}
		if len(dropped) != 0 {
			t.Errorf("dropped=%v, want none", dropped)
		}
	})

	t.Run("mixed valid + invalid; cap respected", func(t *testing.T) {
		// Proposer returns 5: two valid → accepted, two invalid →
		// dropped, third valid hits the cap of 2 and is left
		// behind (not dropped, just unprocessed when cap reached
		// after fillup).
		accepted, dropped := selectInvocations(cat, []ChainInvocation{
			{Name: "technique-jwt", Inputs: jwtInputs},                           // ok
			{Name: "technique-totally-fake"},                                     // unknown
			{Name: "technique-ssrf-deep", Inputs: ssrfInputs},                    // ok → fills cap
			{Name: "technique-idor-deep", Inputs: idorInputs},                    // ok but capped out
			{Name: "technique-jwt", Inputs: map[string]string{"url": "x"}},       // missing inputs
		}, 2)
		if len(accepted) != 2 {
			t.Errorf("accepted=%d, want 2 (cap)", len(accepted))
		}
		// Only the one chain processed-and-rejected before cap
		// should appear in dropped. The 4th (technique-idor-deep)
		// hits the cap on the next loop iteration and is never
		// examined.
		if len(dropped) != 1 {
			t.Errorf("dropped count = %d, want 1: %v", len(dropped), dropped)
		}
		if len(dropped) > 0 && !strings.Contains(dropped[0].reason, "not in catalog") {
			t.Errorf("expected drop reason to mention catalog, got %q", dropped[0].reason)
		}
	})

	t.Run("empty name is rejected with clear reason", func(t *testing.T) {
		_, dropped := selectInvocations(cat, []ChainInvocation{
			{Name: ""},
			{Name: "   "},
		}, 3)
		if len(dropped) != 2 {
			t.Errorf("expected both empty-name invocations dropped, got %d", len(dropped))
		}
		for _, d := range dropped {
			if !strings.Contains(d.reason, "empty") {
				t.Errorf("expected 'empty' in reason, got %q", d.reason)
			}
		}
	})

	t.Run("zero cap falls back to defaultMaxFollowups", func(t *testing.T) {
		accepted, _ := selectInvocations(cat, []ChainInvocation{
			{Name: "technique-jwt", Inputs: jwtInputs},
		}, 0)
		if len(accepted) != 1 {
			t.Errorf("expected zero cap to default-fall-through and accept the one valid, got %d", len(accepted))
		}
	})

	t.Run("inputs and reason threaded onto invocation", func(t *testing.T) {
		accepted, _ := selectInvocations(cat, []ChainInvocation{
			{Name: "technique-jwt", Inputs: jwtInputs, Reason: "JWT bearer detected"},
		}, 3)
		if len(accepted) != 1 {
			t.Fatalf("accepted=%d", len(accepted))
		}
		if accepted[0].reason != "JWT bearer detected" {
			t.Errorf("reason not preserved, got %q", accepted[0].reason)
		}
		if accepted[0].inputs["token"] != "abc" {
			t.Errorf("inputs not preserved, got %v", accepted[0].inputs)
		}
		if accepted[0].chain.Name != "technique-jwt" {
			t.Errorf("chain not threaded, got %q", accepted[0].chain.Name)
		}
	})
}

// equalStringSlice avoids reflect.DeepEqual nil-vs-empty-slice
// surprises in the small comparisons above.
func equalStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
