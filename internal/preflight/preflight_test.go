package preflight

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/resistanceisuseless/autotron"
)

func TestExtractRoster_ParsesSubfinderAndHttpx(t *testing.T) {
	r := autotron.Result{Steps: []autotron.StepResult{
		{StepID: "subfinder", Stdout: []byte("api.example.com\nwww.example.com\n#comment\napi.example.com\n")},
		{StepID: "httpx", Stdout: []byte(`{"url":"https://www.example.com","status_code":200,"title":"Home","tech":["nginx","cloudflare"]}
{"url":"https://api.example.com","status_code":401}
not-json
{"url":"","status_code":200}
`)},
		{StepID: "unknown_step", Stdout: []byte("ignored")},
	}}
	subs, urls := extractRoster(r, "example.com")
	if len(subs) != 2 {
		t.Errorf("subs=%d want 2 (dedup)", len(subs))
	}
	if subs[0] != "api.example.com" || subs[1] != "www.example.com" {
		t.Errorf("subs not sorted: %v", subs)
	}
	if len(urls) != 2 {
		t.Errorf("urls=%d want 2 (skip empty + non-json)", len(urls))
	}
	if urls[0].URL != "https://www.example.com" || urls[0].Tech[0] != "nginx" {
		t.Errorf("first url parsed wrong: %+v", urls[0])
	}
}

func TestExtractRoster_EmptySubfinderFallsBackToTarget(t *testing.T) {
	r := autotron.Result{Steps: []autotron.StepResult{
		{StepID: "subfinder", Stdout: []byte("")},
	}}
	subs, _ := extractRoster(r, "example.com")
	if len(subs) != 1 || subs[0] != "example.com" {
		t.Fatalf("expected fallback to apex, got %v", subs)
	}
}

func TestClassifyEndpoint_Priorities(t *testing.T) {
	cases := []struct {
		h    httpxLine
		want string
	}{
		{httpxLine{StatusCode: 200, Tech: []string{"nginx"}}, "high"},
		{httpxLine{StatusCode: 200}, "medium"},
		{httpxLine{StatusCode: 0}, "medium"},
		{httpxLine{StatusCode: 404}, "low"},
		{httpxLine{StatusCode: 301}, "low"},
		{httpxLine{StatusCode: 500}, "low"},
	}
	for _, c := range cases {
		if got := classifyEndpoint(c.h); got != c.want {
			t.Errorf("classifyEndpoint(%+v)=%q want %q", c.h, got, c.want)
		}
	}
}

func TestBuildSeed_StableLayout(t *testing.T) {
	subs := []string{"api.example.com"}
	urls := []httpxLine{
		{URL: "https://www.example.com", StatusCode: 200, Title: "Welcome", Tech: []string{"nginx"}},
	}
	recs := buildSeed(subs, urls)
	if len(recs) != 2 {
		t.Fatalf("recs=%d want 2", len(recs))
	}
	if recs[0].Type != "subdomain" || recs[0].Value != "api.example.com" || recs[0].Source != "preflight:subfinder" {
		t.Errorf("subdomain rec wrong: %+v", recs[0])
	}
	if recs[1].Type != "endpoint" || recs[1].Priority != "high" {
		t.Errorf("endpoint rec wrong: %+v", recs[1])
	}
	if !strings.Contains(recs[1].Value, "tech=nginx") || !strings.Contains(recs[1].Value, "[200]") {
		t.Errorf("endpoint value missing markers: %q", recs[1].Value)
	}
}

func TestWriteSeed_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "seed.jsonl") // sub dir tests MkdirAll
	recs := []seedRecord{
		{Type: "subdomain", Value: "api.example.com", Priority: "medium", Source: "preflight:subfinder"},
	}
	if err := writeSeed(path, recs); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got seedRecord
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &got); err != nil {
		t.Fatalf("decode: %v (raw=%s)", err, data)
	}
	if got.Value != "api.example.com" {
		t.Errorf("round-trip lost value: %+v", got)
	}
}

func TestRun_RejectsMissingFields(t *testing.T) {
	_, err := Run(context.Background(), Config{ChainPath: "x", SeedPath: "y"})
	if err == nil || !strings.Contains(err.Error(), "target") {
		t.Fatalf("expected target-required error, got %v", err)
	}
	_, err = Run(context.Background(), Config{Target: "x", SeedPath: "y"})
	if err == nil || !strings.Contains(err.Error(), "chain") {
		t.Fatalf("expected chain-required error, got %v", err)
	}
	_, err = Run(context.Background(), Config{Target: "x", ChainPath: "y"})
	if err == nil || !strings.Contains(err.Error(), "seed") {
		t.Fatalf("expected seed-required error, got %v", err)
	}
}

// TestRun_AppliesDefaultTimeout verifies that a zero Timeout falls
// back to defaultTimeout rather than instantly cancelling.
func TestRun_AppliesDefaultTimeout(t *testing.T) {
	c := Config{Target: "x", ChainPath: "/nonexistent/chain.yaml", SeedPath: "/tmp/x"}
	if c.Timeout != 0 {
		t.Fatal("test setup: Timeout should be zero")
	}
	_, err := Run(context.Background(), c)
	// We expect a load-chain error, not a context-deadline error.
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "load chain") {
		t.Fatalf("wrong error path (timeout shouldn't fire): %v", err)
	}
	// Sanity: the elapsed time before failing is much less than
	// defaultTimeout.
	start := time.Now()
	_, _ = Run(context.Background(), c)
	if time.Since(start) > defaultTimeout {
		t.Fatal("default timeout fired when it shouldn't have")
	}
}

func TestSummarizeSteps_PreservesOrderAndFields(t *testing.T) {
	steps := []autotron.StepResult{
		{StepID: "subfinder", Tool: "subfinder", Duration: 121800 * time.Millisecond, Stdout: []byte("a.com\nb.com\n"), ExitCode: 0},
		{StepID: "dnsx", Tool: "dnsx", Duration: 5 * time.Second, Stdout: []byte("a.com [1.2.3.4]\n"), ExitCode: 0},
		{StepID: "httpx", Tool: "httpx", Skipped: true},
	}
	got := summarizeSteps(steps)
	if len(got) != 3 {
		t.Fatalf("expected 3 timings, got %d", len(got))
	}
	if got[0].StepID != "subfinder" || got[0].Duration != 121800*time.Millisecond || got[0].BytesOut != 12 {
		t.Fatalf("subfinder timing wrong: %+v", got[0])
	}
	if got[2].StepID != "httpx" || !got[2].Skipped {
		t.Fatalf("httpx skipped flag lost: %+v", got[2])
	}
}

func TestSummarizeSteps_CapturesError(t *testing.T) {
	steps := []autotron.StepResult{
		{StepID: "subfinder", Tool: "subfinder", ExitCode: 1, Err: errFake("binary not found on PATH")},
	}
	got := summarizeSteps(steps)
	if len(got) != 1 || got[0].Err != "binary not found on PATH" {
		t.Fatalf("err not stringified: %+v", got)
	}
}

func TestSummarizeSteps_NilEmpty(t *testing.T) {
	if got := summarizeSteps(nil); got != nil {
		t.Fatalf("nil input must return nil, got %v", got)
	}
	if got := summarizeSteps([]autotron.StepResult{}); got != nil {
		t.Fatalf("empty slice must return nil, got %v", got)
	}
}

type fakeErr string

func (e fakeErr) Error() string { return string(e) }

func errFake(s string) error { return fakeErr(s) }
