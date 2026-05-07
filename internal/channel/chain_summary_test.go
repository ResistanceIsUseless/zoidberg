package channel

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/resistanceisuseless/autotron"
)

// TestSummarizeChainResultNilRouterFallsThrough asserts the contract
// the chains.go caller relies on: a nil router returns ("", nil) so
// the caller knows to render raw markdown without an error log.
func TestSummarizeChainResultNilRouterFallsThrough(t *testing.T) {
	got, err := summarizeChainResult(context.Background(), nil, &autotron.Result{
		Chain: "test", Steps: []autotron.StepResult{{StepID: "s1"}},
	})
	if err != nil {
		t.Fatalf("expected no error with nil router, got %v", err)
	}
	if got != "" {
		t.Fatalf("expected empty summary with nil router, got %q", got)
	}
}

// TestSummarizeChainResultEmptyResultFallsThrough mirrors the above
// for the no-steps case. A chain that aborted before the first step
// has nothing to summarize and shouldn't burn an LLM call.
func TestSummarizeChainResultEmptyResultFallsThrough(t *testing.T) {
	got, err := summarizeChainResult(context.Background(), nil, &autotron.Result{Chain: "empty"})
	if err != nil || got != "" {
		t.Fatalf("expected (empty, nil) for no-step result, got (%q, %v)", got, err)
	}
}

// TestBuildChainTranscriptFormat verifies the prompt payload contains
// the per-step framing the system prompt references (step header, exit
// code, stdout/stderr labels, truncation marker). If this format
// changes without updating chainSummarySystemPrompt the model loses
// the reference points it's been told to use, so the test is paranoid
// about exact substrings.
func TestBuildChainTranscriptFormat(t *testing.T) {
	result := &autotron.Result{
		Chain:   "recon-basic",
		Target:  "example.com",
		Elapsed: 5 * time.Second,
		Steps: []autotron.StepResult{
			{
				StepID:   "subfinder",
				Tool:     "subfinder",
				Stdout:   []byte("a.example.com\nb.example.com\n"),
				ExitCode: 0,
				Duration: 2 * time.Second,
			},
			{
				StepID:   "httpx",
				Tool:     "httpx",
				Stderr:   []byte("Error: No such option: -s"),
				ExitCode: 2,
				Duration: 1 * time.Second,
			},
		},
	}

	got := buildChainTranscript(result)

	for _, want := range []string{
		"Chain: recon-basic",
		"Target: example.com",
		"Step 1/2: subfinder (tool=subfinder exit=0",
		"a.example.com",
		"Step 2/2: httpx (tool=httpx exit=2",
		"Error: No such option: -s",
		"stderr", // failed step must include stderr label
	} {
		if !strings.Contains(got, want) {
			t.Errorf("transcript missing %q\n--- got ---\n%s", want, got)
		}
	}
}

// TestBuildChainTranscriptTruncatesLargeStdout asserts the per-step
// cap fires AND emits a marker the system prompt references
// ("[truncated N bytes]"). Without the marker the model would silently
// over-claim ("found 50 subdomains") on a chain that actually found
// thousands.
func TestBuildChainTranscriptTruncatesLargeStdout(t *testing.T) {
	huge := strings.Repeat("x", chainSummaryMaxBytesPerStep+500)
	result := &autotron.Result{
		Chain: "c",
		Steps: []autotron.StepResult{
			{StepID: "big", Tool: "subfinder", Stdout: []byte(huge), ExitCode: 0},
		},
	}

	got := buildChainTranscript(result)
	if !strings.Contains(got, "[truncated 500 bytes]") {
		t.Fatalf("expected truncation marker; got tail:\n%s", tailBytes(got, 200))
	}
	// The truncated body must NOT contain the full huge string —
	// otherwise the cap is a lie.
	if strings.Count(got, "x") > chainSummaryMaxBytesPerStep+10 {
		t.Fatalf("stdout exceeded cap; got %d x's", strings.Count(got, "x"))
	}
}

// TestBuildChainTranscriptIncludesCaptured confirms capture rules
// (used by technique/validate chains) make it into the prompt so the
// model can describe PoC verification results even though those
// chains don't yet persist Findings to Neo4j.
func TestBuildChainTranscriptIncludesCaptured(t *testing.T) {
	result := &autotron.Result{
		Chain: "validate-xss",
		Steps: []autotron.StepResult{
			{
				StepID:   "inject",
				Tool:     "http",
				Stdout:   []byte("HTTP 200 OK\n<html>...</html>"),
				ExitCode: 0,
				Captured: map[string]string{
					"reflected": "<zoidexamplexss>",
				},
			},
		},
	}

	got := buildChainTranscript(result)
	if !strings.Contains(got, "captured:") || !strings.Contains(got, "reflected:") {
		t.Fatalf("captured section missing\n%s", got)
	}
}

// tailBytes returns the last n bytes of s, used for clipping debug
// output in test failure messages. Renamed from `tail` to avoid
// colliding with formatter_test.go's helper of the same name.
func tailBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
