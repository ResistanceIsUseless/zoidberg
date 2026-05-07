package channel

import (
	"context"
	"fmt"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/resistanceisuseless/autotron"
)

// summarizeChainResult asks the chat LLM to produce a concise,
// user-facing summary of an autotron chain run. The full step-by-step
// markdown that FormatMarkdown would emit is verbose and repetitive
// (subfinder output reappears in dnsx/httpx as input echo, every step
// dumps raw stdout, etc.) — fine for an audit log, terrible for a chat
// channel. The summary keeps the chat tight and points users to the
// audit log + Neo4j for forensic detail.
//
// The function is best-effort by design:
//   - If router is nil (CLI/test contexts), returns empty + nil so the
//     caller falls through to FormatMarkdown.
//   - If the LLM call fails (rate limit, transient), returns empty +
//     the error; caller logs and falls back to FormatMarkdown.
//
// Never returns the raw markdown — that's the caller's job to render
// when this function declines.

// chainSummaryMaxBytesPerStep caps per-step stdout/stderr included in
// the LLM prompt. Set conservatively: subfinder against a busy domain
// can emit thousands of subdomains, and we'd rather lose tail entries
// than blow the model's context window. The truncation is communicated
// to the model so it doesn't claim "all results shown".
const chainSummaryMaxBytesPerStep = 4000

// chainSummarySystemPrompt steers the model toward the format we want.
// Explicit about:
//   - audience (operator who ran the chain in chat)
//   - what to surface (counts, novel/notable items, errors)
//   - what to suppress (raw lists, redundant input echoes, banner noise)
//   - format (compact markdown sections, no preamble)
const chainSummarySystemPrompt = `You are summarizing the output of a security recon chain for a security operator who just ran it in chat. The raw transcript below contains stdout/stderr from each step.

Produce a tight markdown summary with these sections (skip any that don't apply):

**Discovered**
- Bullet the most useful concrete findings: subdomain counts (and 5-10 most interesting names — prefer ones suggesting non-obvious infra like dev/stage/api/admin), resolved IPs that suggest hosting providers, services exposed, technologies detected, vulnerabilities found.

**Errors / gaps**
- Any step that failed, returned no output, or hit a tool-config issue. Quote the relevant stderr line.

**Suggested next steps**
- 1-3 concrete follow-up actions tied to what was discovered. Prefer chain names if you know them (recon-deep, scan-nuclei, technique-* chains).

Rules:
- Do NOT list every subdomain or every URL — the operator can query the graph for that. Show samples.
- Do NOT echo step stdin (subfinder output appears as dnsx/httpx input — don't repeat it).
- Do NOT add a "Summary:" preamble or "Here is..." filler. Start with the first section header.
- If a step was truncated in the transcript (marked "[truncated N bytes]"), note that the count may be a lower bound.`

// summarizeChainResult builds a compact transcript and asks the LLM
// for a curated summary. Returns ("", nil) when the router is unset
// so the caller knows to fall back to raw markdown rendering.
func summarizeChainResult(ctx context.Context, router *llm.Router, result *autotron.Result) (string, error) {
	if router == nil {
		return "", nil
	}
	if result == nil || len(result.Steps) == 0 {
		return "", nil
	}

	transcript := buildChainTranscript(result)
	resp, err := router.Complete(ctx, "chat", []llm.Message{
		{Role: "system", Content: chainSummarySystemPrompt},
		{Role: "user", Content: transcript},
	})
	if err != nil {
		return "", fmt.Errorf("llm summary: %w", err)
	}
	return strings.TrimSpace(resp.Content), nil
}

// buildChainTranscript renders the run result into a compact prompt
// payload. Each step is delimited by a header line so the model can
// associate output with the tool that produced it. Stdout is preferred
// over stderr but both are included for failed/empty steps so the
// model can describe errors accurately.
//
// Truncation is per-step (chainSummaryMaxBytesPerStep) and clearly
// marked so the model can caveat counts. A pathological 20-step chain
// with every step at the cap is ~80 KB of prompt — well within modern
// context windows but small enough that latency stays reasonable.
func buildChainTranscript(result *autotron.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Chain: %s\nTarget: %s\nElapsed: %s\nSteps: %d\n\n",
		result.Chain, result.Target, result.Elapsed, len(result.Steps))

	for i, step := range result.Steps {
		fmt.Fprintf(&b, "----- Step %d/%d: %s (tool=%s exit=%d duration=%s) -----\n",
			i+1, len(result.Steps), step.StepID, step.Tool, step.ExitCode, step.Duration)
		if step.Skipped {
			b.WriteString("[skipped by if-clause]\n\n")
			continue
		}
		if step.Err != nil {
			fmt.Fprintf(&b, "Runner error: %v\n", step.Err)
		}
		// Prefer stdout. For failed/empty steps include stderr so the
		// model has something to characterize the failure with.
		writeTruncated(&b, "stdout", step.Stdout)
		if step.ExitCode != 0 || len(step.Stdout) == 0 {
			writeTruncated(&b, "stderr", step.Stderr)
		}
		if len(step.Captured) > 0 {
			b.WriteString("captured:\n")
			for k, v := range step.Captured {
				fmt.Fprintf(&b, "  %s: %s\n", k, truncateString(v, 200))
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

// writeTruncated emits a labeled section, capping content at
// chainSummaryMaxBytesPerStep and noting the omitted byte count.
// Empty input writes nothing — keeps the transcript scannable.
func writeTruncated(b *strings.Builder, label string, content []byte) {
	if len(content) == 0 {
		return
	}
	if len(content) <= chainSummaryMaxBytesPerStep {
		fmt.Fprintf(b, "%s:\n%s\n", label, string(content))
		return
	}
	omitted := len(content) - chainSummaryMaxBytesPerStep
	fmt.Fprintf(b, "%s (truncated %d bytes):\n%s\n[truncated %d bytes]\n",
		label, omitted, string(content[:chainSummaryMaxBytesPerStep]), omitted)
}

// truncateString is the string-typed companion to writeTruncated for
// captured-value rendering. Captured values are typically short (a
// regex group from an HTTP body) so the cap is also short.
func truncateString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
