package channel

import (
	"fmt"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// FormatEvent converts an agent event into an OutboundMessage for the given
// conversation. Returns nil if the event should be suppressed (too noisy).
func FormatEvent(ev agent.Event, convID string) *OutboundMessage {
	switch ev.Type {
	case "tool_selected":
		d, ok := ev.Data.(agent.EventToolSelected)
		if !ok {
			return nil
		}
		return &OutboundMessage{
			ConversationID: convID,
			Text:           fmt.Sprintf("Running **%s** — %s", d.Tool, d.Reason),
			InThread:       true,
		}

	case "tool_complete":
		d, ok := ev.Data.(agent.EventToolComplete)
		if !ok {
			return nil
		}
		// Only report if the tool took more than 30 seconds.
		if d.DurationMs < 30_000 {
			return nil
		}
		return &OutboundMessage{
			ConversationID: convID,
			Text:           fmt.Sprintf("%s finished in %ds", d.Tool, d.DurationMs/1000),
			InThread:       true,
		}

	case "findings_new":
		d, ok := ev.Data.(agent.EventFindingsNew)
		if !ok || d.Count == 0 {
			return nil
		}
		parts := make([]string, 0, len(d.Types))
		for t, c := range d.Types {
			parts = append(parts, fmt.Sprintf("%d %s", c, t))
		}
		return &OutboundMessage{
			ConversationID: convID,
			Text:           fmt.Sprintf("Found %d new findings: %s", d.Count, strings.Join(parts, ", ")),
			InThread:       true,
		}

	case "analysis":
		d, ok := ev.Data.(agent.EventAnalysis)
		if !ok {
			return nil
		}
		if d.Done {
			return &OutboundMessage{
				ConversationID: convID,
				Text:           fmt.Sprintf("> Analysis: complete — %s", d.Reason),
				InThread:       true,
			}
		}
		return &OutboundMessage{
			ConversationID: convID,
			Text:           fmt.Sprintf("> Analysis: %s", d.Reason),
			InThread:       true,
		}

	case "error":
		d, ok := ev.Data.(agent.EventError)
		if !ok {
			return nil
		}
		if d.Tool != "" {
			return &OutboundMessage{
				ConversationID: convID,
				Text:           fmt.Sprintf("ERROR [%s]: %s", d.Tool, d.Message),
				InThread:       true,
			}
		}
		return &OutboundMessage{
			ConversationID: convID,
			Text:           fmt.Sprintf("ERROR: %s", d.Message),
			InThread:       true,
		}

	// Suppress noisy events.
	case "iteration_start", "tool_running", "cost_update":
		return nil

	default:
		return nil
	}
}

// FormatDoneSummary builds the session completion message.
func FormatDoneSummary(session *store.Session, counts []store.EntityCount, elapsed time.Duration) string {
	var sb strings.Builder
	sb.WriteString("─── Scan Complete ───────────────────\n")
	sb.WriteString(fmt.Sprintf("Target:     %s\n", session.Target))
	sb.WriteString(fmt.Sprintf("Mode:       %s\n", session.Mode))
	sb.WriteString(fmt.Sprintf("Iterations: %d\n", session.Iteration))
	sb.WriteString(fmt.Sprintf("Duration:   %s\n", formatDuration(elapsed)))
	sb.WriteString(fmt.Sprintf("Cost:       $%.4f\n", session.TotalCost))

	if len(counts) > 0 {
		sb.WriteString("\nFindings:\n")
		for _, c := range counts {
			sb.WriteString(fmt.Sprintf("  %d %s\n", c.Count, c.EntityType))
		}
	}

	sb.WriteString("\nAsk me anything about these findings, or start a new scan.")
	return sb.String()
}

func formatDuration(d time.Duration) string {
	d = d.Round(time.Second)
	m := d / time.Minute
	s := (d % time.Minute) / time.Second
	if m == 0 {
		return fmt.Sprintf("%ds", s)
	}
	return fmt.Sprintf("%dm %ds", m, s)
}

// truncate shortens s to at most n runes, appending "…" if truncated.
func truncate(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n-1]) + "…"
}

// shortID safely truncates a session/finding ID for display. Session
// IDs are UUIDs in practice, but a raw `id[:n]` would panic on any
// shorter format — a previous bug surfaced when a test stub used
// non-UUID IDs. Always prefer this helper over a bare slice.
func shortID(id string, n int) string {
	if len(id) < n {
		return id
	}
	return id[:n]
}

// splitMarkdown splits text into chunks no longer than maxLen bytes,
// preferring to split at markdown-friendly boundaries:
//
//  1. Paragraph break (`\n\n`)
//  2. Line break (`\n`)
//  3. Word break (` `)
//  4. Hard cut at maxLen as last resort.
//
// Fenced code blocks (```) are tracked across chunks: if a chunk would
// end while a code fence is open, the chunk is closed with ``` and the
// next chunk reopens it (preserving the original language tag if any).
//
// Used by Discord's adapter to honor the 2000-char message limit
// without splitting mid-bold-marker, mid-bullet, or mid-codeblock.
func splitMarkdown(text string, maxLen int) []string {
	if maxLen <= 0 || len(text) <= maxLen {
		return []string{text}
	}

	var (
		chunks      []string
		fenceLang   string // language tag for the currently-open fence, "" if none
		insideFence bool
	)

	remaining := text
	for len(remaining) > maxLen {
		// Find best split boundary in [maxLen-200, maxLen]. The 200-byte
		// look-back is a heuristic — large enough to find a paragraph
		// break in most prose, small enough to bound the search.
		lookBack := 200
		if lookBack > maxLen/2 {
			lookBack = maxLen / 2
		}
		windowStart := maxLen - lookBack

		// Prefer paragraph break.
		split := strings.LastIndex(remaining[windowStart:maxLen], "\n\n")
		if split >= 0 {
			split += windowStart + 2 // include the \n\n in the chunk
		} else {
			// Fall back to line break.
			split = strings.LastIndex(remaining[windowStart:maxLen], "\n")
			if split >= 0 {
				split += windowStart + 1
			} else {
				// Fall back to word break.
				split = strings.LastIndex(remaining[windowStart:maxLen], " ")
				if split >= 0 {
					split += windowStart + 1
				} else {
					// Hard cut.
					split = maxLen
				}
			}
		}

		chunk := remaining[:split]

		// Track fence state across the chunk.
		newFenceLang, newInside := updateFenceState(chunk, fenceLang, insideFence)

		// If we're closing the chunk while still inside a fence, append
		// a ``` so the chunk is valid markdown by itself.
		appendedClose := false
		if newInside {
			chunk = strings.TrimRight(chunk, "\n") + "\n```"
			appendedClose = true
		}

		// Prepend an opening fence to the next chunk if we were inside
		// one when entering this chunk and we appended a close above.
		if appendedClose {
			// Reopen the fence for the remainder.
			remaining = "```" + newFenceLang + "\n" + remaining[split:]
			// Fence state for next iteration: we're starting fresh with
			// the new opening line so update() will recompute.
			fenceLang = newFenceLang
			insideFence = false
		} else {
			remaining = remaining[split:]
			fenceLang = newFenceLang
			insideFence = newInside
		}

		chunks = append(chunks, chunk)
	}

	if len(remaining) > 0 {
		chunks = append(chunks, remaining)
	}
	return chunks
}

// updateFenceState walks `chunk` looking for ``` fence markers and
// returns the resulting fence language tag and whether we end inside
// a fence. `langIn` is the language of the currently-open fence (if any).
func updateFenceState(chunk, langIn string, insideIn bool) (string, bool) {
	lang := langIn
	inside := insideIn
	lines := strings.Split(chunk, "\n")
	for _, line := range lines {
		trimmed := strings.TrimLeft(line, " \t")
		if !strings.HasPrefix(trimmed, "```") {
			continue
		}
		if inside {
			// Closing fence.
			inside = false
			lang = ""
		} else {
			// Opening fence — capture the language tag.
			inside = true
			lang = strings.TrimSpace(strings.TrimPrefix(trimmed, "```"))
		}
	}
	return lang, inside
}
