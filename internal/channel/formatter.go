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
