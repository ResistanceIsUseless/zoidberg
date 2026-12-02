package channel

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
	"github.com/ResistanceIsUseless/zoidberg/internal/config"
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

// readFindingsJSONLForTarget returns every playbook-shaped finding in
// findings.jsonl whose `target` field contains targetSubstring AND
// whose `session_id` matches sessionID (when both are set).
//
// Session-ID filtering is critical for correctness: findings.jsonl is
// append-only and accumulates findings across every prior run for the
// same target (including legacy `session_id:"stdio"` records written
// by the standalone fieldkit-mcp / Claude pentest paths). Without
// this filter, FormatDoneSummary would show historical findings from
// other sessions as if they belonged to the current scan — exactly
// the contamination the live cbhzdev.com run surfaced where the
// dispatcher produced zero new findings but Discord rendered 4 stale
// "report_finding" entries from prior runs.
//
// Behavior:
//   - sessionID == ""         : no session filter (back-compat for
//                               callers that don't have a session
//                               handle, e.g. a future ad-hoc query)
//   - sessionID != "" and rec
//     has no session_id field : SKIP (historical pre-session-id
//                               records can't be attributed safely;
//                               better to drop than mis-attribute)
//   - sessionID != "" and rec
//     session_id matches      : INCLUDE
//   - sessionID != "" and rec
//     session_id differs      : SKIP
//
// We deliberately scan the entire file rather than using the trailing
// maxLookback window: a "show findings" query is a one-shot request,
// not a per-tick relay, and the user expects to see every finding the
// scan produced — not just the most recent batch.
func readFindingsJSONLForTarget(auditDir, targetSubstring, sessionID string) []store.Finding {
	if auditDir == "" {
		return nil
	}
	path := filepath.Join(auditDir, "findings.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	out := make([]store.Finding, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec struct {
			Title              string  `json:"title"`
			Severity           string  `json:"severity"`
			Target             string  `json:"target"`
			Tool               string  `json:"tool"`
			SourceTool         string  `json:"source_tool"`
			Confidence         string  `json:"confidence"`
			ConfidenceNum      float64 `json:"confidence_num"`
			ValidatorStatus    string  `json:"validator_status"`
			ValidatorReason    string  `json:"validator_reason"`
			ValidatorConfidence float64 `json:"validator_confidence"`
			SessionID          string  `json:"session_id"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec.Title == "" && rec.Severity == "" {
			continue
		}
		// Filter by target substring. An empty filter matches all,
		// which is occasionally useful (e.g. "show all findings"
		// without a session anchor) but the caller in handleQuery
		// always passes a non-empty session.Target.
		if targetSubstring != "" && !strings.Contains(rec.Target, targetSubstring) {
			continue
		}
		// Session-ID gate (see function doc).
		if sessionID != "" && rec.SessionID != sessionID {
			continue
		}
		meta := ""
		if rec.ValidatorStatus != "" {
			meta = fmt.Sprintf(
				`{"validator_status":"%s","validator_reason":%q,"validator_confidence":%g}`,
				rec.ValidatorStatus, rec.ValidatorReason, rec.ValidatorConfidence,
			)
		}
		tool := rec.SourceTool
		if tool == "" {
			tool = rec.Tool
		}
		conf := rec.Confidence
		if conf == "" && rec.ConfidenceNum > 0 {
			conf = fmt.Sprintf("%.2f", rec.ConfidenceNum)
		}
		value := rec.Title
		if rec.Target != "" {
			value = rec.Title + " — " + rec.Target
		}
		out = append(out, store.Finding{
			EntityType: "vuln",
			Value:      value,
			SourceTool: tool,
			Confidence: conf,
			Severity:   rec.Severity,
			Metadata:   meta,
		})
	}
	return out
}

// formatBatchedFindings renders the actual finding rows inserted into
// the DB since `since` into a compact, chat-friendly bulleted list.
// Used by the batched findings_new relay in gateway.go so the message
// carries titles/severity/targets instead of just a count.
//
// We cap the visible list at maxBatchFindingsShown so a burst of 50
// info-severity nuclei hits doesn't paste a wall of text into Discord
// — the count line in the header still reflects the true total.
//
// Two-source lookup: the playbook skill writes findings directly to
// $AUDIT_DIR/findings.jsonl WITHOUT going through SaveFindings, so the
// DB will be empty for those scans. When the DB yields nothing within
// the batch window we fall back to tailing the JSONL file.
func formatBatchedFindings(db *store.Store, sessionID string, since time.Time) string {
	const maxBatchFindingsShown = 8
	var recent []store.Finding

	if db != nil && sessionID != "" {
		all, err := db.GetAllFindings(sessionID)
		if err == nil && len(all) > 0 {
			for _, f := range all {
				if !since.IsZero() && f.CreatedAt.Before(since) {
					continue
				}
				recent = append(recent, f)
			}
		}
	}

	// JSONL fallback for playbook-shaped findings that never landed
	// in the DB. We compare the file mtime against `since` first to
	// avoid scanning a 100k-finding history on every batch tick.
	if len(recent) == 0 {
		recent = readRecentFindingsJSONL(defaultAuditDir(), since)
	}

	if len(recent) == 0 {
		return ""
	}
	sortBySeverity(recent)

	lines := make([]string, 0, len(recent)+1)
	for i, f := range recent {
		if i >= maxBatchFindingsShown {
			lines = append(lines, fmt.Sprintf("…and %d more", len(recent)-maxBatchFindingsShown))
			break
		}
		lines = append(lines, formatFindingLine(f))
	}
	return strings.Join(lines, "\n")
}

// readRecentFindingsJSONL parses $AUDIT_DIR/findings.jsonl and returns
// records that appear to have been appended after `since`. Records in
// this file are written by the playbook skill in the Claude Code
// subprocess and use a HackerOne-shaped schema (title/severity/target)
// rather than the DB's Finding shape. We adapt them onto store.Finding
// so the same formatFindingLine renderer works.
//
// We can't filter by per-record timestamp reliably because the
// playbook often writes records with ts:null. Instead we use file
// position: read the whole file, then return the suffix that fits in
// the batch window by scanning newest→oldest until we've consumed
// maxBatchFindingsShown*2 records (or all records when `since` is the
// zero time). This is good enough for the chat surface and avoids
// false negatives from missing timestamps.
func readRecentFindingsJSONL(auditDir string, since time.Time) []store.Finding {
	if auditDir == "" {
		return nil
	}
	path := filepath.Join(auditDir, "findings.jsonl")
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}
	// If the file hasn't been touched since the batch armed, nothing
	// new can be in it. Skip the read.
	if !since.IsZero() && info.ModTime().Before(since) {
		return nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")

	// We want the records most recently appended. Without reliable
	// per-record timestamps, take the trailing N lines as a proxy
	// for "recent". 24 = maxBatchFindingsShown*3 leaves headroom
	// for the sort + truncate downstream.
	const maxLookback = 24
	start := 0
	if len(lines) > maxLookback {
		start = len(lines) - maxLookback
	}
	out := make([]store.Finding, 0, len(lines)-start)
	for _, line := range lines[start:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec struct {
			Title              string  `json:"title"`
			Severity           string  `json:"severity"`
			Target             string  `json:"target"`
			Tool               string  `json:"tool"`
			SourceTool         string  `json:"source_tool"`
			Confidence         string  `json:"confidence"`
			ConfidenceNum      float64 `json:"confidence_num"`
			ValidatorStatus    string  `json:"validator_status"`
			ValidatorReason    string  `json:"validator_reason"`
			ValidatorConfidence float64 `json:"validator_confidence"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec.Title == "" && rec.Severity == "" {
			continue
		}
		// Adapt onto store.Finding. We synthesize a metadata blob
		// containing the validator fields so the existing
		// validatorVerdictFromMetadata extractor still works on
		// this code path.
		meta := ""
		if rec.ValidatorStatus != "" {
			meta = fmt.Sprintf(
				`{"validator_status":"%s","validator_reason":%q,"validator_confidence":%g}`,
				rec.ValidatorStatus, rec.ValidatorReason, rec.ValidatorConfidence,
			)
		}
		tool := rec.SourceTool
		if tool == "" {
			tool = rec.Tool
		}
		conf := rec.Confidence
		if conf == "" && rec.ConfidenceNum > 0 {
			conf = fmt.Sprintf("%.2f", rec.ConfidenceNum)
		}
		value := rec.Title
		if rec.Target != "" {
			value = rec.Title + " — " + rec.Target
		}
		out = append(out, store.Finding{
			EntityType: "vuln",
			Value:      value,
			SourceTool: tool,
			Confidence: conf,
			Severity:   rec.Severity,
			Metadata:   meta,
		})
	}
	return out
}

// formatFindingLine produces a single bullet of the form
//
//	• [HIGH] vuln: SQLi in /search?q (nuclei, conf=0.9) — tp
//
// The validator verdict (tp/fp) is appended when present so the
// reader can tell at a glance whether Foundry confirmed the finding.
func formatFindingLine(f store.Finding) string {
	sev := strings.ToUpper(strings.TrimSpace(f.Severity))
	if sev == "" {
		sev = "?"
	}
	value := truncateForChat(f.Value, 160)
	line := fmt.Sprintf("• [%s] %s: %s", sev, f.EntityType, value)
	extras := make([]string, 0, 3)
	if f.SourceTool != "" {
		extras = append(extras, f.SourceTool)
	}
	if f.Confidence != "" {
		extras = append(extras, "conf="+f.Confidence)
	}
	if len(extras) > 0 {
		line += " (" + strings.Join(extras, ", ") + ")"
	}
	if verdict := validatorVerdictFromMetadata(f.Metadata); verdict != "" {
		line += " — " + verdict
	}
	return line
}

// sortBySeverity orders critical→high→medium→low→info→unknown in place.
func sortBySeverity(fs []store.Finding) {
	rank := map[string]int{
		"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
	}
	for i := 1; i < len(fs); i++ {
		for j := i; j > 0; j-- {
			a, ok1 := rank[strings.ToLower(fs[j-1].Severity)]
			if !ok1 {
				a = 5
			}
			b, ok2 := rank[strings.ToLower(fs[j].Severity)]
			if !ok2 {
				b = 5
			}
			if b < a {
				fs[j-1], fs[j] = fs[j], fs[j-1]
			} else {
				break
			}
		}
	}
}

// validatorVerdictFromMetadata pulls the validator_status out of the
// finding's JSON metadata blob. report_finding stores the verdict
// there once fieldkit-mcp's validator returns. We keep the parse
// lenient so a missing/legacy-shaped metadata field just yields "".
func validatorVerdictFromMetadata(raw string) string {
	if raw == "" {
		return ""
	}
	// Cheap substring probe first — avoids JSON decode cost for the
	// 95% of findings that won't have a verdict yet (validator hasn't
	// run, ran but errored, or is the Noop).
	if !strings.Contains(raw, "validator_status") {
		return ""
	}
	const key = `"validator_status":"`
	i := strings.Index(raw, key)
	if i < 0 {
		return ""
	}
	rest := raw[i+len(key):]
	j := strings.IndexByte(rest, '"')
	if j <= 0 {
		return ""
	}
	status := strings.ToLower(rest[:j])
	if status != "tp" && status != "fp" {
		return ""
	}
	return status
}

// truncateForChat returns s if shorter than n, otherwise s truncated
// to n-1 with an ellipsis. Used to keep finding values from blowing
// past Discord's per-message limit when a tool dumps a long URL.
func truncateForChat(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}

// FormatDoneSummary builds the session completion message — the very
// first thing the operator sees after a scan ends. The single most
// important property of this output is unambiguity: every count must
// be labelled (security findings vs. attack-surface entities), every
// truncated list must say how to see the rest, and the drill-down
// commands must be concrete (not "ask me anything").
//
// Layout (in order):
//
//  1. Header line: target / mode / duration / cost
//  2. Security findings — total count + by-severity breakdown + top
//     samples + how to see the full list. Distinct from the recon
//     entity counts that used to live under a "Findings:" header.
//  3. Attack surface — recon inventory (subdomains, URLs, services,
//     etc.) on a single inventory line, with the top three categories
//     getting sample values inlined.
//  4. Source + drill-down commands — explicit commands the operator
//     can paste back ("findings", "show <type>", Neo4j browser URL).
//
// findings may be nil/empty: the function falls back to Neo4j
// (autotron graph) then findings.jsonl (legacy playbook), mirroring
// the existing query path. counts may also be empty (cancelled scan
// or pre-graph error) and the surface block is suppressed cleanly.
//
// neo4jCfg is the autotron graph config used for the findings
// fallback. Zero value is treated as "disabled" by readFindingsFromNeo4j.
func FormatDoneSummary(session *store.Session, findings []store.Finding, counts []store.EntityCount, elapsed time.Duration, neo4jCfg config.Neo4jConfig) string {
	var sb strings.Builder

	// ── Header ────────────────────────────────────────────────────
	sb.WriteString("─── Scan Complete ───────────────────\n")
	fmt.Fprintf(&sb, "Target:    %s\n", session.Target)
	fmt.Fprintf(&sb, "Mode:      %s\n", session.Mode)
	fmt.Fprintf(&sb, "Duration:  %s\n", formatDuration(elapsed))
	fmt.Fprintf(&sb, "Cost:      $%.4f\n", session.TotalCost)

	// ── Findings fallback ─────────────────────────────────────────
	// If the caller couldn't supply findings (older code path or
	// SQLite read error), pull them from Neo4j or the JSONL log so
	// we never silently report "no findings" when there actually
	// are some. The source label travels with the data so the
	// operator can tell which store backed this view.
	source := ""
	if len(findings) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		findings = readFindingsFromNeo4j(ctx, neo4jCfg, session.Target, 200)
		if len(findings) > 0 {
			source = "autotron graph (Neo4j)"
		}
	} else {
		source = "session db"
	}
	if len(findings) == 0 {
		findings = readFindingsJSONLForTarget(defaultAuditDir(), session.Target, session.ID)
		if len(findings) > 0 {
			source = "playbook audit log"
		}
	}

	// ── Security findings section ─────────────────────────────────
	// Computed on the findings slice itself (not entity counts) so
	// the count is unambiguously security-relevant. Severity
	// breakdown surfaces the priority at a glance; sample list
	// shows concrete examples; the drill-down hint is mandatory so
	// the operator never wonders "is that everything?".
	if len(findings) > 0 {
		sortBySeverity(findings)
		sevCounts := map[string]int{}
		for _, f := range findings {
			s := strings.ToLower(strings.TrimSpace(f.Severity))
			if s == "" {
				s = "unknown"
			}
			sevCounts[s]++
		}
		fmt.Fprintf(&sb, "\n**Security findings: %d**", len(findings))
		// Render severity breakdown only when at least one labeled
		// severity exists (an all-"unknown" set adds nothing).
		hasLabeled := false
		for _, s := range []string{"critical", "high", "medium", "low", "info"} {
			if sevCounts[s] > 0 {
				hasLabeled = true
				break
			}
		}
		if hasLabeled {
			parts := make([]string, 0, 5)
			for _, s := range []string{"critical", "high", "medium", "low", "info"} {
				if n, ok := sevCounts[s]; ok && n > 0 {
					parts = append(parts, fmt.Sprintf("%s %d", s, n))
				}
			}
			if n, ok := sevCounts["unknown"]; ok && n > 0 {
				parts = append(parts, fmt.Sprintf("unknown %d", n))
			}
			fmt.Fprintf(&sb, " (%s)", strings.Join(parts, " · "))
		}
		sb.WriteString("\n")

		const maxShown = 8
		shown := len(findings)
		if shown > maxShown {
			shown = maxShown
		}
		for i := 0; i < shown; i++ {
			sb.WriteString("  ")
			sb.WriteString(formatFindingLine(findings[i]))
			sb.WriteString("\n")
		}
		if len(findings) > shown {
			fmt.Fprintf(&sb, "  …and %d more — reply `findings` to list all\n",
				len(findings)-shown)
		} else {
			sb.WriteString("  ↳ reply `findings` to re-render this list\n")
		}
	} else {
		sb.WriteString("\n**Security findings: 0** — no vulns, secrets, misconfigs, or exposures matched.\n")
	}

	// ── Attack surface section ────────────────────────────────────
	// Recon inventory only — explicitly never mixed with findings
	// counts. classifyEntityType filters out the high-signal tier
	// (those are findings and live above) and the low-signal tier
	// (rolled into "Other" below).
	type tierEntry struct {
		etype   string
		label   string
		ordinal int
		count   int
	}
	var surface []tierEntry
	var lowTotal int
	var lowParts []string
	for _, c := range counts {
		tier, label, ord := classifyEntityType(c.EntityType)
		switch tier {
		case tierSurface:
			surface = append(surface, tierEntry{c.EntityType, label, ord, c.Count})
		case tierLow:
			lowParts = append(lowParts, fmt.Sprintf("%d %s", c.Count, label))
			lowTotal += c.Count
		}
		// tierHigh entries are findings; already rendered above.
	}
	sort.Slice(surface, func(i, j int) bool { return surface[i].ordinal < surface[j].ordinal })

	if len(surface) > 0 {
		surfaceTotal := 0
		invParts := make([]string, 0, len(surface))
		for _, e := range surface {
			surfaceTotal += e.count
			invParts = append(invParts, fmt.Sprintf("%d %s", e.count, e.label))
		}
		fmt.Fprintf(&sb, "\n**Attack surface: %d entities**\n", surfaceTotal)
		fmt.Fprintf(&sb, "  %s\n", strings.Join(invParts, " · "))
		sb.WriteString("  ↳ reply `show <type>` for any category (e.g. `show subdomains`, `show services`)\n")
	}

	if len(lowParts) > 0 {
		sort.Strings(lowParts)
		fmt.Fprintf(&sb, "\n_Other (%d): %s_\n", lowTotal, strings.Join(lowParts, ", "))
	}

	// ── Source + drill-down commands ──────────────────────────────
	sb.WriteString("\n")
	if source != "" {
		fmt.Fprintf(&sb, "_Source: %s._ ", source)
	}
	sb.WriteString("Reply `findings` for the full security list, `show <type>` for any inventory category, or ask a question about the results.")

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
