// neo4j_query.go — Neo4j-backed finding lookups for Discord chat
// queries. The dispatcher writes structured findings to the autotron
// graph via parsers; this file exposes those findings to the existing
// formatter helpers so "show findings", scan-done summaries, and the
// JSONL fallback can prefer the graph as the source of truth.
//
// Precedence in callers: Neo4j → zoidberg SQLite → findings.jsonl.
// Each layer can be empty; we fall through deterministically. The
// final JSONL fallback is preserved so legacy Claude Code runs (with
// ZOIDBERG_DISPATCHER unset) still surface findings to chat — those
// records never touch Neo4j and would otherwise vanish from the UI.
//
// Why a separate file: keeps the autotron/graph import isolated. The
// rest of internal/channel deals in store.Finding and store.Session;
// Neo4j mapping logic lives here so future refactors of graph schema
// don't reach into formatter.go.
package channel

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/resistanceisuseless/autotron/graph"
)

// readFindingsFromNeo4j queries the autotron graph for findings
// related to target. When target is empty, it returns the top-N
// findings globally (sorted by severity * confidence inside graph).
// When non-empty, it filters by FQDN — useful for the post-scan "what
// did we find on <host>?" pattern.
//
// Returns nil on any error (unreachable Neo4j, auth failure, missing
// scheme) so the caller falls through to the SQLite/JSONL layers
// transparently. Errors are logged at the caller's discretion — we
// don't log here to keep this a pure query helper.
//
// The mapping from graph.FindingSummary to store.Finding is lossy
// (graph models multi-asset findings; store.Finding is per-asset)
// but covers the fields the formatter actually renders: title,
// severity, tool, target, confidence. Loss is acceptable for chat
// display; full detail is one Neo4j query away.
func readFindingsFromNeo4j(ctx context.Context, cfg config.Neo4jConfig, target string, limit int) []store.Finding {
	if cfg.URI == "" {
		return nil
	}
	if limit <= 0 {
		limit = 25
	}
	gctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Pass slog.Default explicitly rather than nil. autotron's
	// graph.NewClient logs connectivity success and dereferences
	// the logger on every subsequent query; nil here panicked the
	// Discord bot at the end of every pentest run when the
	// FormatDoneSummary goroutine tried to read findings out for
	// chat display.
	gc, err := graph.NewClient(gctx, cfg.URI, cfg.Username, cfg.Password, slog.Default())
	if err != nil {
		return nil
	}
	defer gc.Close(context.Background())

	// Target-scoped path: prefer FindingsByDomain (suffix match with
	// dot-boundary) so the engagement root `cbord.com` rolls up
	// findings on `api.cbord.com`, `get.cbord.com`, etc. without
	// also matching unrelated `notcbord.com`. We then fall through
	// to FindingsByFQDN only as a defensive secondary in case the
	// caller passed something the suffix query missed (e.g. an IP
	// literal stored as fqdn for a bare-host service). We do NOT
	// fall through to the global TopFindings here: that would leak
	// findings from every other engagement in the graph into a
	// targeted chat query, which is the whole bug this exists to
	// prevent.
	if target != "" {
		host := normalizeHost(target)
		if hf, err := gc.FindingsByDomain(gctx, host, limit); err == nil && len(hf) > 0 {
			return mapHostFindings(hf, host, limit)
		}
		if hf, err := gc.FindingsByFQDN(gctx, host); err == nil && len(hf) > 0 {
			return mapHostFindings(hf, host, limit)
		}
		// Scoped query genuinely empty: return nil so the caller
		// falls through to JSONL/SQLite for *this* target rather
		// than rendering someone else's findings.
		return nil
	}

	// Unscoped query (no session target): top findings globally is
	// the intended behaviour — used by "show findings" with no
	// active session and no past-session lookup.
	summaries, err := gc.TopFindings(gctx, limit)
	if err != nil || len(summaries) == 0 {
		return nil
	}
	return mapFindingSummaries(summaries, limit)
}

// normalizeHost strips scheme + path + port so FindingsByFQDN's
// MATCH (s:Service) WHERE s.fqdn ENDS WITH $domain clause matches.
// The graph stores fqdn as a bare host (`api.example.com`) — passing
// `https://api.example.com/login` would return nothing.
func normalizeHost(target string) string {
	h := strings.TrimSpace(target)
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.Index(h, "/"); i >= 0 {
		h = h[:i]
	}
	if i := strings.Index(h, ":"); i >= 0 {
		h = h[:i]
	}
	return strings.ToLower(h)
}

// mapHostFindings converts graph.HostFinding records into the
// store.Finding shape the chat formatter expects. The mapping is
// driven by formatFindingLine's render contract:
//
//	"• [SEV] EntityType: Value (SourceTool, conf=X) — verdict"
//
// So Title → Value (headline shown to the user), Type → EntityType
// (left column), Tool → SourceTool, Confidence passes through, and
// the asset location (ParentKey) is folded into Value as a suffix so
// "CORS Wildcard on get.cbord.com" reads naturally without a new
// column. Metadata is left blank; validator verdicts that live in
// the graph aren't surfaced yet (deferred until report_finding rewires).
func mapHostFindings(hf []graph.HostFinding, fallbackTarget string, limit int) []store.Finding {
	out := make([]store.Finding, 0, len(hf))
	for i, f := range hf {
		if i >= limit {
			break
		}
		value := f.Title
		location := firstNonEmpty(f.ParentKey, fallbackTarget)
		if location != "" && !strings.Contains(value, location) {
			value = fmt.Sprintf("%s on %s", f.Title, location)
		}
		out = append(out, store.Finding{
			EntityType: firstNonEmpty(f.Type, "vuln"),
			Value:      value,
			SourceTool: firstNonEmpty(f.Tool, "neo4j"),
			Severity:   strings.ToLower(f.Severity),
			Confidence: f.Confidence,
		})
	}
	return out
}

// mapFindingSummaries handles the unscoped TopFindings path. It uses
// the first asset as the location suffix so the chat rendering shows
// where the finding actually was — multiple-asset findings get the
// canonical first asset, which is enough for triage.
func mapFindingSummaries(fs []graph.FindingSummary, limit int) []store.Finding {
	out := make([]store.Finding, 0, len(fs))
	for i, f := range fs {
		if i >= limit {
			break
		}
		var location string
		if len(f.Assets) > 0 {
			location = f.Assets[0]
		}
		tool := "neo4j"
		if len(f.Tools) > 0 {
			tool = f.Tools[0]
		}
		value := f.Title
		if location != "" && !strings.Contains(value, location) {
			value = fmt.Sprintf("%s on %s", f.Title, location)
		}
		out = append(out, store.Finding{
			EntityType: firstNonEmpty(f.Type, "vuln"),
			Value:      value,
			SourceTool: tool,
			Severity:   strings.ToLower(f.Severity),
			Confidence: f.Confidence,
		})
	}
	return out
}

// firstNonEmpty picks the first non-blank string from its args. Used
// to handle the patchy field coverage of graph results — Tool/asset
// can legitimately be empty for some finding types (depth-budget
// metadata findings, for instance), and we want a sensible default
// rather than a blank cell in the rendered output.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// describeFindingSource exists for log lines: when the formatter
// chooses Neo4j over SQLite over JSONL we want a single phrase to log
// without rebuilding the precedence comment in every call site.
func describeFindingSource(neo4jHit, sqliteHit, jsonlHit bool) string {
	switch {
	case neo4jHit:
		return "neo4j (autotron graph)"
	case sqliteHit:
		return "zoidberg sqlite"
	case jsonlHit:
		return "findings.jsonl"
	default:
		return fmt.Sprintf("none (neo4j=%t sqlite=%t jsonl=%t)", neo4jHit, sqliteHit, jsonlHit)
	}
}
