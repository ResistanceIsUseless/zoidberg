package channel

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// findings_summary.go renders the chat-mode findings report.
//
// The previous default for "show findings" was a flat list of
// `<count> <entity_type>` lines pulled from GetEntityCounts. That's
// the same data the asset graph already exposes and tells the user
// nothing about WHAT was found — only how many. For chat mode where
// the user can't easily drill into the WebUI, we render a categorised
// summary that surfaces high-signal items (secrets, info disclosures,
// misconfigurations, vulnerabilities) with a few concrete examples,
// then summarises attack-surface counts, then buckets the long tail.

// signalTier classifies entity types by how much they matter in a
// chat summary. high-signal types get sample values inlined; surface
// types are counted with a couple of examples; everything else is
// rolled into a single low-signal line.
type signalTier int

const (
	tierHigh    signalTier = iota // findings the user almost always cares about
	tierSurface                   // attack surface inventory (subdomains/ips/ports/…)
	tierLow                       // raw / fingerprint / housekeeping noise
)

// classifyEntityType maps an entity type to its signal tier and a
// human-readable label (with a leading marker to make scanning the
// chat output faster). Unknown types default to low so the summary
// stays compact even when new parsers add types we haven't seen yet.
//
// The "ordinal" int controls within-tier display order — secrets
// before vulns before misconfigs etc. — independent of map iteration.
func classifyEntityType(t string) (tier signalTier, label string, ordinal int) {
	switch t {
	// ── High-signal: actual security-relevant findings ─────────────
	case "secret":
		return tierHigh, "Secrets", 1
	case "vulnerability":
		return tierHigh, "Vulnerabilities", 2
	case "misconfiguration":
		return tierHigh, "Misconfigurations", 3
	case "info_disclosure":
		return tierHigh, "Information disclosure", 4
	case "exposure":
		return tierHigh, "Exposures", 5

	// ── Attack surface: inventory we summarise inline ─────────────
	case "subdomain":
		return tierSurface, "subdomains", 1
	case "domain":
		return tierSurface, "domains", 2
	case "ip":
		return tierSurface, "IPs", 3
	case "cidr":
		return tierSurface, "CIDRs", 4
	case "port":
		return tierSurface, "ports", 5
	case "service":
		return tierSurface, "services", 6
	case "technology":
		return tierSurface, "technologies", 7
	case "endpoint":
		return tierSurface, "endpoints", 8
	case "url":
		return tierSurface, "URLs", 9
	case "tls_endpoint":
		return tierSurface, "TLS endpoints", 10
	case "email":
		return tierSurface, "emails", 11
	case "dns_record":
		return tierSurface, "DNS records", 12
	case "javascript_source":
		return tierSurface, "JS sources", 13
	case "repo":
		return tierSurface, "repos", 14

	// ── Low-signal: noise / housekeeping ──────────────────────────
	default:
		return tierLow, t, 100
	}
}

// renderFindingsSummary builds the rich chat findings report from
// raw findings + per-type counts. Returns a markdown-ish string.
// Discord auto-chunks at 2000 chars; Slack/iMessage similarly tolerate
// long messages, so we don't pre-chunk here.
//
// Layout:
//   header (target + iteration)
//   severity breakdown (only if any severities are tagged)
//   highlights — high-signal categories with sample values
//   attack surface — inventory line + sample values per type
//   low-signal counts — single rolled-up line
//   drill-down hint
func renderFindingsSummary(session *store.Session, findings []store.Finding, counts []store.EntityCount) string {
	var sb strings.Builder

	totalFindings := 0
	for _, c := range counts {
		totalFindings += c.Count
	}

	fmt.Fprintf(&sb, "**Findings for `%s`** — iteration %d, %d total\n",
		session.Target, session.Iteration, totalFindings)

	// ── Severity breakdown ───────────────────────────────────────
	// Only render when we actually have severity-tagged findings;
	// for a recon-only scan with no vulns this section is silent.
	sevCounts := map[string]int{}
	for _, f := range findings {
		s := strings.ToLower(strings.TrimSpace(f.Severity))
		if s == "" || s == "unknown" {
			continue
		}
		sevCounts[s]++
	}
	if len(sevCounts) > 0 {
		sb.WriteString("\n**By severity:** ")
		parts := []string{}
		for _, s := range []string{"critical", "high", "medium", "low", "info"} {
			if n, ok := sevCounts[s]; ok && n > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", s, n))
			}
		}
		// Catch any non-standard severities the loop above missed.
		for s, n := range sevCounts {
			switch s {
			case "critical", "high", "medium", "low", "info":
				continue
			}
			parts = append(parts, fmt.Sprintf("%s %d", s, n))
		}
		sb.WriteString(strings.Join(parts, " · "))
		sb.WriteString("\n")
	}

	// ── Group findings by entity type ────────────────────────────
	byType := map[string][]store.Finding{}
	for _, f := range findings {
		byType[f.EntityType] = append(byType[f.EntityType], f)
	}

	// ── Highlights (high-signal tier) ────────────────────────────
	type tieredEntry struct {
		etype   string
		label   string
		ordinal int
		count   int
	}
	var highEntries []tieredEntry
	for _, c := range counts {
		tier, label, ord := classifyEntityType(c.EntityType)
		if tier != tierHigh {
			continue
		}
		highEntries = append(highEntries, tieredEntry{c.EntityType, label, ord, c.Count})
	}
	sort.Slice(highEntries, func(i, j int) bool {
		return highEntries[i].ordinal < highEntries[j].ordinal
	})

	if len(highEntries) > 0 {
		sb.WriteString("\n**Highlights**\n")
		for _, e := range highEntries {
			samples := sampleValues(byType[e.etype], 5)
			fmt.Fprintf(&sb, "• **%s** (%d)", e.label, e.count)
			if len(samples) > 0 {
				sb.WriteString(":\n")
				for _, s := range samples {
					fmt.Fprintf(&sb, "    - %s\n", truncate(s, 110))
				}
				if e.count > len(samples) {
					fmt.Fprintf(&sb, "    - … and %d more\n", e.count-len(samples))
				}
			} else {
				sb.WriteString("\n")
			}
		}
	}

	// ── Attack surface (surface tier) ────────────────────────────
	var surfaceEntries []tieredEntry
	for _, c := range counts {
		tier, label, ord := classifyEntityType(c.EntityType)
		if tier != tierSurface {
			continue
		}
		surfaceEntries = append(surfaceEntries, tieredEntry{c.EntityType, label, ord, c.Count})
	}
	sort.Slice(surfaceEntries, func(i, j int) bool {
		return surfaceEntries[i].ordinal < surfaceEntries[j].ordinal
	})

	if len(surfaceEntries) > 0 {
		sb.WriteString("\n**Attack surface**\n")
		// One-line inventory: "8 subdomains · 10 IPs · 4 ports · …"
		invParts := make([]string, 0, len(surfaceEntries))
		for _, e := range surfaceEntries {
			invParts = append(invParts, fmt.Sprintf("%d %s", e.count, e.label))
		}
		fmt.Fprintf(&sb, "%s\n", strings.Join(invParts, " · "))

		// For the top three surface types only, list a few samples.
		// Listing every type would balloon the output and we already
		// have the inventory line above for visibility.
		topN := 3
		if len(surfaceEntries) < topN {
			topN = len(surfaceEntries)
		}
		for _, e := range surfaceEntries[:topN] {
			samples := sampleValues(byType[e.etype], 4)
			if len(samples) == 0 {
				continue
			}
			fmt.Fprintf(&sb, "  • %s: %s", e.label, strings.Join(truncateAll(samples, 60), ", "))
			if e.count > len(samples) {
				fmt.Fprintf(&sb, ", +%d more", e.count-len(samples))
			}
			sb.WriteString("\n")
		}
	}

	// ── Low-signal long tail ─────────────────────────────────────
	var lowParts []string
	lowTotal := 0
	for _, c := range counts {
		tier, label, _ := classifyEntityType(c.EntityType)
		if tier != tierLow {
			continue
		}
		lowParts = append(lowParts, fmt.Sprintf("%d %s", c.Count, label))
		lowTotal += c.Count
	}
	if len(lowParts) > 0 {
		sort.Strings(lowParts) // stable visual ordering
		fmt.Fprintf(&sb, "\n**Other** (%d): %s\n", lowTotal, strings.Join(lowParts, ", "))
	}

	// ── Drill-down hint ──────────────────────────────────────────
	sb.WriteString("\n_Reply `show <type>` to list values (e.g. `show secrets`, `show subdomains`)._")

	return sb.String()
}

// sampleValues returns up to n distinct values from the findings
// slice. Caller-side dedup matters because the findings table is
// dual-write (entities + findings) and a single value can show up
// twice with different metadata. Order preserves first-seen.
func sampleValues(findings []store.Finding, n int) []string {
	if n <= 0 || len(findings) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, n)
	for _, f := range findings {
		v := strings.TrimSpace(f.Value)
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
		if len(out) >= n {
			break
		}
	}
	return out
}

// truncateAll applies truncate (defined in formatter.go) to each
// entry. Used for the comma-joined attack-surface sample lines where
// each individual value should fit even if the join would overflow.
func truncateAll(values []string, n int) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = truncate(v, n)
	}
	return out
}
