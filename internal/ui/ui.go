// Package ui provides styled terminal output for Zoidberg using charmbracelet/lipgloss.
//
// All terminal styling is centralized here so that main.go, eval.go, and
// other entry points only call high-level functions instead of mixing
// fmt.Printf with ANSI escape codes.
package ui

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/term"
)

// ── Color palette ──────────────────────────────────────────────────────────
// Zoidberg-themed: red-orange (lobster), teal (ocean), muted grays.

var (
	// Primary colors
	colorLobster = lipgloss.Color("#E84D39") // Zoidberg red-orange
	colorClaw    = lipgloss.Color("#FF6B4A") // Lighter claw accent
	colorOcean   = lipgloss.Color("#38BDF8") // Teal/ocean blue
	colorSeafoam = lipgloss.Color("#34D399") // Green success
	colorSand    = lipgloss.Color("#FBBF24") // Yellow/sand warning
	colorInk     = lipgloss.Color("#94A3B8") // Muted gray for secondary text
	colorDeep    = lipgloss.Color("#64748B") // Darker gray for borders
	colorCoral   = lipgloss.Color("#FB7185") // Coral for errors
	colorPurple  = lipgloss.Color("#A78BFA") // Purple for discoveries
	colorWhite   = lipgloss.Color("#F8FAFC") // Near-white for emphasis
)

// ── Lipgloss styles ────────────────────────────────────────────────────────

var (
	// Banner / headings
	BannerStyle = lipgloss.NewStyle().
			Foreground(colorLobster).
			Bold(true)

	VersionStyle = lipgloss.NewStyle().
			Foreground(colorInk)

	// Section headers
	HeaderStyle = lipgloss.NewStyle().
			Foreground(colorOcean).
			Bold(true)

	// Key-value labels in startup banner
	LabelStyle = lipgloss.NewStyle().
			Foreground(colorDeep).
			Width(13)

	ValueStyle = lipgloss.NewStyle().
			Foreground(colorWhite)

	// Iteration events
	IterStyle = lipgloss.NewStyle().
			Foreground(colorOcean).
			Bold(true)

	GapStyle = lipgloss.NewStyle().
			Foreground(colorInk)

	ToolStyle = lipgloss.NewStyle().
			Foreground(colorClaw).
			Bold(true)

	ReasonStyle = lipgloss.NewStyle().
			Foreground(colorInk)

	DurationStyle = lipgloss.NewStyle().
			Foreground(colorDeep)

	// Findings / signals
	FindingStyle = lipgloss.NewStyle().
			Foreground(colorSeafoam)

	SignalStyle = lipgloss.NewStyle().
			Foreground(colorPurple)

	DiscoveryStyle = lipgloss.NewStyle().
			Foreground(colorPurple).
			Bold(true)

	// Cost
	CostStyle = lipgloss.NewStyle().
			Foreground(colorSand)

	// Status
	SuccessStyle = lipgloss.NewStyle().
			Foreground(colorSeafoam).
			Bold(true)

	ErrorStyle = lipgloss.NewStyle().
			Foreground(colorCoral).
			Bold(true)

	WarnStyle = lipgloss.NewStyle().
			Foreground(colorSand).
			Bold(true)

	// Borders / separators
	DividerStyle = lipgloss.NewStyle().
			Foreground(colorDeep)

	// Summary box
	SummaryBoxStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colorOcean).
			Padding(0, 1)

	// Sub-agent
	SubAgentStyle = lipgloss.NewStyle().
			Foreground(colorPurple)

	// Eval table
	EvalHeaderStyle = lipgloss.NewStyle().
			Foreground(colorOcean).
			Bold(true)

	EvalPassStyle = lipgloss.NewStyle().
			Foreground(colorSeafoam)

	EvalFailStyle = lipgloss.NewStyle().
			Foreground(colorCoral)

	EvalScoreHighStyle = lipgloss.NewStyle().
				Foreground(colorSeafoam).
				Bold(true)

	EvalScoreMidStyle = lipgloss.NewStyle().
				Foreground(colorSand)

	EvalScoreLowStyle = lipgloss.NewStyle().
				Foreground(colorCoral)
)

// ── ASCII art banner ───────────────────────────────────────────────────────

// Banner prints the Zoidberg startup banner.
func Banner(version string) string {
	title := BannerStyle.Render("ZOIDBERG") + " " + VersionStyle.Render("v"+version)
	tagline := VersionStyle.Render("  Why not Zoidberg?")
	return title + "\n" + tagline
}

// ── Startup info ───────────────────────────────────────────────────────────

// KV formats a label-value pair for the startup banner.
func KV(label, value string) string {
	return LabelStyle.Render(label+":") + " " + ValueStyle.Render(value)
}

// Divider returns a styled horizontal line.
func Divider(width int) string {
	return DividerStyle.Render(strings.Repeat("─", width))
}

// ── Iteration event formatters ─────────────────────────────────────────────

// IterationStart formats the iteration header line.
func IterationStart(iteration int, gap string) string {
	iter := IterStyle.Render(fmt.Sprintf("[iter %d]", iteration))
	g := GapStyle.Render(gap)
	return "\n" + iter + " " + g
}

// ToolSelected formats the tool selection line.
func ToolSelected(tool, reason string) string {
	t := ToolStyle.Render(tool)
	r := ReasonStyle.Render(reason)
	return fmt.Sprintf("  🦞 %s %s %s", LabelStyle.Render("Tool:"), t, r)
}

// ToolComplete formats the tool completion line.
func ToolComplete(durationMs int64, exitCode int) string {
	dur := DurationStyle.Render(fmt.Sprintf("%dms", durationMs))
	exitStr := ""
	if exitCode == 0 {
		exitStr = SuccessStyle.Render("exit 0")
	} else {
		exitStr = ErrorStyle.Render(fmt.Sprintf("exit %d", exitCode))
	}
	return fmt.Sprintf("  %s %s (%s)", SuccessStyle.Render("~"), dur, exitStr)
}

// FindingsNew formats the new findings line.
func FindingsNew(count int, types map[string]int) string {
	parts := []string{}
	for t, c := range types {
		parts = append(parts, fmt.Sprintf("%s=%d", t, c))
	}
	countStr := FindingStyle.Render(fmt.Sprintf("%d", count))
	detail := ""
	if len(parts) > 0 {
		detail = " " + DurationStyle.Render("("+strings.Join(parts, ", ")+")")
	}
	return fmt.Sprintf("  %s New findings: %s%s", FindingStyle.Render("+"), countStr, detail)
}

// SignalsDetected formats the signals line.
func SignalsDetected(tool string, count int) string {
	return fmt.Sprintf("  %s Signals: %s from %s",
		SignalStyle.Render("!"),
		SignalStyle.Render(fmt.Sprintf("%d", count)),
		ToolStyle.Render(tool))
}

// DiscoveryActions formats the discovery line.
func DiscoveryActions(count int) string {
	return fmt.Sprintf("  %s Discovery: %s new objectives queued",
		DiscoveryStyle.Render("*"),
		DiscoveryStyle.Render(fmt.Sprintf("%d", count)))
}

// Analysis formats the analysis result.
func Analysis(done bool, reason string) string {
	if done {
		return fmt.Sprintf("  %s %s", SuccessStyle.Render("DONE"), ReasonStyle.Render(reason))
	}
	return fmt.Sprintf("  %s %s", IterStyle.Render("-->"), ReasonStyle.Render(reason))
}

// CostUpdate formats the cost line.
func CostUpdate(total float64, tokens int) string {
	cost := CostStyle.Render(fmt.Sprintf("$%.4f", total))
	tok := DurationStyle.Render(fmt.Sprintf("(%d tokens)", tokens))
	return fmt.Sprintf("  %s Cost: %s %s", CostStyle.Render("$"), cost, tok)
}

// Done formats the final done line.
func Done(reason string, iterations int) string {
	return fmt.Sprintf("\n%s %s (after %d iterations)",
		SuccessStyle.Render("Done:"),
		ReasonStyle.Render(reason),
		iterations)
}

// Error formats an error event.
func Error(tool, message string) string {
	if tool != "" {
		return fmt.Sprintf("  %s [%s]: %s",
			ErrorStyle.Render("ERROR"),
			ToolStyle.Render(tool),
			message)
	}
	return fmt.Sprintf("  %s %s", ErrorStyle.Render("ERROR:"), message)
}

// Warning formats a non-blocking warning event (guardrails, soft limits).
func Warning(tool, message string) string {
	if tool != "" {
		return fmt.Sprintf("  %s [%s]: %s",
			WarnStyle.Render("WARN"),
			ToolStyle.Render(tool),
			message)
	}
	return fmt.Sprintf("  %s %s", WarnStyle.Render("WARN:"), message)
}

// ToolTimeout formats a clear, actionable timeout message for the user.
// Shows what happened, why, and what actions the user can take.
// Tips come from the tool's YAML manifest (timeout_tips); a generic fallback
// is used when the manifest has none.
func ToolTimeout(tool string, args map[string]string, timeoutSec int, tips []string) string {
	var b strings.Builder

	// Header
	b.WriteString(fmt.Sprintf("\n  %s %s timed out after %s\n",
		WarnStyle.Render("TIMEOUT"),
		ToolStyle.Render(tool),
		WarnStyle.Render(fmt.Sprintf("%dm%ds", timeoutSec/60, timeoutSec%60))))

	// What was attempted
	target := args["target"]
	preset := args["preset"]
	flags := args["flags"]

	b.WriteString(DividerStyle.Render("  ┌─────────────────────────────────────────") + "\n")
	if target != "" {
		b.WriteString(fmt.Sprintf("  %s Target:  %s\n",
			DividerStyle.Render("│"),
			ValueStyle.Render(target)))
	}
	if preset != "" {
		b.WriteString(fmt.Sprintf("  %s Preset:  %s\n",
			DividerStyle.Render("│"),
			ValueStyle.Render(preset)))
	}
	if flags != "" {
		b.WriteString(fmt.Sprintf("  %s Flags:   %s\n",
			DividerStyle.Render("│"),
			ValueStyle.Render(flags)))
	}
	b.WriteString(DividerStyle.Render("  └─────────────────────────────────────────") + "\n")

	// Tool-specific advice from manifest, or generic fallback.
	if len(tips) == 0 {
		tips = []string{
			fmt.Sprintf("Increase timeout: edit tools/%s.yaml → timeout: %d (currently %d)",
				tool, timeoutSec+300, timeoutSec),
		}
	}
	b.WriteString(fmt.Sprintf("  %s The agent will try a different approach. If this keeps happening:\n",
		HeaderStyle.Render("Tip:")))
	for i, tip := range tips {
		b.WriteString(fmt.Sprintf("  %s %s\n",
			IterStyle.Render(fmt.Sprintf("%d.", i+1)),
			ReasonStyle.Render(tip)))
	}

	return b.String()
}

// ToolSplit formats the target-splitting event showing fan-out details.
func ToolSplit(tool, target, strategy string, shardCount, maxParallel int) string {
	return fmt.Sprintf("  %s %s splitting %s into %s shards (%s parallel, strategy: %s)",
		ToolStyle.Render("SPLIT"),
		ToolStyle.Render(tool),
		ValueStyle.Render(target),
		HeaderStyle.Render(fmt.Sprintf("%d", shardCount)),
		HeaderStyle.Render(fmt.Sprintf("%d", maxParallel)),
		ReasonStyle.Render(strategy))
}

// SubAgentSpawn formats the sub-agent spawn event.
func SubAgentSpawn(agentID, gapType string, tools []string) string {
	return fmt.Sprintf("  %s Spawned %s for %s (%s)",
		SubAgentStyle.Render(">>"),
		SubAgentStyle.Render(agentID),
		HeaderStyle.Render(gapType),
		DurationStyle.Render(strings.Join(tools, ", ")))
}

// SubAgentComplete formats the sub-agent completion event.
func SubAgentComplete(agentID, gapType, stopReason string, turns int) string {
	return fmt.Sprintf("  %s Completed %s: %s (%d turns, %s)",
		SubAgentStyle.Render("<<"),
		SubAgentStyle.Render(agentID),
		HeaderStyle.Render(gapType),
		turns,
		ReasonStyle.Render(stopReason))
}

// ── Session summary ────────────────────────────────────────────────────────

// SessionSummary formats the end-of-session summary block.
// This is the legacy summary that shows entity type counts only.
func SessionSummary(iterations int, status string, cost float64, tokens int, findings map[string]int) string {
	var b strings.Builder

	b.WriteString(HeaderStyle.Render("Session Complete") + "\n")

	statusStr := status
	switch status {
	case "completed", "done":
		statusStr = SuccessStyle.Render(status)
	case "stopped":
		statusStr = WarnStyle.Render("stopped")
	case "failed":
		statusStr = ErrorStyle.Render(status)
	default:
		statusStr = WarnStyle.Render(status)
	}

	statsLine := fmt.Sprintf("%s %s  %s %s  %s %s  %s %s",
		DividerStyle.Render("iters:"), ValueStyle.Render(fmt.Sprintf("%d", iterations)),
		DividerStyle.Render("status:"), statusStr,
		DividerStyle.Render("cost:"), CostStyle.Render(fmt.Sprintf("$%.4f", cost)),
		DividerStyle.Render("tokens:"), ValueStyle.Render(fmt.Sprintf("%d", tokens)))
	b.WriteString(statsLine + "\n")

	if len(findings) > 0 {
		b.WriteString("\n")
		names := sortedKeys(findings)
		var parts []string
		for _, name := range names {
			parts = append(parts, fmt.Sprintf("%s %s",
				FindingStyle.Render(fmt.Sprintf("%d", findings[name])),
				DividerStyle.Render(name)))
		}
		b.WriteString(strings.Join(parts, "  ") + "\n")
	}

	return SummaryBoxStyle.Render(b.String())
}

// ── Host inventory summary ─────────────────────────────────────────────────
// Flat tree display: each host with its findings grouped underneath.

// FindingItem is a minimal finding representation for the UI layer.
// Keeps the UI decoupled from the store package.
type FindingItem struct {
	EntityType string
	Value      string
	SourceTool string
	Severity   string
}

// maxItemsPerType is the max findings shown per entity type under a host.
const maxItemsPerType = 5

// hostEntityTypes are entity types that represent hosts themselves.
var hostEntityTypes = map[string]bool{
	"ip":     true,
	"domain": true,
}

// SessionSummaryInventory formats the end-of-session summary with a host
// inventory tree. Findings are grouped by host — endpoints are associated
// by extracting the hostname from the URL, other findings that can't be
// associated show under a catch-all group.
func SessionSummaryInventory(iterations int, status string, cost float64, tokens int, findings []FindingItem) string {
	var b strings.Builder

	// ── Header: compact stats ──
	b.WriteString(HeaderStyle.Render("Session Complete") + "\n")

	statusStr := status
	switch status {
	case "completed", "done":
		statusStr = SuccessStyle.Render(status)
	case "stopped":
		statusStr = WarnStyle.Render("stopped")
	case "failed":
		statusStr = ErrorStyle.Render(status)
	default:
		statusStr = WarnStyle.Render(status)
	}

	statsLine := fmt.Sprintf("%s %s  %s %s  %s %s  %s %s",
		DividerStyle.Render("iters:"), ValueStyle.Render(fmt.Sprintf("%d", iterations)),
		DividerStyle.Render("status:"), statusStr,
		DividerStyle.Render("cost:"), CostStyle.Render(fmt.Sprintf("$%.4f", cost)),
		DividerStyle.Render("tokens:"), ValueStyle.Render(fmt.Sprintf("%d", tokens)))
	b.WriteString(statsLine + "\n")

	if len(findings) == 0 {
		return SummaryBoxStyle.Render(b.String())
	}

	// ── Build host inventory ──
	hosts, unassociated, totals := buildHostInventory(findings)

	// ── Host inventory ──
	if len(hosts) > 0 {
		b.WriteString("\n")

		hostNames := sortedHostNames(hosts)
		for _, host := range hostNames {
			items := hosts[host]

			hostColor := colorOcean
			if isIP(host) {
				hostColor = colorWhite
			}
			b.WriteString("  " + lipgloss.NewStyle().Foreground(hostColor).Bold(true).Render(host) + "\n")

			// Group items by entity type under this host.
			byType := groupByEntityType(items)
			typeNames := sortedKeys(byType)

			for _, typeName := range typeNames {
				typeItems := byType[typeName]
				label := DividerStyle.Render(typeName + ":")
				valuesStr := formatFindingValues(typeItems)
				b.WriteString(fmt.Sprintf("    %s %s\n", label, valuesStr))
			}
		}
	}

	// ── Unassociated findings ──
	if len(unassociated) > 0 {
		byType := groupByEntityType(unassociated)
		typeNames := sortedKeys(byType)

		for _, typeName := range typeNames {
			if hostEntityTypes[typeName] {
				continue // hosts already shown above
			}
			typeItems := byType[typeName]
			label := DividerStyle.Render(typeName + ":")
			valuesStr := formatFindingValues(typeItems)
			b.WriteString(fmt.Sprintf("  %s %s\n", label, valuesStr))
		}
	}

	// ── Totals: compact ──
	if len(totals) > 0 {
		b.WriteString("\n")
		totalNames := sortedKeys(totals)
		var parts []string
		for _, name := range totalNames {
			parts = append(parts, fmt.Sprintf("%s %s",
				FindingStyle.Render(fmt.Sprintf("%d", totals[name])),
				DividerStyle.Render(name)))
		}
		b.WriteString(strings.Join(parts, "  ") + "\n")
	}

	return SummaryBoxStyle.MaxWidth(termWidth()).Render(b.String())
}

// buildHostInventory groups findings into per-host buckets.
// Returns: host->findings map, unassociated findings, totals by entity type.
func buildHostInventory(findings []FindingItem) (
	hosts map[string][]FindingItem,
	unassociated []FindingItem,
	totals map[string]int,
) {
	hosts = make(map[string][]FindingItem)
	totals = make(map[string]int)

	// First pass: collect all known hosts (ip + domain findings).
	knownHosts := make(map[string]bool)
	for _, f := range findings {
		totals[f.EntityType]++
		if hostEntityTypes[f.EntityType] {
			knownHosts[f.Value] = true
		}
	}

	// Second pass: associate findings with hosts.
	for _, f := range findings {
		// Host findings themselves go under their own entry.
		if hostEntityTypes[f.EntityType] {
			// Don't list the host as a finding under itself.
			continue
		}

		// Try to extract a host from endpoint URLs.
		if f.EntityType == "endpoint" {
			if host := extractHostFromURL(f.Value); host != "" {
				if knownHosts[host] {
					hosts[host] = append(hosts[host], f)
					continue
				}
				// Host in URL not in our known hosts — still group by it.
				hosts[host] = append(hosts[host], f)
				continue
			}
		}

		// Try to extract a host from port values like "tcp:80" — no host info.
		// Try to extract a host from service values like "80:http" — no host info.
		// These can't be associated. Fall through.

		unassociated = append(unassociated, f)
	}

	// If we have known hosts that have no associated findings, still list them.
	for host := range knownHosts {
		if _, exists := hosts[host]; !exists {
			hosts[host] = nil // empty slice — host discovered but no child findings
		}
	}

	return hosts, unassociated, totals
}

// extractHostFromURL tries to parse a URL and return the hostname.
// Works for full URLs (https://example.com/path) and relative paths (returns "").
func extractHostFromURL(val string) string {
	// Relative paths have no host.
	if strings.HasPrefix(val, "/") {
		return ""
	}

	// Try to parse as URL.
	u, err := url.Parse(val)
	if err != nil {
		return ""
	}

	host := u.Hostname()
	if host == "" {
		return ""
	}

	return host
}

// groupByEntityType groups findings by their entity type.
func groupByEntityType(items []FindingItem) map[string][]FindingItem {
	result := make(map[string][]FindingItem)
	for _, item := range items {
		result[item.EntityType] = append(result[item.EntityType], item)
	}
	return result
}

// formatFindingValues formats a list of findings into a compact display string.
// Shows up to maxItemsPerType values, with severity badges for vulns.
func formatFindingValues(items []FindingItem) string {
	if len(items) == 0 {
		return DurationStyle.Render("(none)")
	}

	// Sort by value for stable output.
	sorted := make([]FindingItem, len(items))
	copy(sorted, items)
	sort.Slice(sorted, func(i, j int) bool {
		// Sort vulns by severity first (critical > high > medium > low > info).
		if sorted[i].Severity != sorted[j].Severity {
			return sevOrder(sorted[i].Severity) < sevOrder(sorted[j].Severity)
		}
		return sorted[i].Value < sorted[j].Value
	})

	show := sorted
	overflow := 0
	if len(show) > maxItemsPerType {
		overflow = len(show) - maxItemsPerType
		show = show[:maxItemsPerType]
	}

	var parts []string
	for _, item := range show {
		val := item.Value
		// Truncate long values.
		if len(val) > 40 {
			val = val[:37] + "..."
		}
		if item.Severity != "" && item.Severity != "info" {
			val = val + " " + sevBadge(item.Severity)
		}
		parts = append(parts, val)
	}

	result := strings.Join(parts, DividerStyle.Render(", "))
	if overflow > 0 {
		result += DurationStyle.Render(fmt.Sprintf(" (+%d more)", overflow))
	}
	return result
}

// sevOrder returns sort priority for severity (lower = more severe).
func sevOrder(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	default:
		return 5
	}
}

// sevBadge returns a styled severity label.
func sevBadge(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return lipgloss.NewStyle().Foreground(colorCoral).Bold(true).Render("[CRIT]")
	case "high":
		return lipgloss.NewStyle().Foreground(colorCoral).Render("[HIGH]")
	case "medium":
		return lipgloss.NewStyle().Foreground(colorSand).Render("[MED]")
	case "low":
		return lipgloss.NewStyle().Foreground(colorInk).Render("[LOW]")
	default:
		return ""
	}
}

// sortedHostNames returns host names sorted: IPs first (numerically), then domains alphabetically.
func sortedHostNames(hosts map[string][]FindingItem) []string {
	var ips, domains []string
	for host := range hosts {
		if isIP(host) {
			ips = append(ips, host)
		} else {
			domains = append(domains, host)
		}
	}
	sort.Strings(ips)
	sort.Strings(domains)
	return append(ips, domains...)
}

// isIP returns true if the string looks like an IP address.
func isIP(s string) bool {
	for _, c := range s {
		if c != '.' && c != ':' && !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') && !(c >= 'A' && c <= 'F') {
			return false
		}
	}
	return strings.Contains(s, ".") || strings.Contains(s, ":")
}

// sortedKeys returns map keys in sorted order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ── Terminal width ──────────────────────────────────────────────────────────

// termWidth returns the current terminal width, falling back to 80 columns.
func termWidth() int {
	w, _, err := term.GetSize(os.Stdout.Fd())
	if err != nil || w <= 0 {
		return 80
	}
	return w
}

// truncToWidth truncates a plain string to fit within maxLen visible characters.
// Uses []rune slicing for correct UTF-8 handling.
func truncToWidth(s string, maxLen int) string {
	if maxLen <= 3 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	return string(runes[:maxLen-3]) + "..."
}

// ── Host resolution & grouping ─────────────────────────────────────────────

// resolveHostIPs does a quick DNS lookup for a hostname, returning resolved IPs.
// Returns nil if the host doesn't resolve. Uses a short timeout to avoid blocking.
func resolveHostIPs(hostname string) []string {
	// Already an IP? No resolution needed.
	if net.ParseIP(hostname) != nil {
		return []string{hostname}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, hostname)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	return addrs
}

// mergedHost represents a group of related hosts (domain + IPs) for the same
// endpoint, displayed together.
type mergedHost struct {
	// Primary is the display node (prefer domain over raw IP).
	Primary *TreeNode
	// Aliases are other names/IPs for the same endpoint (shown inline).
	Aliases []string
	// AllChildren is the merged set of children from all constituent roots.
	AllChildren []*TreeNode
}

// mergeAndFilterHosts groups host roots that resolve to the same IP(s) and
// filters out domains that no longer resolve (unless they have children —
// those have real data worth showing).
func mergeAndFilterHosts(hostRoots []*TreeNode) []*mergedHost {
	// Step 1: Resolve all domain/subdomain roots.
	type resolved struct {
		node *TreeNode
		ips  []string // nil = didn't resolve
	}
	var items []resolved
	for _, h := range hostRoots {
		if h.NodeType == "ip" {
			items = append(items, resolved{node: h, ips: []string{h.Value}})
		} else {
			ips := resolveHostIPs(h.Value)
			items = append(items, resolved{node: h, ips: ips})
		}
	}

	// Step 2: Build IP → [nodes] index for grouping.
	ipToNodes := make(map[string][]*resolved)
	var noResolve []*resolved
	for i := range items {
		r := &items[i]
		if len(r.ips) == 0 {
			noResolve = append(noResolve, r)
			continue
		}
		for _, ip := range r.ips {
			ipToNodes[ip] = append(ipToNodes[ip], r)
		}
	}

	// Step 3: Group nodes that share any IP. Use union-find-like approach.
	visited := make(map[*TreeNode]bool)
	var result []*mergedHost

	for _, r := range items {
		if visited[r.node] || len(r.ips) == 0 {
			continue
		}

		// Collect all nodes reachable through shared IPs.
		group := make(map[*TreeNode]*resolved)
		ipQueue := make([]string, 0, len(r.ips))
		ipQueue = append(ipQueue, r.ips...)
		seenIP := make(map[string]bool)

		for len(ipQueue) > 0 {
			ip := ipQueue[0]
			ipQueue = ipQueue[1:]
			if seenIP[ip] {
				continue
			}
			seenIP[ip] = true
			for _, peer := range ipToNodes[ip] {
				if group[peer.node] != nil {
					continue
				}
				group[peer.node] = peer
				for _, peerIP := range peer.ips {
					if !seenIP[peerIP] {
						ipQueue = append(ipQueue, peerIP)
					}
				}
			}
		}

		// Pick primary: prefer domain/subdomain over raw IP.
		var primary *resolved
		var aliases []string
		var allChildren []*TreeNode

		for node, res := range group {
			visited[node] = true
			allChildren = append(allChildren, node.Children...)
			if primary == nil {
				primary = res
			} else if (node.NodeType == "domain" || node.NodeType == "subdomain") && primary.node.NodeType == "ip" {
				// Domain takes priority over IP.
				aliases = append(aliases, primary.node.Value)
				primary = res
			} else {
				aliases = append(aliases, node.Value)
			}
		}

		sort.Strings(aliases)
		result = append(result, &mergedHost{
			Primary:     primary.node,
			Aliases:     aliases,
			AllChildren: allChildren,
		})
	}

	// Step 4: Non-resolving domains — only show if they have children (real data).
	for _, r := range noResolve {
		if visited[r.node] {
			continue
		}
		if len(r.node.Children) > 0 {
			result = append(result, &mergedHost{
				Primary:     r.node,
				Aliases:     []string{"unresolved"},
				AllChildren: r.node.Children,
			})
		}
		// Else: skip entirely — stale host with no data.
	}

	// Sort: domains first (alphabetical), then IPs.
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i].Primary, result[j].Primary
		aIsIP := a.NodeType == "ip"
		bIsIP := b.NodeType == "ip"
		if aIsIP != bIsIP {
			return !aIsIP // domains first
		}
		return a.Value < b.Value
	})

	return result
}

// ── Compact tree-based session summary ─────────────────────────────────────
// Dense, information-rich display built from the hierarchical recon tree.
// Everything for a host is grouped together. Ports are rendered inline.
// No verbose section headers. Terminal-width-aware.

// SessionSummaryWithTree formats the end-of-session summary using the
// hierarchical recon tree for a dense, information-rich host inventory.
// Falls back to the legacy summary if no tree data is available.
func SessionSummaryWithTree(iterations int, status string, cost float64, tokens int, roots []*TreeNode) string {
	tw := termWidth()
	// Box border + padding eats 4 chars (│ + space on each side).
	innerWidth := tw - 4
	if innerWidth < 40 {
		innerWidth = 40
	}

	var b strings.Builder

	// ── Header: single compact stats line ──
	b.WriteString(HeaderStyle.Render("Session Complete") + "\n")

	statusStr := status
	switch status {
	case "completed", "done":
		statusStr = SuccessStyle.Render(status)
	case "stopped":
		statusStr = WarnStyle.Render("stopped")
	case "failed":
		statusStr = ErrorStyle.Render(status)
	default:
		statusStr = WarnStyle.Render(status)
	}

	// Compact single-line stats.
	statsLine := fmt.Sprintf("%s %s  %s %s  %s %s  %s %s",
		DividerStyle.Render("iters:"), ValueStyle.Render(fmt.Sprintf("%d", iterations)),
		DividerStyle.Render("status:"), statusStr,
		DividerStyle.Render("cost:"), CostStyle.Render(fmt.Sprintf("$%.4f", cost)),
		DividerStyle.Render("tokens:"), ValueStyle.Render(fmt.Sprintf("%d", tokens)))
	b.WriteString(statsLine + "\n")

	if len(roots) == 0 {
		return SummaryBoxStyle.Render(b.String())
	}

	// Count nodes by type for the totals row.
	typeCounts := make(map[string]int)
	for _, root := range roots {
		countNodeTypes(root, typeCounts)
	}

	// Separate roots into hosts (ip/domain) and other (orphan ports, vulns, etc.).
	var hostRoots, otherRoots []*TreeNode
	for _, root := range roots {
		switch root.NodeType {
		case "ip", "domain", "subdomain":
			hostRoots = append(hostRoots, root)
		default:
			otherRoots = append(otherRoots, root)
		}
	}

	// Sort hosts: IPs first (numerically-ish), then domains alphabetically.
	sort.Slice(hostRoots, func(i, j int) bool {
		a, b := hostRoots[i], hostRoots[j]
		aIsIP := a.NodeType == "ip"
		bIsIP := b.NodeType == "ip"
		if aIsIP != bIsIP {
			return aIsIP // IPs first
		}
		return a.Value < b.Value
	})

	// ── Hosts: merge related roots and filter non-resolving ──
	if len(hostRoots) > 0 {
		merged := mergeAndFilterHosts(hostRoots)
		if len(merged) > 0 {
			b.WriteString("\n")
			for _, mh := range merged {
				renderMergedHost(&b, mh, innerWidth)
			}
		}
	}

	// ── Orphan nodes (ports/services/vulns without a parent host) ──
	if len(otherRoots) > 0 {
		orphansByType := make(map[string][]*TreeNode)
		for _, n := range otherRoots {
			orphansByType[n.NodeType] = append(orphansByType[n.NodeType], n)
		}
		typeNames := sortedKeys(orphansByType)

		for _, typeName := range typeNames {
			nodes := orphansByType[typeName]
			typeColor := nodeTypeColor(typeName)
			label := DividerStyle.Render(typeName + ":")
			var vals []string
			for i, n := range nodes {
				if i >= 8 {
					vals = append(vals, DurationStyle.Render(fmt.Sprintf("+%d more", len(nodes)-8)))
					break
				}
				vals = append(vals, lipgloss.NewStyle().Foreground(typeColor).Render(truncToWidth(n.Value, 30)))
			}
			b.WriteString(fmt.Sprintf("  %s %s\n", label, strings.Join(vals, DividerStyle.Render(", "))))
		}
	}

	// ── Totals: single compact line ──
	if len(typeCounts) > 0 {
		b.WriteString("\n")
		totalNames := sortedKeys(typeCounts)
		var parts []string
		for _, name := range totalNames {
			parts = append(parts, fmt.Sprintf("%s %s",
				FindingStyle.Render(fmt.Sprintf("%d", typeCounts[name])),
				DividerStyle.Render(name)))
		}
		// Wrap totals across lines if they exceed innerWidth.
		line := ""
		for i, part := range parts {
			sep := "  "
			if i == 0 {
				sep = ""
			}
			candidate := line + sep + part
			if len(line) > 0 && ansi.StringWidth(candidate) > innerWidth {
				b.WriteString(line + "\n")
				line = part
			} else {
				line = candidate
			}
		}
		if line != "" {
			b.WriteString(line + "\n")
		}
	}

	return SummaryBoxStyle.MaxWidth(tw).Render(b.String())
}

// renderMergedHost renders a merged host group with all related info grouped tightly.
// Aliases (other hostnames/IPs for the same endpoint) are shown inline.
//
// Output:
//
//	example.com → 93.184.216.34  (subfinder)
//	  22/tcp ssh OpenSSH_9.6, 80/tcp http nginx, 443/tcp https
//	  subs: www, api, mail (+4 more)
//	  tech: React, jQuery  urls: /login, /api/v1
//	  !! CVE-2024-1234 [CRIT]
func renderMergedHost(b *strings.Builder, mh *mergedHost, maxWidth int) {
	host := mh.Primary
	typeColor := nodeTypeColor(host.NodeType)
	// Truncate very long hostnames (Azure/cloud infra can produce 60+ char names).
	hostVal := host.Value
	maxHostLen := maxWidth - 10 // leave room for arrow, source
	if maxHostLen < 40 {
		maxHostLen = 40
	}
	hostLabel := lipgloss.NewStyle().Foreground(typeColor).Bold(true).Render(truncToWidth(hostVal, maxHostLen))
	source := ""
	if host.SourceTool != "" {
		source = "  " + DurationStyle.Render("("+host.SourceTool+")")
	}

	// Show aliases (merged IPs/hostnames) inline after the primary.
	// Cap to 3 aliases to prevent line explosion with cloud infrastructure
	// (Azure/AWS CNAME chains can produce 10+ intermediate hostnames).
	aliasStr := ""
	if len(mh.Aliases) > 0 {
		// Filter out "unresolved" tag for display.
		var displayAliases []string
		isUnresolved := false
		for _, a := range mh.Aliases {
			if a == "unresolved" {
				isUnresolved = true
			} else {
				displayAliases = append(displayAliases, a)
			}
		}
		if len(displayAliases) > 0 {
			maxAliases := 3
			overflow := 0
			if len(displayAliases) > maxAliases {
				overflow = len(displayAliases) - maxAliases
				displayAliases = displayAliases[:maxAliases]
			}
			var styledAliases []string
			for _, a := range displayAliases {
				styledAliases = append(styledAliases,
					lipgloss.NewStyle().Foreground(colorInk).Render(truncToWidth(a, 40)))
			}
			aliasStr = " " + DividerStyle.Render("→") + " " + strings.Join(styledAliases, DividerStyle.Render(", "))
			if overflow > 0 {
				aliasStr += DurationStyle.Render(fmt.Sprintf(" +%d", overflow))
			}
		}
		if isUnresolved {
			aliasStr += " " + WarnStyle.Render("[no dns]")
		}
	}

	// Categorize ALL children from the merged group.
	var (
		subdomains []*TreeNode
		ports      []*TreeNode
		vulns      []*TreeNode
		urls       []*TreeNode
		techs      []*TreeNode
		ipChildren []*TreeNode
		other      []*TreeNode
	)

	for _, child := range mh.AllChildren {
		switch child.NodeType {
		case "subdomain":
			subdomains = append(subdomains, child)
		case "port":
			ports = append(ports, child)
		case "vulnerability":
			vulns = append(vulns, child)
		case "url", "endpoint":
			urls = append(urls, child)
		case "technology":
			techs = append(techs, child)
		case "ip":
			ipChildren = append(ipChildren, child)
		default:
			other = append(other, child)
		}
	}

	// Collect subdomain IPs and their ports into the main lists.
	for _, sub := range subdomains {
		for _, subChild := range sub.Children {
			switch subChild.NodeType {
			case "ip":
				// Promote IP's ports to the main port list.
				for _, ipChild := range subChild.Children {
					if ipChild.NodeType == "port" {
						ports = append(ports, ipChild)
					}
				}
			case "port":
				ports = append(ports, subChild)
			}
		}
	}
	// Promote IP children's ports.
	for _, ip := range ipChildren {
		for _, ipChild := range ip.Children {
			if ipChild.NodeType == "port" {
				ports = append(ports, ipChild)
			}
		}
	}

	// Deduplicate ports by value.
	ports = deduplicateNodes(ports)

	// Host line.
	b.WriteString("  " + hostLabel + aliasStr + source + "\n")

	// Ports: inline comma-separated.
	if len(ports) > 0 {
		renderInlinePorts(b, ports, "    ", maxWidth)
	}

	// Subdomains: compact comma-separated.
	if len(subdomains) > 0 {
		subColor := nodeTypeColor("subdomain")
		var subVals []string
		max := 6
		for i, s := range subdomains {
			if i >= max {
				subVals = append(subVals, DurationStyle.Render(fmt.Sprintf("+%d", len(subdomains)-max)))
				break
			}
			subVals = append(subVals, lipgloss.NewStyle().Foreground(subColor).Render(s.Value))
		}
		b.WriteString("    " + DividerStyle.Render("subs:") + " " + strings.Join(subVals, DividerStyle.Render(", ")) + "\n")
	}

	// Inline metadata: tech + urls on one line.
	var metaParts []string
	if len(techs) > 0 {
		techColor := nodeTypeColor("technology")
		var techVals []string
		max := 4
		for i, t := range techs {
			if i >= max {
				techVals = append(techVals, DurationStyle.Render(fmt.Sprintf("+%d", len(techs)-max)))
				break
			}
			techVals = append(techVals, lipgloss.NewStyle().Foreground(techColor).Render(t.Value))
		}
		metaParts = append(metaParts, DividerStyle.Render("tech:")+" "+strings.Join(techVals, DividerStyle.Render(", ")))
	}
	if len(urls) > 0 {
		urlColor := nodeTypeColor("url")
		var urlVals []string
		max := 3
		for i, u := range urls {
			if i >= max {
				urlVals = append(urlVals, DurationStyle.Render(fmt.Sprintf("+%d", len(urls)-max)))
				break
			}
			urlVals = append(urlVals, lipgloss.NewStyle().Foreground(urlColor).Render(truncToWidth(u.Value, 40)))
		}
		metaParts = append(metaParts, DividerStyle.Render("urls:")+" "+strings.Join(urlVals, DividerStyle.Render(", ")))
	}
	if len(metaParts) > 0 {
		b.WriteString("    " + strings.Join(metaParts, "  ") + "\n")
	}

	// Vulnerabilities.
	if len(vulns) > 0 {
		var vulnParts []string
		max := 4
		for i, v := range vulns {
			if i >= max {
				vulnParts = append(vulnParts, DurationStyle.Render(fmt.Sprintf("+%d more", len(vulns)-max)))
				break
			}
			vulnParts = append(vulnParts, lipgloss.NewStyle().Foreground(colorCoral).Render(truncToWidth(v.Value, 35)))
		}
		b.WriteString(fmt.Sprintf("    %s %s\n",
			ErrorStyle.Render("!!"),
			strings.Join(vulnParts, DividerStyle.Render(", "))))
	}

	// Other children (catch-all).
	if len(other) > 0 {
		var otherParts []string
		for i, o := range other {
			if i >= 3 {
				otherParts = append(otherParts, DurationStyle.Render(fmt.Sprintf("+%d", len(other)-3)))
				break
			}
			oColor := nodeTypeColor(o.NodeType)
			otherParts = append(otherParts, lipgloss.NewStyle().Foreground(oColor).Render(truncToWidth(o.Value, 30)))
		}
		b.WriteString("    " + strings.Join(otherParts, DividerStyle.Render(", ")) + "\n")
	}
}

// deduplicateNodes removes duplicate TreeNodes by Value.
func deduplicateNodes(nodes []*TreeNode) []*TreeNode {
	seen := make(map[string]bool)
	var result []*TreeNode
	for _, n := range nodes {
		if !seen[n.Value] {
			seen[n.Value] = true
			result = append(result, n)
		}
	}
	return result
}

// renderInlinePorts renders ports as comma-separated "port svc tech" entries,
// wrapping to new lines when they would exceed maxWidth.
func renderInlinePorts(b *strings.Builder, ports []*TreeNode, indent string, maxWidth int) {
	sort.Slice(ports, func(i, j int) bool {
		return ports[i].Value < ports[j].Value
	})

	var allVulns []*TreeNode
	var entries []string

	for _, port := range ports {
		var services, technologies []string
		for _, child := range port.Children {
			switch child.NodeType {
			case "service":
				services = append(services, child.Value)
				for _, gc := range child.Children {
					switch gc.NodeType {
					case "technology":
						technologies = append(technologies, gc.Value)
					case "vulnerability":
						allVulns = append(allVulns, gc)
					}
				}
			case "technology":
				technologies = append(technologies, child.Value)
			case "vulnerability":
				allVulns = append(allVulns, child)
			}
		}

		portColor := nodeTypeColor("port")
		svcColor := nodeTypeColor("service")
		techColor := nodeTypeColor("technology")

		entry := lipgloss.NewStyle().Foreground(portColor).Render(port.Value)
		if len(services) > 0 {
			entry += " " + lipgloss.NewStyle().Foreground(svcColor).Render(strings.Join(services, ","))
		}
		if len(technologies) > 0 {
			entry += " " + lipgloss.NewStyle().Foreground(techColor).Render(strings.Join(technologies, ","))
		}
		entries = append(entries, entry)
	}

	// Join entries with comma separator.
	sep := DividerStyle.Render(", ")
	line := indent
	for i, entry := range entries {
		if i > 0 {
			line += sep
		}
		line += entry
	}
	b.WriteString(line + "\n")

	// Vulnerabilities found under ports — render once after all ports.
	if len(allVulns) > 0 {
		var vulnParts []string
		for i, v := range allVulns {
			if i >= 4 {
				vulnParts = append(vulnParts, DurationStyle.Render(fmt.Sprintf("+%d more", len(allVulns)-4)))
				break
			}
			vulnParts = append(vulnParts, lipgloss.NewStyle().Foreground(colorCoral).Render(truncToWidth(v.Value, 35)))
		}
		b.WriteString(fmt.Sprintf("%s%s %s\n", indent,
			ErrorStyle.Render("!!"),
			strings.Join(vulnParts, DividerStyle.Render(", "))))
	}
}

// countNodeTypes recursively counts nodes by type.
func countNodeTypes(node *TreeNode, counts map[string]int) {
	counts[node.NodeType]++
	for _, child := range node.Children {
		countNodeTypes(child, counts)
	}
}

// ── Lobster spinner ────────────────────────────────────────────────────────
// An animated lobster that walks across the terminal during tool execution.

var lobsterFrames = []string{
	BannerStyle.Render("(\\/) (o.o)"),
	BannerStyle.Render("(\\/) (o.o) ."),
	BannerStyle.Render("(\\/) (o.o) .."),
	BannerStyle.Render("(\\/) (o.o) ..."),
	BannerStyle.Render("(\\/) (o.o) .."),
	BannerStyle.Render("(\\/) (o.o) ."),
}

// preRendered lobster cycle frames — avoids re-rendering on every tick.
var lobsterCycle = []string{
	"(\\/) (o.o)",
	"(\\/) (o.o) .",
	"(\\/) (o.o) ..",
	"(\\/) (o.o) ...",
	"(\\/) (o.o) ..",
	"(\\/) (o.o) .",
}

// Spinning lobster emoji frames for the status bar.
var lobsterSpinFrames = []string{
	"🦞",
	"🦞 .",
	"🦞 ..",
	"🦞 ...",
	"🦞 ..",
	"🦞 .",
}

// LobsterFrame returns the current lobster animation frame (for inline use).
// It cycles based on the current time so callers don't need to track state.
func LobsterFrame() string {
	idx := int(time.Now().UnixMilli()/300) % len(lobsterCycle)
	return BannerStyle.Render(lobsterCycle[idx])
}

// Spinner is an animated lobster spinner for long-running operations.
type Spinner struct {
	w       io.Writer
	stop    chan struct{}
	stopped chan struct{}
	mu      sync.Mutex
	running bool
	label   string
}

// NewSpinner creates a new lobster spinner writing to the given writer.
func NewSpinner(w io.Writer) *Spinner {
	if w == nil {
		w = os.Stderr
	}
	return &Spinner{w: w}
}

// Start begins the spinner animation with the given label.
func (s *Spinner) Start(label string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return
	}
	s.running = true
	s.label = label
	s.stop = make(chan struct{})
	s.stopped = make(chan struct{})

	go func() {
		defer close(s.stopped)
		frames := []string{
			"(\\/) (o.o)  ",
			" (\\/) (o.o) ",
			"  (\\/) (o.o)",
			" (\\/) (o.o) ",
		}
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()

		i := 0
		for {
			select {
			case <-s.stop:
				// Clear the spinner line.
				fmt.Fprintf(s.w, "\r%s\r", strings.Repeat(" ", 60))
				return
			case <-tick.C:
				frame := BannerStyle.Render(frames[i%len(frames)])
				lbl := ReasonStyle.Render(s.label)
				fmt.Fprintf(s.w, "\r  %s %s", frame, lbl)
				i++
			}
		}
	}()
}

// Stop halts the spinner animation.
func (s *Spinner) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return
	}
	s.running = false
	close(s.stop)
	<-s.stopped
}

// ── Status bar ─────────────────────────────────────────────────────────────
// Persistent bottom-of-terminal status bar showing a spinning lobster emoji,
// current tool, elapsed time, and timeout countdown.
//
// The status bar uses carriage return (\r) to overwrite itself in place.
// Before printing normal output, call StatusBar.Clear() to wipe the bar,
// print the output, then the bar redraws on the next tick.

// StatusBarStyle defines the look of the status bar background.
var StatusBarStyle = lipgloss.NewStyle().
	Foreground(colorWhite).
	Background(lipgloss.Color("#1E293B")). // dark slate
	Padding(0, 1)

// StatusBar is a persistent status line at the bottom of terminal output.
// It shows a spinning lobster emoji, the current running tool, elapsed time,
// and timeout countdown when a tool is executing.
type StatusBar struct {
	w       io.Writer
	mu      sync.Mutex
	stop    chan struct{}
	stopped chan struct{}
	running bool

	// Current state (protected by mu).
	tool          string
	timeoutSec    int
	startedAt     time.Time
	active        bool // true when a tool is running
	iteration     int
	cost          float64
	findings      int
	lastLine      string // last rendered line, for clearing
	lastLineWidth int    // visible width of lastLine (ANSI-stripped)

	// Sub-agent tracking.
	subAgentsActive int // currently running sub-agents
	subAgentsTotal  int // total spawned (across session)

	// Shard (subprocess) tracking — active during tool splits.
	shardsComplete int // shards finished so far
	shardsTotal    int // total shards in current split (0 = no active split)
}

// NewStatusBar creates a status bar writing to the given writer.
func NewStatusBar(w io.Writer) *StatusBar {
	if w == nil {
		w = os.Stderr
	}
	return &StatusBar{w: w}
}

// Start begins the status bar update loop.
func (sb *StatusBar) Start() {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if sb.running {
		return
	}
	sb.running = true
	sb.stop = make(chan struct{})
	sb.stopped = make(chan struct{})

	go func() {
		defer close(sb.stopped)
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()

		frame := 0
		for {
			select {
			case <-sb.stop:
				sb.mu.Lock()
				sb.clearLine()
				sb.mu.Unlock()
				return
			case <-tick.C:
				sb.render(frame)
				frame++
			}
		}
	}()
}

// Stop halts the status bar.
func (sb *StatusBar) Stop() {
	sb.mu.Lock()
	if !sb.running {
		sb.mu.Unlock()
		return
	}
	sb.running = false
	close(sb.stop)
	sb.mu.Unlock()
	// Wait outside the lock — the goroutine needs the lock to clear the line.
	<-sb.stopped
}

// Clear wipes the status bar line. Call this before printing normal output
// to prevent the status bar from interleaving with log lines.
func (sb *StatusBar) Clear() {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.clearLine()
}

// Println clears the status bar, prints the message, then lets the bar redraw.
// Use this instead of fmt.Println when the status bar is active.
func (sb *StatusBar) Println(msg string) {
	sb.mu.Lock()
	sb.clearLine()
	fmt.Fprintln(sb.w, msg)
	sb.mu.Unlock()
}

// SetTool updates the status bar to show an active tool execution.
func (sb *StatusBar) SetTool(tool string, timeoutSec int) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.tool = tool
	sb.timeoutSec = timeoutSec
	sb.startedAt = time.Now()
	sb.active = true
}

// SetIdle clears the active tool — bar shows idle state.
func (sb *StatusBar) SetIdle() {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.active = false
	sb.tool = ""
	sb.timeoutSec = 0
}

// SetIteration updates the current iteration number.
func (sb *StatusBar) SetIteration(iter int) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.iteration = iter
}

// SetCost updates the cumulative cost display.
func (sb *StatusBar) SetCost(cost float64) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.cost = cost
}

// SetFindings updates the total findings count.
func (sb *StatusBar) SetFindings(count int) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.findings = count
}

// GetFindings returns the current total findings count.
func (sb *StatusBar) GetFindings() int {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.findings
}

// SetSubAgents updates the sub-agent tracking counters.
func (sb *StatusBar) SetSubAgents(active, total int) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.subAgentsActive = active
	sb.subAgentsTotal = total
}

// SetShards updates the shard (subprocess) progress for the current tool split.
func (sb *StatusBar) SetShards(complete, total int) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.shardsComplete = complete
	sb.shardsTotal = total
}

// ClearShards resets shard tracking (call when a split tool completes).
func (sb *StatusBar) ClearShards() {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.shardsComplete = 0
	sb.shardsTotal = 0
}

// render draws the current status bar state. Called by the ticker goroutine.
func (sb *StatusBar) render(frame int) {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	lobster := lobsterSpinFrames[frame%len(lobsterSpinFrames)]

	// Build optional suffix segments.
	var suffix string
	if sb.subAgentsActive > 0 {
		suffix += fmt.Sprintf("  %s",
			lipgloss.NewStyle().Foreground(colorPurple).Render(
				fmt.Sprintf("%d agents", sb.subAgentsActive)))
	}
	if sb.shardsTotal > 0 {
		suffix += fmt.Sprintf("  %s",
			lipgloss.NewStyle().Foreground(colorOcean).Render(
				fmt.Sprintf("%d/%d shards", sb.shardsComplete, sb.shardsTotal)))
	}

	var content string
	if sb.active {
		elapsed := time.Since(sb.startedAt).Truncate(time.Second)
		elapsedStr := formatDuration(elapsed)

		if sb.timeoutSec > 0 {
			remaining := time.Duration(sb.timeoutSec)*time.Second - elapsed
			if remaining < 0 {
				remaining = 0
			}
			remainStr := formatDuration(remaining)

			// Color the remaining time: green > 50%, yellow > 20%, red otherwise
			pct := float64(remaining) / float64(time.Duration(sb.timeoutSec)*time.Second)
			var remainStyled string
			switch {
			case pct > 0.5:
				remainStyled = lipgloss.NewStyle().Foreground(colorSeafoam).Render(remainStr)
			case pct > 0.2:
				remainStyled = lipgloss.NewStyle().Foreground(colorSand).Render(remainStr)
			default:
				remainStyled = lipgloss.NewStyle().Foreground(colorCoral).Bold(true).Render(remainStr)
			}

			content = fmt.Sprintf("%s  %s  %s elapsed  %s remaining  iter %d  $%.4f  %d findings%s",
				lobster,
				lipgloss.NewStyle().Foreground(colorClaw).Bold(true).Render(sb.tool),
				lipgloss.NewStyle().Foreground(colorInk).Render(elapsedStr),
				remainStyled,
				sb.iteration,
				sb.cost,
				sb.findings,
				suffix,
			)
		} else {
			content = fmt.Sprintf("%s  %s  %s elapsed  iter %d  $%.4f  %d findings%s",
				lobster,
				lipgloss.NewStyle().Foreground(colorClaw).Bold(true).Render(sb.tool),
				lipgloss.NewStyle().Foreground(colorInk).Render(elapsedStr),
				sb.iteration,
				sb.cost,
				sb.findings,
				suffix,
			)
		}
	} else {
		content = fmt.Sprintf("%s  idle  iter %d  $%.4f  %d findings%s",
			lobster,
			sb.iteration,
			sb.cost,
			sb.findings,
			suffix,
		)
	}

	line := StatusBarStyle.Render(content)
	lineWidth := ansi.StringWidth(line)

	// Overwrite the current line.
	fmt.Fprintf(sb.w, "\r%s", line)
	// Pad with spaces to clear any leftover characters from a longer previous render.
	if lineWidth < sb.lastLineWidth {
		fmt.Fprintf(sb.w, "%s", strings.Repeat(" ", sb.lastLineWidth-lineWidth))
	}
	sb.lastLine = line
	sb.lastLineWidth = lineWidth
}

// clearLine wipes the status bar. Caller must hold sb.mu.
func (sb *StatusBar) clearLine() {
	if sb.lastLine != "" {
		// Overwrite with spaces and return to start of line.
		fmt.Fprintf(sb.w, "\r%s\r", strings.Repeat(" ", sb.lastLineWidth+4))
		sb.lastLine = ""
		sb.lastLineWidth = 0
	}
}

// LogWriter returns an io.Writer that routes all writes through the status bar.
// Use this with log.SetOutput() to prevent log lines from clobbering the
// status bar's \r-based rendering.
//
// Each complete line (ending with \n) is printed via StatusBar.Println(),
// which clears the bar, prints the line, then lets the bar redraw on the
// next tick. Partial lines are buffered until a newline arrives.
func (sb *StatusBar) LogWriter() io.Writer {
	return &statusBarWriter{sb: sb}
}

// statusBarWriter implements io.Writer, routing output through StatusBar.Println().
// Go's log package assembles complete lines before calling Write, so each
// Write call is typically one full log line ending with \n. We buffer to be
// safe for any caller that writes partial lines.
type statusBarWriter struct {
	sb  *StatusBar
	buf []byte // partial line buffer
}

// Write routes log output through the status bar. It splits on newlines and
// sends each complete line through sb.Println (which clears the bar, prints,
// then lets the bar redraw).
func (w *statusBarWriter) Write(p []byte) (n int, err error) {
	w.buf = append(w.buf, p...)

	for {
		idx := bytes.IndexByte(w.buf, '\n')
		if idx < 0 {
			break // no complete line yet
		}

		line := string(w.buf[:idx])
		w.buf = w.buf[idx+1:]

		if line != "" {
			w.sb.Println(line)
		}
	}

	return len(p), nil
}

// formatDuration formats a duration as "Xm Ys" or "Xs" for the status bar.
func formatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	s := int(d.Seconds())
	if s >= 60 {
		return fmt.Sprintf("%dm%ds", s/60, s%60)
	}
	return fmt.Sprintf("%ds", s)
}

// ── Recon tree display ─────────────────────────────────────────────────────
// Styled hierarchical recon tree for terminal display. Shows the attack
// surface as a tree with color-coded node types and expansion markers.

// TreeNode is a minimal tree node for the UI layer. Keeps the UI decoupled
// from the store package.
type TreeNode struct {
	NodeType   string
	Value      string
	Expanded   bool
	ExpandedBy string
	SourceTool string
	Children   []*TreeNode
}

// nodeTypeColor returns the display color for a given node type.
func nodeTypeColor(nodeType string) lipgloss.Color {
	switch nodeType {
	case "ip":
		return colorWhite
	case "domain":
		return colorOcean
	case "subdomain":
		return colorOcean
	case "port":
		return colorClaw
	case "service":
		return colorSeafoam
	case "technology":
		return colorPurple
	case "tls_endpoint":
		return colorSeafoam
	case "url", "endpoint":
		return colorSand
	case "vulnerability":
		return colorCoral
	default:
		return colorInk
	}
}

// ReconTree formats the hierarchical recon tree for terminal display.
// Shows expanded (✓) and unexpanded (○) markers with styled node types.
func ReconTree(roots []*TreeNode) string {
	if len(roots) == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString(HeaderStyle.Render("Recon Tree") + "\n")

	total, expanded, unexpanded := countTreeNodes(roots)
	stats := fmt.Sprintf("%d nodes (%s probed, %s remaining)",
		total,
		FindingStyle.Render(fmt.Sprintf("%d", expanded)),
		WarnStyle.Render(fmt.Sprintf("%d", unexpanded)))
	b.WriteString("  " + stats + "\n\n")

	for _, root := range roots {
		renderStyledNode(&b, root, 0)
	}

	return b.String()
}

// renderStyledNode recursively renders a tree node with styled output.
func renderStyledNode(b *strings.Builder, node *TreeNode, depth int) {
	indent := strings.Repeat("  ", depth+1) // +1 for base indentation

	// Expansion marker.
	var marker string
	if node.Expanded {
		marker = FindingStyle.Render("✓")
	} else {
		marker = WarnStyle.Render("○")
	}

	// Node type label with type-specific color.
	typeStyle := lipgloss.NewStyle().Foreground(nodeTypeColor(node.NodeType))
	typeLabel := lipgloss.NewStyle().Foreground(colorInk).Render(node.NodeType + ":")

	// Node value.
	value := typeStyle.Render(node.Value)

	// Source tool annotation.
	source := ""
	if node.SourceTool != "" {
		source = " " + DurationStyle.Render("("+node.SourceTool+")")
	}

	fmt.Fprintf(b, "%s%s %s %s%s\n", indent, marker, typeLabel, value, source)

	for _, child := range node.Children {
		renderStyledNode(b, child, depth+1)
	}
}

// countTreeNodes counts total, expanded, and unexpanded nodes in the tree.
func countTreeNodes(roots []*TreeNode) (total, expanded, unexpanded int) {
	for _, root := range roots {
		countNode(root, &total, &expanded, &unexpanded)
	}
	return
}

func countNode(node *TreeNode, total, expanded, unexpanded *int) {
	*total++
	if node.Expanded {
		*expanded++
	} else {
		*unexpanded++
	}
	for _, child := range node.Children {
		countNode(child, total, expanded, unexpanded)
	}
}

// ── Eval table helpers ─────────────────────────────────────────────────────

// ScoreStyle returns the appropriate style for a score value.
func ScoreStyle(score float64) lipgloss.Style {
	switch {
	case score >= 0.8:
		return EvalScoreHighStyle
	case score >= 0.5:
		return EvalScoreMidStyle
	default:
		return EvalScoreLowStyle
	}
}

// ProbeResult formats a single eval probe result line.
func ProbeResult(id string, passed bool, score float64, latencyMs int64) string {
	icon := EvalPassStyle.Render("~")
	if !passed {
		icon = EvalFailStyle.Render("x")
	}
	s := ScoreStyle(score).Render(fmt.Sprintf("%.2f", score))
	lat := DurationStyle.Render(fmt.Sprintf("%dms", latencyMs))
	return fmt.Sprintf("    %s %-30s  score=%s  latency=%s", icon, id, s, lat)
}

// ProbeError formats an eval probe error line.
func ProbeError(id string, errMsg string) string {
	return fmt.Sprintf("    %s %-30s  %s",
		EvalFailStyle.Render("x"),
		id,
		ErrorStyle.Render("ERROR: "+errMsg))
}

// EvalBanner formats the eval subcommand header.
func EvalBanner(providerCount, probeCount int) string {
	return fmt.Sprintf("%s  %s providers, %s probes\n",
		HeaderStyle.Render("Model Evaluation"),
		ValueStyle.Render(fmt.Sprintf("%d", providerCount)),
		ValueStyle.Render(fmt.Sprintf("%d", probeCount)))
}

// EvalModelHeader formats the "Testing provider / model ..." line.
func EvalModelHeader(provider, model string) string {
	return fmt.Sprintf("\n  %s %s / %s ...",
		HeaderStyle.Render("Testing"),
		ValueStyle.Render(provider),
		ToolStyle.Render(model))
}

// Recommended formats the recommended model line.
func Recommended(provider, model string, score float64) string {
	s := ScoreStyle(score).Render(fmt.Sprintf("%.2f", score))
	return fmt.Sprintf("\n%s %s/%s (overall=%s)\n",
		SuccessStyle.Render("~ Recommended:"),
		ValueStyle.Render(provider),
		ToolStyle.Render(model),
		s)
}

// ── Startup helper ─────────────────────────────────────────────────────────

// StartupInfo prints the full styled startup block.
func StartupInfo(version, target, targetType, mode, objective, sessionID, dbPath, graphDB, toolsDir string, toolCount, maxIter, evalInterval, stagnation int, quick bool) string {
	var b strings.Builder

	b.WriteString(Banner(version))
	b.WriteString("\n")
	if quick {
		b.WriteString(WarnStyle.Render("  QUICK MODE — TRIAGE APPROACH") + "\n")
	}
	b.WriteString(KV("Target", target+" ("+targetType+")") + "\n")
	b.WriteString(KV("Mode", mode) + "\n")
	b.WriteString(KV("Objective", objective) + "\n")
	b.WriteString(KV("Session", sessionID) + "\n")
	b.WriteString(KV("Database", dbPath) + "\n")
	b.WriteString(KV("Graph DB", graphDB) + "\n")
	b.WriteString(KV("Tools", fmt.Sprintf("%d manifests from %s", toolCount, toolsDir)) + "\n")
	b.WriteString(KV("Max iter", fmt.Sprintf("%d", maxIter)) + "\n")
	b.WriteString(KV("Eval every", fmt.Sprintf("%d iterations", evalInterval)) + "\n")
	b.WriteString(KV("Stagnation", fmt.Sprintf("%d runs", stagnation)) + "\n")

	return b.String()
}

// ResumeInfo prints the styled resume block.
func ResumeInfo(version, sessionID, target, targetType, mode, objective, dbPath, graphDB, toolsDir string, iteration int, priorCost float64, priorTokens, toolCount int, quick bool) string {
	var b strings.Builder

	b.WriteString(Banner(version))
	b.WriteString("\n")
	b.WriteString(WarnStyle.Render("  RESUMING SESSION") + "\n")
	if quick {
		b.WriteString(WarnStyle.Render("  QUICK MODE — TRIAGE APPROACH") + "\n")
	}
	b.WriteString(KV("Session", sessionID) + "\n")
	b.WriteString(KV("Target", target+" ("+targetType+")") + "\n")
	b.WriteString(KV("Mode", mode) + "\n")
	b.WriteString(KV("Objective", objective) + "\n")
	b.WriteString(KV("Iteration", fmt.Sprintf("%d (resuming from here)", iteration)) + "\n")
	b.WriteString(KV("Prior cost", fmt.Sprintf("$%.4f (%d tokens)", priorCost, priorTokens)) + "\n")
	b.WriteString(KV("Database", dbPath) + "\n")
	b.WriteString(KV("Graph DB", graphDB) + "\n")
	b.WriteString(KV("Tools", fmt.Sprintf("%d manifests from %s", toolCount, toolsDir)) + "\n")

	return b.String()
}

// PromptInfo prints the styled prompt extraction block.
func PromptInfo(version, prompt, target, mode string) string {
	var b strings.Builder

	b.WriteString(Banner(version))
	b.WriteString("\n")
	b.WriteString(KV("Prompt", prompt) + "\n")
	b.WriteString(ReasonStyle.Render("  Parsing prompt...") + "\n")

	return b.String()
}

// PromptExtracted prints the extraction result.
func PromptExtracted(target, mode string) string {
	return KV("Extracted", fmt.Sprintf("target=%s  mode=%s", target, mode)) + "\n"
}

// AgentModeInfo prints the agent mode header.
func AgentModeInfo(version string) string {
	var b strings.Builder
	b.WriteString(Banner(version))
	b.WriteString("\n")
	b.WriteString(HeaderStyle.Render("  Agent Mode") + "\n")
	return b.String()
}

// StartingLoop formats the "Starting agent loop..." line with divider.
func StartingLoop(width int) string {
	return HeaderStyle.Render("Starting agent loop...") + "\n" + Divider(width)
}

// CancelPrompt returns the styled cancel confirmation prompt.
func CancelPrompt() string {
	return "\n" + WarnStyle.Render("Interrupt received.") +
		" Summarize findings before exiting? " +
		DividerStyle.Render("[y/n/c]") +
		DurationStyle.Render(" (y=summarize, n=exit, c=continue)")
}

// SummaryHeader returns the styled header for the AI findings summary.
func SummaryHeader() string {
	return "\n" + HeaderStyle.Render("Findings Summary") + "\n" + Divider(60)
}

// SummaryBody formats the AI-generated summary text for terminal display.
func SummaryBody(summary string) string {
	return "\n" + ReasonStyle.Render(summary) + "\n"
}

// ReportGenerated formats the report path notification.
func ReportGenerated(path string) string {
	return fmt.Sprintf("\n%s %s",
		SuccessStyle.Render("Report:"),
		ValueStyle.Render(path))
}

// GeneratingReport formats the "generating report" spinner label.
func GeneratingReport() string {
	return HeaderStyle.Render("Generating AI-powered report...")
}

// GeneratingSummary formats the "generating summary" message.
func GeneratingSummary() string {
	return "\n" + HeaderStyle.Render("Generating findings summary...")
}

// ── Model info ─────────────────────────────────────────────────────────────

// TierModel holds display info for a single LLM tier.
type TierModel struct {
	Tier     string
	Provider string
	Model    string
	Fallback bool // true if this is a fallback (primary was unavailable)
}

// ModelInfo formats the LLM tier/model table for the startup banner.
// Shows which provider+model is assigned to each tier (cheap, smart, etc.).
func ModelInfo(tiers []TierModel) string {
	if len(tiers) == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString(HeaderStyle.Render("Models") + "\n")

	// Sort tiers for stable output: cheap first, then smart, then alphabetical.
	tierOrder := map[string]int{"cheap": 0, "smart": 1, "parse": 2}
	sorted := make([]TierModel, len(tiers))
	copy(sorted, tiers)
	for i := 0; i < len(sorted); i++ {
		for j := i + 1; j < len(sorted); j++ {
			oi, oki := tierOrder[sorted[i].Tier]
			oj, okj := tierOrder[sorted[j].Tier]
			if !oki {
				oi = 99
			}
			if !okj {
				oj = 99
			}
			if oi > oj || (oi == oj && sorted[i].Tier > sorted[j].Tier) {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}

	for _, t := range sorted {
		tierLabel := lipgloss.NewStyle().Foreground(colorOcean).Width(8).Render(t.Tier)
		if t.Provider == "none" {
			// All providers failed for this tier.
			errMsg := lipgloss.NewStyle().Foreground(colorCoral).Render("no provider available")
			b.WriteString(fmt.Sprintf("  %s %s\n", tierLabel, errMsg))
		} else if t.Fallback {
			// Fallback provider — show with annotation.
			provider := lipgloss.NewStyle().Foreground(colorInk).Render(t.Provider + "/")
			model := lipgloss.NewStyle().Foreground(colorWhite).Bold(true).Render(t.Model)
			tag := lipgloss.NewStyle().Foreground(lipgloss.Color("214")).Render(" (fallback)")
			b.WriteString(fmt.Sprintf("  %s %s%s%s\n", tierLabel, provider, model, tag))
		} else {
			provider := lipgloss.NewStyle().Foreground(colorInk).Render(t.Provider + "/")
			model := lipgloss.NewStyle().Foreground(colorWhite).Bold(true).Render(t.Model)
			b.WriteString(fmt.Sprintf("  %s %s%s\n", tierLabel, provider, model))
		}
	}

	return b.String()
}

// ProbeResultInfo holds display info for a single provider probe result.
type ProbeResultInfo struct {
	Provider string
	Model    string
	OK       bool
	Error    string
	Latency  time.Duration
}

// ProbeInfo formats the provider probe results for the startup banner.
// Shows which providers were tested and their status.
func ProbeInfo(results []ProbeResultInfo) string {
	if len(results) == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString(HeaderStyle.Render("Providers") + "\n")

	for _, r := range results {
		name := lipgloss.NewStyle().Foreground(colorInk).Width(14).Render(r.Provider)
		if r.OK {
			status := lipgloss.NewStyle().Foreground(colorSeafoam).Render("OK")
			latency := lipgloss.NewStyle().Foreground(colorDeep).Render(
				fmt.Sprintf("(%s)", r.Latency.Round(time.Millisecond)))
			b.WriteString(fmt.Sprintf("  %s %s %s\n", name, status, latency))
		} else {
			status := lipgloss.NewStyle().Foreground(colorCoral).Render("FAIL")
			errMsg := r.Error
			if len(errMsg) > 60 {
				errMsg = errMsg[:57] + "..."
			}
			errStr := lipgloss.NewStyle().Foreground(colorDeep).Render(errMsg)
			b.WriteString(fmt.Sprintf("  %s %s %s\n", name, status, errStr))
		}
	}

	return b.String()
}
