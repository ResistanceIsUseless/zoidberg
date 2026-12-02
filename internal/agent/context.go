// Package agent implements the autonomous tool-chaining loop.
// context.go assembles minimal LLM prompts from SQLite data.
package agent

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ── Context types ──────────────────────────────────────────────────────────

// AgentContext holds the assembled data for a single iteration's prompts.
// Nothing here is sent to an LLM directly — prompt builders use these
// fields to compose messages within their token budgets.
type AgentContext struct {
	Target    string
	Mode      string
	Objective string
	Iteration int
	MaxIter   int
	Resuming  bool // true if this is a resumed session (restored from previous run)
	Quick     bool // true if --quick / triage mode is active

	// FocusFilter narrows entity counting to findings whose values match
	// these glob patterns (from plan FocusTargets + step TargetFilter).
	// When non-empty, EntityCounts only reflects matching findings.
	FocusFilter []string

	EntityCounts   map[string]int           // entity_type → count
	NotableItems   map[string][]NotableItem // entity_type → top N items
	SeverityCounts map[string]int           // critical/high/medium/low/info counts
	ToolsRun       []string                 // distinct tool names already executed
	ToolIndex      []ToolEntry              // all available tools (name + one-liner)
	LastToolRun    *LastToolSummary         // compressed summary of the most recent run
	RecentRuns     []RecentRunEntry         // last N tool runs (tool + findings count)
	Stagnation     bool                     // true if no new findings for N runs
	StagnationRun  int                      // how many runs with zero new findings
	YieldSummary   string                   // per-tool yield trend from yieldTracker

	// Cross-session intelligence (from MemoryStore).
	PreviousSessions []PreviousSessionInfo // up to 5 prior sessions for the same target
	HistoricalCounts map[string]int        // aggregate entity counts across all prior sessions
	ToolMetrics      []ToolMetric          // per-tool effectiveness from historical runs

	// Reflection history (from reflections table).
	RecentReflections []ReflectionEntry // last N reflections for LLM context

	// Bad decision feedback (from bad_decisions table).
	BadDecisions []store.BadDecision // recent rejected tool selections for LLM feedback

	// Recon tree state (hierarchical overlay on findings).
	ReconTreeSummary string // compact tree view for LLM context (set by sub-agent)

	// Wordlist catalog for LLM-aware wordlist selection (from config).
	WordlistCatalog string // rendered catalog of available wordlists per category
}

// PreviousSessionInfo is a compressed representation of a prior session
// for the same target, surfaced in cross-session context.
type PreviousSessionInfo struct {
	Mode       string
	Status     string
	Iterations int
	Findings   int    // total findings from that session's best entity counts
	Age        string // human-readable age ("2h ago", "3d ago")
}

// ToolMetric captures historical effectiveness data for a single tool
// across all sessions targeting the same host.
type ToolMetric struct {
	Tool        string
	Runs        int
	SuccessRate float64 // 0-1 (exit_code == 0 / total runs)
	AvgYield    float64 // average findings per successful run
	Timeouts    int     // number of timeout runs (exit_code == -1)
	AvgDuration float64 // average duration in ms
}

// ReflectionEntry is a compact reflection result for LLM context injection.
type ReflectionEntry struct {
	Tool         string
	QualityScore float64
	Issues       []string
	Suggestions  []string
}

// NotableItem is a single "interesting" finding surfaced in context.
type NotableItem struct {
	Value      string
	SourceTool string
	Confidence string
	Note       string // human-readable annotation (e.g. "403 on admin panel")
}

// ToolEntry is the minimal tool representation for LLM context.
type ToolEntry struct {
	Name        string
	Description string
	Presets     []string
	AcceptsArgs []string // template variable names the tool's command accepts
}

// LastToolSummary is a compressed recap of the most recent tool run.
type LastToolSummary struct {
	Tool        string
	NewFindings int
	EntityTypes map[string]int // entity_type → count from this run
	DurationMs  int64
	ExitCode    int
}

// RecentRunEntry is a lightweight record of a recent tool run for LLM context.
type RecentRunEntry struct {
	Tool       string
	Findings   int
	ExitCode   int
	DurationMs int64
	Args       string // JSON string of args used (for timeout feedback)
	Summary    string // LLM-compressed output digest (from compressToolOutput)
}

// ── Context builder ────────────────────────────────────────────────────────

// ContextBuilder assembles AgentContext from store data.
type ContextBuilder struct {
	store    *store.Store
	memory   *store.MemoryStore
	registry *tools.Registry

	// Configurable limits.
	NotablePerType int // max notable items per entity type (default 5)
	StagnationRuns int // runs-back to check for stagnation (default 3)

	// Runtime flags (set once at agent startup, propagated to every context).
	Quick bool // true if --quick / triage mode is active

	// FocusFilter narrows entity counting when a plan has FocusTargets.
	// Set by the agent loop from plan.FocusTargets before each Build() call.
	FocusFilter []string
}

// NewContextBuilder creates a context builder.
func NewContextBuilder(s *store.Store, reg *tools.Registry) *ContextBuilder {
	return &ContextBuilder{
		store:          s,
		memory:         store.NewMemoryStore(s),
		registry:       reg,
		NotablePerType: 5,
		StagnationRuns: 3,
	}
}

// Build assembles the full AgentContext for the current iteration.
func (cb *ContextBuilder) Build(session *store.Session) (*AgentContext, error) {
	ctx := &AgentContext{
		Target:       session.Target,
		Mode:         session.Mode,
		Objective:    session.Objective,
		Iteration:    session.Iteration,
		Quick:        cb.Quick,
		EntityCounts: make(map[string]int),
		NotableItems: make(map[string][]NotableItem),
	}

	// 1. Entity counts (filtered by plan focus targets if active).
	if len(cb.FocusFilter) > 0 {
		filtered, err := cb.store.CountFindingsFiltered(session.ID, cb.FocusFilter)
		if err != nil {
			return nil, fmt.Errorf("count findings filtered: %w", err)
		}
		ctx.EntityCounts = filtered
		ctx.FocusFilter = cb.FocusFilter
	} else {
		counts, err := cb.store.GetEntityCounts(session.ID)
		if err != nil {
			return nil, fmt.Errorf("get entity counts: %w", err)
		}
		for _, ec := range counts {
			ctx.EntityCounts[ec.EntityType] = ec.Count
		}
	}

	// 2. Notable items — top N per entity type.
	for entityType := range ctx.EntityCounts {
		findings, err := cb.store.GetNotableFindings(session.ID, entityType, cb.NotablePerType)
		if err != nil {
			return nil, fmt.Errorf("get notable %s: %w", entityType, err)
		}
		items := make([]NotableItem, 0, len(findings))
		for _, f := range findings {
			items = append(items, NotableItem{
				Value:      f.Value,
				SourceTool: f.SourceTool,
				Confidence: f.Confidence,
				Note:       annotate(f),
			})
		}
		ctx.NotableItems[entityType] = items
	}

	// 3. Tools already run.
	toolsRun, err := cb.store.GetToolsRun(session.ID)
	if err != nil {
		return nil, fmt.Errorf("get tools run: %w", err)
	}
	ctx.ToolsRun = toolsRun

	// 4. Tool index (names + one-liners from registry).
	allTools := cb.registry.ListTools()
	ctx.ToolIndex = make([]ToolEntry, 0, len(allTools))
	for _, t := range allTools {
		ctx.ToolIndex = append(ctx.ToolIndex, ToolEntry{
			Name:        t.Name,
			Description: t.Description,
			Presets:     t.Presets,
			AcceptsArgs: t.AcceptsArgs,
		})
	}
	sort.Slice(ctx.ToolIndex, func(i, j int) bool {
		return ctx.ToolIndex[i].Name < ctx.ToolIndex[j].Name
	})

	// 5. Last tool run summary.
	runs, err := cb.store.GetToolRuns(session.ID)
	if err != nil {
		return nil, fmt.Errorf("get tool runs: %w", err)
	}
	if len(runs) > 0 {
		last := runs[len(runs)-1]
		ctx.LastToolRun = &LastToolSummary{
			Tool:        last.Tool,
			NewFindings: last.FindingsCount,
			DurationMs:  last.DurationMs,
			ExitCode:    last.ExitCode,
		}

		// Build recent runs list (last 10 for LLM context).
		recentCount := 10
		if len(runs) < recentCount {
			recentCount = len(runs)
		}
		ctx.RecentRuns = make([]RecentRunEntry, recentCount)
		for i := 0; i < recentCount; i++ {
			r := runs[len(runs)-recentCount+i]
			ctx.RecentRuns[i] = RecentRunEntry{
				Tool:       r.Tool,
				Findings:   r.FindingsCount,
				ExitCode:   r.ExitCode,
				DurationMs: r.DurationMs,
				Args:       r.Args,
			}
		}
	}

	// 6. Stagnation detection — count actual consecutive zero-finding runs
	// from the end of the run list.
	if len(runs) >= cb.StagnationRuns {
		stagnantCount := 0
		for i := len(runs) - 1; i >= 0; i-- {
			if runs[i].FindingsCount == 0 {
				stagnantCount++
			} else {
				break
			}
		}
		if stagnantCount >= cb.StagnationRuns {
			ctx.Stagnation = true
			ctx.StagnationRun = stagnantCount
		}
	}

	// 7. Severity counts for vulnerability findings.
	sevCounts, err := cb.store.GetSeverityCounts(session.ID)
	if err != nil {
		// Non-fatal — severity data is supplementary.
		log.Printf("[context] Failed to get severity counts: %v", err)
	} else {
		ctx.SeverityCounts = sevCounts
	}

	// 8. Cross-session intelligence — previous sessions and historical findings.
	// Non-fatal: if MemoryStore queries fail, we just have no cross-session data.
	bgCtx := context.Background()
	sessCtx, sessErr := cb.memory.GetSessionContext(bgCtx, session.Target, session.ID)
	if sessErr != nil {
		log.Printf("[context] Cross-session memory unavailable: %v", sessErr)
	} else {
		// Convert store.Session to PreviousSessionInfo for compact rendering.
		for _, ps := range sessCtx.PreviousSessions {
			totalFindings := 0
			for _, c := range sessCtx.BestCounts {
				totalFindings += c
			}
			ctx.PreviousSessions = append(ctx.PreviousSessions, PreviousSessionInfo{
				Mode:       ps.Mode,
				Status:     ps.Status,
				Iterations: ps.Iteration,
				Findings:   totalFindings,
				Age:        humanAge(ps.CreatedAt),
			})
		}
		ctx.HistoricalCounts = sessCtx.BestCounts
	}

	// 8b. Tool effectiveness metrics from historical runs.
	toolMetrics, tmErr := cb.store.GetToolMetrics(session.Target)
	if tmErr != nil {
		log.Printf("[context] Tool metrics unavailable: %v", tmErr)
	} else {
		ctx.ToolMetrics = convertToolMetrics(toolMetrics)
	}

	// 8c. Recent reflections from reflections table.
	reflections, refErr := cb.store.GetRecentReflections(session.ID, 5)
	if refErr != nil {
		log.Printf("[context] Reflections unavailable: %v", refErr)
	} else {
		ctx.RecentReflections = convertReflections(reflections)
	}

	// 8d. Recent bad decisions — feed back to cheap LLM so it stops repeating.
	badDecs, bdErr := cb.store.RecentBadDecisions(session.ID, 3)
	if bdErr != nil {
		log.Printf("[context] Bad decisions unavailable: %v", bdErr)
	} else {
		ctx.BadDecisions = badDecs
	}

	// 9. Recon tree summary — hierarchical attack surface view for LLM context.
	// Non-fatal: if the tree is empty or query fails, we just skip it.
	treeSummary, treeErr := cb.store.RenderTreeText(session.ID, 60)
	if treeErr != nil {
		log.Printf("[context] Recon tree unavailable: %v", treeErr)
	} else if treeSummary != "" {
		ctx.ReconTreeSummary = treeSummary
	}

	return ctx, nil
}

// Mode strategy text previously lived in modeStrategy() as a hardcoded switch.
// It is now provided by per-mode prompt overlays in prompts/{mode}/tool_select.md,
// loaded via the overlay-aware loadPrompt(). The mode label is still shown in
// the user prompt via the "Mode: %s" line above.

// isEarlyPipeline returns true when the session hasn't completed its initial
// reconnaissance pipeline — no subdomains, ports, or endpoints discovered yet.
// In this state, the agent should prioritise DNS/subdomain enumeration tools
// rather than freestyle exploration (curl on bare IPs, etc.).
//
// The check is purely entity-count-driven — no hardcoded tool names — so it
// automatically adapts as the pipeline progresses.
func (ac *AgentContext) isEarlyPipeline() bool {
	// A resumed session with existing data is not "early" regardless of
	// iteration number.
	if ac.Resuming {
		return false
	}
	// Only constrain the first few iterations.
	if ac.Iteration > 2 {
		return false
	}
	// If the target is already a subdomain (3+ labels like api.example.com),
	// skip the early pipeline constraint — subdomain enumeration is pointless
	// when the user gave us a specific host to scan.
	if isSubdomainTarget(ac.Target) {
		return false
	}
	// If we already have subdomains, ports, or endpoints, the pipeline has
	// progressed past the initial DNS stage.
	if ac.EntityCounts["subdomain"] > 0 || ac.EntityCounts["port"] > 0 || ac.EntityCounts["endpoint"] > 0 {
		return false
	}
	return true
}

// quickModeDirective returns the quick/triage mode prompt injection text.
// Quick mode uses more powerful models and follows the same pipeline stages
// as full recon, but with fewer iterations and signal-driven focus.
func quickModeDirective() string {
	return `=== QUICK MODE — TARGETED SIGNAL-DRIVEN APPROACH ===
You are in QUICK mode. You follow the SAME pipeline stages as full recon
(seed → subdomain → ip/host → service → tls → web_recon → web_vuln)
but with a signal-driven focus:

PIPELINE:
1. SEED: Passive subdomain/OSINT discovery (subscope, subfinder)
2. SUBDOMAIN: Resolve, check for takeovers, detect wildcards
3. IP/HOST: Port scan live hosts, reverse DNS (PTR → new hostnames cycle)
4. SERVICE: Version fingerprint, CVE match, default creds on interesting ports
5. WEB RECON: httpx probe, crawl, JS analysis, tech fingerprint, param discovery
6. WEB VULN: nuclei templates, header audit, injection probes on discovered endpoints
7. SECRETS: Check repos and JS for leaked credentials

QUICK MODE RULES:
- Use quick presets for broad tools, then DRILL IN on anomalies
- When you discover something interesting (unusual port, exposed admin panel,
  JS file with API keys, version with known CVEs) — INVESTIGATE IT IMMEDIATELY
- Do NOT exhaustively enumerate every subdomain or endpoint — focus on the 2-3
  most promising attack vectors you discover
- WEB RECON IS CRITICAL: Always run httpx and at least a shallow crawl before
  nuclei — nuclei needs endpoints and context to be effective
- Follow backward edges: if TLS SANs reveal new subdomains, process them;
  if PTR records reveal hostnames, resolve them; if JS references new hosts, probe them
- Stop early if you find confirmed high-impact vulnerabilities
====================================================`
}

// portScanStrategy returns staged port scanning guidance when port scanning
// is relevant for the current mode. Returns "" if not applicable.
// The guidance emphasizes progressive narrowing: each stage should reduce
// the target scope based on what was discovered in the previous stage.
func portScanStrategy(mode string, entityCounts map[string]int) string {
	// Only relevant for modes where port scanning matters.
	switch mode {
	case "pentest", "pentest-deep", "recon", "bounty":
		// Continue — these modes benefit from port scanning strategy.
	default:
		return ""
	}

	// If we already have plenty of port data, no need to repeat guidance.
	portCount := entityCounts["port"]
	serviceCount := entityCounts["service"]
	if portCount > 50 && serviceCount > 20 {
		return ""
	}

	ipCount := entityCounts["ip"]

	// After host discovery, shift guidance to narrowing.
	if ipCount > 0 {
		return fmt.Sprintf(`PORT SCANNING STRATEGY — NARROW YOUR SCOPE:
You have discovered %d live host(s). From now on:
- Target ONLY the discovered live IPs — pass them comma-separated in the target arg
- Do NOT re-scan the full subnet/CIDR. The broad sweep is done.
- PROGRESSION: ping sweep (done) → port scan (live hosts only) → service detection (open ports only) → deep scan (interesting services only)
STAGE NOW: Use discovered IPs as target. For service detection, add -p with specific port numbers.
NEVER run a broad subnet scan again — each stage must be narrower than the last.

TARGETED PORT PRESETS (prefer these over top-N scans):
- naabu/nmap "interesting" preset: ~100 curated high-value ports (RDP, SMB, LDAP, Redis, etcd, K8s, VNC, WinRM, management consoles, web servers, caches)
- naabu/nmap "web"/"http" preset: all HTTP/HTTPS ports (app servers, API gateways, management UIs, K8s API, proxies) — run BEFORE httpx
- httpx "web_ports" preset: probes a domain/IP across all curated HTTP ports — discovers web services on non-standard ports
For quick mode, use "interesting" preset on discovered hosts instead of --top-ports 1000.
For recon mode, use "interesting" first, then "standard" (top 1000) to catch anything the curated list misses.`, ipCount)
	}

	return `PORT SCANNING STRATEGY (staged approach — do NOT jump to full scans):
1. HOST DISCOVERY: On subnets/ranges, ping sweep first (nmap ping preset or naabu ping preset)
2. PORT DISCOVERY: Target ONLY the live hosts discovered in step 1 — pass them comma-separated, NOT the original subnet
3. SERVICE DETECTION: Only on known-open ports — nmap service preset with -p flag listing specific ports
4. DEEP SCANS: nmap vuln/pentest/full presets — only on hosts with interesting services
NEVER start with full-port or service-version scans on unknown hosts.
CRITICAL: Each stage NARROWS the scope. If you discovered 5 hosts from a /24, the next scan targets those 5 IPs, not the /24.

TARGETED PORT PRESETS (prefer these over top-N scans):
- naabu/nmap "interesting" preset: ~100 curated high-value ports (RDP, SMB, LDAP, Redis, etcd, K8s, VNC, WinRM, management consoles, web servers, caches)
- naabu/nmap "web"/"http" preset: all HTTP/HTTPS ports (app servers, API gateways, management UIs, K8s API, proxies) — run BEFORE httpx
- httpx "web_ports" preset: probes a domain/IP across all curated HTTP ports — discovers web services on non-standard ports
For quick mode, use "interesting" preset on discovered hosts instead of --top-ports 1000.
For recon mode, use "interesting" first, then "standard" (top 1000) to catch anything the curated list misses.`
}

// ── Prompt formatters ──────────────────────────────────────────────────────

// promptCharBudget is the soft character limit for tool-select prompts.
// ~4 chars per token → 12000 chars ≈ 3000 tokens, leaving room for the
// system prompt and response in a typical 8K–16K context window.
const promptCharBudget = 12000

// truncateSection truncates a section string to maxLen characters, appending
// an ellipsis marker if truncation occurred. Returns the (possibly truncated)
// string.
func truncateSection(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	// Find the last newline before maxLen to avoid mid-line truncation.
	cut := strings.LastIndex(s[:maxLen], "\n")
	if cut < maxLen/2 {
		cut = maxLen // no good newline — hard truncate
	}
	return s[:cut] + "\n  ... (truncated)\n"
}

// FormatToolSelect renders the full context for the LLM to freely decide
// the next action. The LLM sees everything and picks from ALL tools.
// The gap is a hint, not a constraint — the LLM can ignore it.
//
// Sections are assembled in priority order. If the total prompt exceeds
// promptCharBudget, lower-priority sections are truncated or omitted.
func (ac *AgentContext) FormatToolSelect(gap *GapAnalysis, availableTools []tools.ToolSummary) string {
	// ── Required sections (always included) ────────────────────────────

	// Situation header.
	var situation strings.Builder
	fmt.Fprintf(&situation, "Target: %s\n", ac.Target)
	fmt.Fprintf(&situation, "Mode: %s\n", ac.Mode)
	fmt.Fprintf(&situation, "Objective: %s\n", ac.Objective)
	fmt.Fprintf(&situation, "Iteration: %d", ac.Iteration)
	if ac.MaxIter > 0 {
		fmt.Fprintf(&situation, " of %d", ac.MaxIter)
	}
	situation.WriteString("\n")
	if ac.Resuming {
		situation.WriteString("NOTE: This is a RESUMED session. Previous tool runs and findings are preserved above. Do NOT repeat tools that already ran successfully — build on existing results.\n")
	}
	situation.WriteString("\n")
	if ac.Quick {
		fmt.Fprintf(&situation, "%s\n\n", quickModeDirective())
	}
	if portStrategy := portScanStrategy(ac.Mode, ac.EntityCounts); portStrategy != "" {
		fmt.Fprintf(&situation, "%s\n\n", portStrategy)
	}
	if ac.WordlistCatalog != "" {
		fmt.Fprintf(&situation, "%s\n", ac.WordlistCatalog)
	}

	// Findings summary.
	var findings strings.Builder
	findings.WriteString("Findings so far:\n")
	if len(ac.EntityCounts) == 0 {
		findings.WriteString("  (none yet)\n")
	} else {
		types := sortedKeys(ac.EntityCounts)
		for _, t := range types {
			notable := ac.NotableItems[t]
			if len(notable) == 0 {
				fmt.Fprintf(&findings, "  %s: %d\n", t, ac.EntityCounts[t])
			} else {
				notes := make([]string, 0, len(notable))
				for _, n := range notable {
					if n.Note != "" {
						notes = append(notes, n.Note)
					} else {
						notes = append(notes, n.Value)
					}
				}
				fmt.Fprintf(&findings, "  %s: %d — e.g. %s\n", t, ac.EntityCounts[t], strings.Join(notes, "; "))
			}
		}
	}
	if len(ac.SeverityCounts) > 0 {
		var sevParts []string
		for _, sev := range []string{"critical", "high", "medium", "low"} {
			if count, ok := ac.SeverityCounts[sev]; ok && count > 0 {
				sevParts = append(sevParts, fmt.Sprintf("%d %s", count, sev))
			}
		}
		if len(sevParts) > 0 {
			fmt.Fprintf(&findings, "  vulns: %s\n", strings.Join(sevParts, ", "))
		}
	}
	findings.WriteString("\n")

	// Tool list + instruction (always included at the end).
	var instruction strings.Builder
	if gap != nil {
		fmt.Fprintf(&instruction, "Suggested next gap: %s (%s)\n", gap.GapType, gap.Reason)
		fmt.Fprintf(&instruction, "Tools suggested for this gap: %s\n\n", strings.Join(gap.Available, ", "))
	}
	instruction.WriteString("All available tools:\n")
	for _, ts := range availableTools {
		fmt.Fprintf(&instruction, "  %s — %s\n", ts.Name, ts.Description)
		var details []string
		if len(ts.AcceptsArgs) > 0 {
			details = append(details, fmt.Sprintf("args: %s", strings.Join(ts.AcceptsArgs, ", ")))
		}
		if len(ts.Presets) > 0 {
			details = append(details, fmt.Sprintf("presets: %s", strings.Join(ts.Presets, ", ")))
		}
		if len(details) > 0 {
			fmt.Fprintf(&instruction, "    [%s]\n", strings.Join(details, " | "))
		}
	}
	instruction.WriteString("\n")
	instruction.WriteString("Decide the single best next action given the situation above.\n")

	// Early iterations with no reconnaissance data: enforce gap constraint.
	// The LLM must do DNS/subdomain enumeration before exploring other paths.
	// Without this, the LLM may pick low-value tools (curl, nmap) on bare
	// targets before any DNS discovery has run.
	earlyPipeline := ac.isEarlyPipeline()
	if earlyPipeline && gap != nil && len(gap.Available) > 0 {
		instruction.WriteString("CONSTRAINT: You are in the early pipeline stages. You MUST choose a tool from the suggested gap tools above.\n")
		instruction.WriteString("Do NOT use curl, nmap, or other tools on bare IPs/domains until DNS/subdomain enumeration has run.\n")
	} else {
		instruction.WriteString("You may choose any tool from the list above — you are not limited to the suggested gap.\n")
	}
	instruction.WriteString("You MUST choose a tool from the list above. Do NOT invent or use tools not listed.\n")
	instruction.WriteString("IMPORTANT RULES:\n")
	instruction.WriteString("- Only use 'preset' OR 'flags', not both. Presets already include the right flags.\n")
	instruction.WriteString("- Only pass args listed in the tool's [args: ...]. Do NOT mix flags between tools.\n")
	instruction.WriteString("- The 'flags' arg passes raw CLI flags to the tool. Only use flags that the specific tool supports.\n")
	instruction.WriteString("- Do NOT put nuclei flags (-tags, -severity, -type) on nmap, httpx, curl, or other tools.\n")
	instruction.WriteString("- If unsure what flags a tool supports, use a preset instead.\n")
	instruction.WriteString("- WORDLISTS: When using a preset, the wordlist is already included — do NOT also set 'wordlist'. Only set the 'wordlist' arg (e.g. 'content:quickhits') when using custom flags WITHOUT a preset.\n")
	instruction.WriteString("Respond ONLY as JSON:\n")
	instruction.WriteString(`{"tool": "<name>", "args": {"target": "<value>", "preset": "<preset_name>"}, "reason": "<one sentence>"}`)
	instruction.WriteString("\n")
	instruction.WriteString("Only include 'flags' in args if you need specific CLI flags beyond what a preset provides.\n")

	// ── Optional sections by priority ──────────────────────────────────

	// High priority: recent runs, timeout warnings, stagnation, bad decisions.
	var highPri strings.Builder
	hasTimeouts := false
	if len(ac.RecentRuns) > 0 {
		highPri.WriteString("Recent tool runs (newest last):\n")
		for _, r := range ac.RecentRuns {
			switch {
			case r.ExitCode == -1:
				hasTimeouts = true
				argsSummary := ""
				if r.Args != "" {
					argsSummary = fmt.Sprintf(" args=%s", r.Args)
				}
				fmt.Fprintf(&highPri, "  %s → TIMEOUT after %ds%s\n",
					r.Tool, r.DurationMs/1000, argsSummary)
			case r.ExitCode != 0:
				fmt.Fprintf(&highPri, "  %s → %d findings (exit=%d)\n", r.Tool, r.Findings, r.ExitCode)
			default:
				fmt.Fprintf(&highPri, "  %s → %d findings (%s)\n", r.Tool, r.Findings, "ok")
			}
		}
		// Show compressed summary from the most recent successful run.
		if last := ac.RecentRuns[len(ac.RecentRuns)-1]; last.Summary != "" && last.ExitCode == 0 {
			highPri.WriteString("\nLast tool output summary:\n")
			highPri.WriteString(last.Summary)
			highPri.WriteString("\n")
		}
		highPri.WriteString("\n")
		if hasTimeouts {
			highPri.WriteString("⚠ TIMEOUT DETECTED: A tool timed out with the arguments shown above.\n")
			highPri.WriteString("DO NOT repeat the same tool with the same scope/preset. Instead:\n")
			highPri.WriteString("  - Use a faster preset (e.g. 'quick' instead of 'pentest')\n")
			highPri.WriteString("  - Reduce the target scope (scan a single host, not a /24)\n")
			highPri.WriteString("  - Pick a different tool entirely\n\n")
		}
	}
	if ac.Stagnation {
		fmt.Fprintf(&highPri, "⚠ STAGNATION: last %d runs found nothing new. Change approach.\n\n", ac.StagnationRun)
	}
	if ac.YieldSummary != "" {
		fmt.Fprintf(&highPri, "%s\n\n", ac.YieldSummary)
	}
	if len(ac.BadDecisions) > 0 {
		highPri.WriteString("IMPORTANT — Previous tool selection errors in this session (DO NOT repeat):\n")
		for _, bd := range ac.BadDecisions {
			fmt.Fprintf(&highPri, "  - Tried %s on %s: REJECTED because %s\n", bd.Tool, bd.Target, bd.Reason)
		}
		highPri.WriteString("\n")
	}

	// Medium priority: recon tree.
	var medPri strings.Builder
	if ac.ReconTreeSummary != "" {
		medPri.WriteString("Attack surface tree (✓=probed, ○=not yet probed):\n")
		medPri.WriteString(ac.ReconTreeSummary)
		medPri.WriteString("\n")
	}

	// Low priority: cross-session intelligence, tool metrics, reflections.
	var lowPri strings.Builder
	if len(ac.PreviousSessions) > 0 {
		lowPri.WriteString("Previous sessions for this target:\n")
		for _, ps := range ac.PreviousSessions {
			fmt.Fprintf(&lowPri, "  %s (%s, %d iters, %d findings, %s)\n",
				ps.Mode, ps.Status, ps.Iterations, ps.Findings, ps.Age)
		}
		lowPri.WriteString("\n")
	}
	if len(ac.HistoricalCounts) > 0 {
		lowPri.WriteString("Best historical findings (from prior sessions):\n")
		for _, t := range sortedKeys(ac.HistoricalCounts) {
			fmt.Fprintf(&lowPri, "  %s: %d\n", t, ac.HistoricalCounts[t])
		}
		lowPri.WriteString("Build on these — don't re-discover what's already known.\n\n")
	}
	if len(ac.ToolMetrics) > 0 {
		lowPri.WriteString("Tool effectiveness (historical):\n")
		for _, tm := range ac.ToolMetrics {
			timeoutNote := ""
			if tm.Timeouts > 0 {
				timeoutNote = fmt.Sprintf(", %d timeouts", tm.Timeouts)
			}
			fmt.Fprintf(&lowPri, "  %s: %d runs, %.0f%% success, avg %.1f findings%s\n",
				tm.Tool, tm.Runs, tm.SuccessRate*100, tm.AvgYield, timeoutNote)
		}
		lowPri.WriteString("\n")
	}
	if len(ac.RecentReflections) > 0 {
		lowPri.WriteString("Recent lessons learned:\n")
		for _, r := range ac.RecentReflections {
			if len(r.Issues) > 0 {
				fmt.Fprintf(&lowPri, "  %s (score %.1f): %s\n", r.Tool, r.QualityScore, strings.Join(r.Issues, "; "))
			}
			if len(r.Suggestions) > 0 {
				fmt.Fprintf(&lowPri, "    → %s\n", strings.Join(r.Suggestions, "; "))
			}
		}
		lowPri.WriteString("\n")
	}

	// ── Budget-aware assembly ──────────────────────────────────────────
	// Required sections are always included. Remaining budget is allocated
	// to optional sections in priority order: high → medium → low. Each
	// tier is truncated or omitted when the budget is exhausted.

	requiredLen := situation.Len() + findings.Len() + instruction.Len()
	remaining := promptCharBudget - requiredLen
	if remaining < 0 {
		remaining = 0
	}

	// High priority — truncate only if extremely tight.
	highStr := highPri.String()
	if len(highStr) > remaining {
		highStr = truncateSection(highStr, remaining)
	}
	remaining -= len(highStr)
	if remaining < 0 {
		remaining = 0
	}

	// Medium priority — recon tree capped at 2K chars or remaining budget.
	const reconTreeCap = 2000
	medStr := medPri.String()
	medCap := reconTreeCap
	if remaining < medCap {
		medCap = remaining
	}
	if len(medStr) > medCap {
		medStr = truncateSection(medStr, medCap)
	}
	remaining -= len(medStr)
	if remaining < 0 {
		remaining = 0
	}

	// Low priority — fill remaining budget.
	lowStr := lowPri.String()
	if remaining == 0 {
		lowStr = ""
	} else if len(lowStr) > remaining {
		lowStr = truncateSection(lowStr, remaining)
	}

	// Final assembly.
	var b strings.Builder
	b.Grow(requiredLen + len(highStr) + len(medStr) + len(lowStr))
	b.WriteString(situation.String())
	b.WriteString(findings.String())
	b.WriteString(highStr)
	b.WriteString(medStr)
	b.WriteString(lowStr)
	b.WriteString(instruction.String())

	return b.String()
}

// FormatToolSelectWithObjective renders the same context as FormatToolSelect
// but prepends a priority directive from the Discovery Engine. The LLM should
// pick the best tool to achieve the stated objective, but is not forced to.
func (ac *AgentContext) FormatToolSelectWithObjective(
	gap *GapAnalysis,
	availableTools []tools.ToolSummary,
	action *ActionSuggestion,
) string {
	var b strings.Builder

	// Priority discovery directive — shown before everything else.
	b.WriteString("=== PRIORITY DISCOVERY OBJECTIVE ===\n")
	fmt.Fprintf(&b, "Objective: %s\n", action.Objective)
	fmt.Fprintf(&b, "Reason: %s\n", action.Reason)
	fmt.Fprintf(&b, "Signal: %s\n", action.SignalSource)
	if len(action.Args) > 0 {
		b.WriteString("Suggested args:")
		for k, v := range action.StringArgs() {
			fmt.Fprintf(&b, " %s=%s", k, v)
		}
		b.WriteString("\n")
	}
	b.WriteString("Pick the best available tool to achieve this objective.\n")
	b.WriteString("=====================================\n\n")

	// Then the normal tool-select context.
	b.WriteString(ac.FormatToolSelect(gap, availableTools))
	return b.String()
}

// FormatAnalysis renders the context for the smart LLM analysis/done
// evaluation prompt. Budget: ~500-900 tokens.
func (ac *AgentContext) FormatAnalysis(isDoneEval bool) string {
	var b strings.Builder

	fmt.Fprintf(&b, "Target: %s\n", ac.Target)
	fmt.Fprintf(&b, "Mode: %s\n", ac.Mode)
	fmt.Fprintf(&b, "Objective: %s\n", ac.Objective)
	fmt.Fprintf(&b, "Iteration: %d", ac.Iteration)
	if ac.MaxIter > 0 {
		fmt.Fprintf(&b, " of %d", ac.MaxIter)
	}
	b.WriteString("\n")
	if ac.Quick {
		b.WriteString("QUICK MODE: Targeted signal-driven approach — stop early on confirmed high-impact findings, but ensure web_recon has run before declaring done.\n")
	}
	b.WriteString("\n")

	// Findings summary with notable items.
	b.WriteString("Findings summary:\n")
	if len(ac.EntityCounts) == 0 {
		b.WriteString("- (none yet)\n")
	} else {
		types := sortedKeys(ac.EntityCounts)
		for _, t := range types {
			notable := ac.NotableItems[t]
			if len(notable) == 0 {
				fmt.Fprintf(&b, "- %d %s\n", ac.EntityCounts[t], t)
				continue
			}
			notes := make([]string, 0, len(notable))
			for _, n := range notable {
				if n.Note != "" {
					notes = append(notes, n.Note)
				} else {
					notes = append(notes, n.Value)
				}
			}
			// Show count + notable items inline.
			fmt.Fprintf(&b, "- %d %s — notable: %s\n",
				ac.EntityCounts[t], t, strings.Join(notes, ", "))
		}
	}

	// Severity breakdown.
	if len(ac.SeverityCounts) > 0 {
		var sevParts []string
		for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
			if count, ok := ac.SeverityCounts[sev]; ok && count > 0 {
				sevParts = append(sevParts, fmt.Sprintf("%d %s", count, sev))
			}
		}
		if len(sevParts) > 0 {
			fmt.Fprintf(&b, "\nVulnerability severity: %s\n", strings.Join(sevParts, ", "))
		}
	}

	// Tools executed.
	if len(ac.ToolsRun) > 0 {
		fmt.Fprintf(&b, "\nTools executed: %s\n", strings.Join(ac.ToolsRun, ", "))
	}

	// Cross-session context for analysis.
	if len(ac.PreviousSessions) > 0 {
		b.WriteString("\nPrevious sessions: ")
		var parts []string
		for _, ps := range ac.PreviousSessions {
			parts = append(parts, fmt.Sprintf("%s(%s,%d findings,%s)", ps.Mode, ps.Status, ps.Findings, ps.Age))
		}
		fmt.Fprintf(&b, "%s\n", strings.Join(parts, ", "))
	}

	// Recent reflections in analysis.
	if len(ac.RecentReflections) > 0 {
		b.WriteString("Lessons learned: ")
		var lessons []string
		for _, r := range ac.RecentReflections {
			if len(r.Issues) > 0 {
				lessons = append(lessons, fmt.Sprintf("%s: %s", r.Tool, strings.Join(r.Issues, "; ")))
			}
		}
		if len(lessons) > 0 {
			fmt.Fprintf(&b, "%s\n", strings.Join(lessons, " | "))
		}
	}

	// Stagnation.
	if ac.Stagnation {
		fmt.Fprintf(&b, "Stagnation: last %d tools found 0 new entities\n", ac.StagnationRun)
	}

	b.WriteString("\nEvaluate:\n")
	if isDoneEval {
		b.WriteString("1. Is the objective met? Should we stop?\n")
		b.WriteString("2. Are there unexplored attack surfaces worth pursuing?\n")
		b.WriteString("3. Is continuing likely to yield diminishing returns?\n\n")
		b.WriteString("Respond as JSON:\n")
		b.WriteString(`{"done": true/false, "reason": "...", "next_suggestion": "..." or null}`)
	} else {
		b.WriteString("1. What progress has been made toward the objective?\n")
		b.WriteString("2. What gaps remain in coverage?\n")
		b.WriteString("3. What should we prioritize next?\n\n")
		b.WriteString("Respond as JSON:\n")
		b.WriteString(`{"done": false, "reason": "progress summary", "next_suggestion": "recommended next step"}`)
	}
	b.WriteString("\n")

	return b.String()
}

// FormatRawReview renders the context for smart LLM raw output review.
// Budget: ~2000-2500 tokens. The raw sample is provided separately.
func FormatRawReview(toolName, prompt, rawSample string) string {
	var b strings.Builder

	fmt.Fprintf(&b, "Tool: %s\n\n", toolName)
	b.WriteString("Raw output sample:\n```\n")
	b.WriteString(rawSample)
	b.WriteString("\n```\n\n")
	b.WriteString(prompt)
	b.WriteString("\n\nReport findings as JSON array:\n")
	b.WriteString(`[{"entity_type": "...", "value": "...", "confidence": "high|medium|low", "note": "..."}]`)
	b.WriteString("\n")

	return b.String()
}

// ── Wordlist catalog ───────────────────────────────────────────────────────

// buildWordlistCatalog renders a compact, LLM-friendly catalog of all
// available wordlists grouped by category. The output is injected into the
// tool-select prompt so the LLM can reference wordlists by "category:name".
func buildWordlistCatalog(wc *config.WordlistConfig) string {
	if wc == nil || len(wc.Categories) == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString("AVAILABLE WORDLISTS (these are NOT presets — only use with the 'wordlist' arg when NOT using a preset):\n")

	// Sort categories for deterministic output.
	catNames := make([]string, 0, len(wc.Categories))
	for name := range wc.Categories {
		catNames = append(catNames, name)
	}
	sort.Strings(catNames)

	for _, catName := range catNames {
		cat := wc.Categories[catName]
		fmt.Fprintf(&b, "  %s — %s", catName, cat.Description)
		if cat.Default != "" {
			fmt.Fprintf(&b, " [default: %s]", catName)
		}
		b.WriteString("\n")
		for _, entry := range cat.Lists {
			fmt.Fprintf(&b, "    %s:%s — %s\n", catName, entry.Name, entry.Description)
		}
	}
	b.WriteString("  NOTE: Presets already include the right wordlist. Only set 'wordlist' arg when using custom flags.\n")
	b.WriteString("  Example: {\"tool\": \"ffuf\", \"args\": {\"target\": \"...\", \"preset\": \"api\"}} — correct (preset handles wordlist)\n")
	b.WriteString("  Example: {\"tool\": \"ffuf\", \"args\": {\"target\": \"...\", \"flags\": \"-mc 200\", \"wordlist\": \"content:quickhits\"}} — correct (custom flags + wordlist)\n")

	return b.String()
}

// ── Helpers ────────────────────────────────────────────────────────────────

// annotate produces a short human-readable note for a finding based on
// its metadata. Returns "" if nothing notable.
func annotate(f store.Finding) string {
	if f.Metadata == "" {
		return ""
	}
	// If metadata is short enough, include it in full.
	if len(f.Metadata) < 100 {
		return f.Value + " (" + f.Metadata + ")"
	}
	// Truncate long metadata rather than dropping it entirely.
	return f.Value + " (" + f.Metadata[:97] + "...)"
}

// sortedKeys returns map keys in sorted order.
func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// humanAge returns a human-readable age string from a timestamp.
func humanAge(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

// convertToolMetrics converts store.ToolMetricRow to agent.ToolMetric.
func convertToolMetrics(rows []store.ToolMetricRow) []ToolMetric {
	metrics := make([]ToolMetric, 0, len(rows))
	for _, r := range rows {
		metrics = append(metrics, ToolMetric{
			Tool:        r.Tool,
			Runs:        r.Runs,
			SuccessRate: r.SuccessRate,
			AvgYield:    r.AvgYield,
			Timeouts:    r.Timeouts,
			AvgDuration: r.AvgDurationMs,
		})
	}
	return metrics
}

// convertReflections converts store.ReflectionRow to agent.ReflectionEntry.
func convertReflections(rows []store.ReflectionRow) []ReflectionEntry {
	entries := make([]ReflectionEntry, 0, len(rows))
	for _, r := range rows {
		entries = append(entries, ReflectionEntry{
			Tool:         r.Tool,
			QualityScore: r.QualityScore,
			Issues:       r.Issues,
			Suggestions:  r.Suggestions,
		})
	}
	return entries
}

// ── Enrichment-driven tool selection (Change 6.5) ──────────────────────────

// FormatToolSelectEnrichment builds the user prompt for enrichment-driven
// tool selection. The prompt is dramatically more constrained than the generic
// tool_select — it names one entity and one technique, preventing the cheap
// model from going broad or skipping steps.
func FormatToolSelectEnrichment(
	gap *EnrichmentGap,
	enrichments []store.Enrichment,
	availableTools []tools.ToolSummary,
) string {
	var b strings.Builder

	// --- Entity to enrich ---
	b.WriteString("=== ENTITY TO ENRICH ===\n")
	fmt.Fprintf(&b, "Entity: %s\n", gap.Entity.Value)
	fmt.Fprintf(&b, "Type: %s\n", gap.Entity.EntityType)
	if gap.Entity.ParentID != nil {
		fmt.Fprintf(&b, "Parent ID: %d\n", *gap.Entity.ParentID)
	}

	// Metadata.
	meta := gap.Entity.MetadataMap()
	if len(meta) > 0 {
		b.WriteString("Metadata:\n")
		for k, v := range meta {
			fmt.Fprintf(&b, "  %s: %v\n", k, v)
		}
	}
	b.WriteString("\n")

	// --- Technique to apply ---
	b.WriteString("=== TECHNIQUE TO APPLY ===\n")
	fmt.Fprintf(&b, "Technique: %s\n", gap.Technique)
	fmt.Fprintf(&b, "Description: %s\n", gap.TechniqueDesc)
	b.WriteString("\n")

	// --- Completed enrichments ---
	if len(enrichments) > 0 {
		b.WriteString("Enrichments already completed on this entity:\n")
		for _, en := range enrichments {
			status := string(en.Status)
			fmt.Fprintf(&b, "  - %s via %s → %d findings (%s)\n",
				en.Technique, en.Tool, en.FindingsCount, status)
		}
		b.WriteString("\n")
	} else {
		b.WriteString("No enrichments performed on this entity yet.\n\n")
	}

	// --- Available tools for this technique ---
	b.WriteString("Tools that can perform this technique:\n")
	// Show only the tools from the gap's tool list that have manifests.
	gapToolSet := make(map[string]bool, len(gap.Tools))
	for _, t := range gap.Tools {
		gapToolSet[strings.ToLower(t)] = true
	}
	for _, ts := range availableTools {
		if !gapToolSet[strings.ToLower(ts.Name)] {
			continue
		}
		fmt.Fprintf(&b, "  %s — %s\n", ts.Name, ts.Description)
		var details []string
		if len(ts.AcceptsArgs) > 0 {
			details = append(details, fmt.Sprintf("args: %s", strings.Join(ts.AcceptsArgs, ", ")))
		}
		if len(ts.Presets) > 0 {
			details = append(details, fmt.Sprintf("presets: %s", strings.Join(ts.Presets, ", ")))
		}
		if len(details) > 0 {
			fmt.Fprintf(&b, "    [%s]\n", strings.Join(details, " | "))
		}
	}
	b.WriteString("\n")

	// --- Instructions ---
	fmt.Fprintf(&b, "Select the best tool and construct arguments for THIS SPECIFIC ENTITY.\n")
	fmt.Fprintf(&b, "The target argument must be %q — not a broader scope.\n", gap.Entity.Value)
	b.WriteString("Respond ONLY as JSON:\n")
	b.WriteString(`{"tool": "<name>", "args": {"target": "<value>", "preset": "<preset_name>"}, "reason": "<one sentence>"}`)
	b.WriteString("\n")

	return b.String()
}
