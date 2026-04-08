// Package reporting generates security assessment reports from session data.
// Supports markdown output with optional LLM-powered executive summaries,
// attack path synthesis, and remediation recommendations.
package reporting

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// ── Types ──────────────────────────────────────────────────────────────────

// ReportOptions defines configuration for report generation.
type ReportOptions struct {
	OutputDir    string
	Format       string // "markdown", "json", "html" (future)
	IncludeStats bool
	IncludeRaw   bool
}

// AttackPath represents a chained exploitation path synthesized from findings.
type AttackPath struct {
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Steps       []string `json:"steps"`
	Impact      string   `json:"impact"`
	Remediation string   `json:"remediation"`
}

// ReportData holds all assembled data needed to render a report.
type ReportData struct {
	Session          *store.Session
	SeverityCounts   map[string]int
	FindingsByType   map[string][]store.Finding
	TotalFindings    int
	AttackPaths      []AttackPath
	ToolRuns         []store.ToolRun
	ExecutiveSummary string
	Recommendations  []string
	ReconTree        []*store.ReconTreeNode // hierarchical attack surface
	ReconTreeText    string                 // text rendering for LLM context
}

// reportSection groups related entity types for structured rendering.
type reportSection struct {
	Title       string
	EntityTypes []string // canonical entity types in this section
	Findings    []store.Finding
}

// ReportGenerator assembles and renders security reports.
type ReportGenerator struct {
	store      *store.Store
	router     *llm.Router // nil = skip LLM-powered sections
	promptsDir string
}

// NewReportGenerator creates a report generator.
// Pass nil for router to generate reports without LLM-powered sections.
func NewReportGenerator(s *store.Store, router *llm.Router, promptsDir string) *ReportGenerator {
	return &ReportGenerator{
		store:      s,
		router:     router,
		promptsDir: promptsDir,
	}
}

// ── Main entry point ───────────────────────────────────────────────────────

// GenerateReport creates a report for the given session.
func GenerateReport(db *store.Store, sessionID string, opts ReportOptions) (string, error) {
	rg := NewReportGenerator(db, nil, "")
	return rg.Generate(context.Background(), sessionID, opts)
}

// GenerateReportWithRouter creates a report with LLM-powered sections using the given router.
func GenerateReportWithRouter(ctx context.Context, db *store.Store, router *llm.Router, sessionID string, opts ReportOptions) (string, error) {
	rg := NewReportGenerator(db, router, "prompts")
	return rg.Generate(ctx, sessionID, opts)
}

// GenerateQuickSummary produces a concise AI-generated summary of current
// session findings. Designed for the cancel-prompt flow (Ctrl+C) where a
// full report is overkill but the user wants to know what was found so far.
// Returns the summary text (markdown-ish, suitable for terminal display).
func GenerateQuickSummary(ctx context.Context, db *store.Store, router *llm.Router, sessionID string) (string, error) {
	rg := NewReportGenerator(db, router, "prompts")
	return rg.quickSummary(ctx, sessionID)
}

// quickSummary assembles session data and asks the LLM for a concise summary.
func (rg *ReportGenerator) quickSummary(ctx context.Context, sessionID string) (string, error) {
	data, err := rg.assembleData(ctx, sessionID)
	if err != nil {
		return "", fmt.Errorf("assemble data: %w", err)
	}

	if data.TotalFindings == 0 {
		return "No findings were gathered before the session was stopped.", nil
	}

	// Build a context string for the LLM.
	var sb strings.Builder
	fmt.Fprintf(&sb, "Target: %s\n", data.Session.Target)
	fmt.Fprintf(&sb, "Mode: %s\n", data.Session.Mode)
	fmt.Fprintf(&sb, "Objective: %s\n", data.Session.Objective)
	fmt.Fprintf(&sb, "Iterations completed: %d\n", data.Session.Iteration)
	fmt.Fprintf(&sb, "Status: stopped early by user (Ctrl+C)\n")
	fmt.Fprintf(&sb, "Total findings: %d\n", data.TotalFindings)

	// Entity type breakdown.
	sb.WriteString("\nFindings by type:\n")
	entityTypes := sortedKeys(data.FindingsByType)
	for _, et := range entityTypes {
		findings := data.FindingsByType[et]
		fmt.Fprintf(&sb, "  %s: %d\n", et, len(findings))
	}

	// Severity breakdown if we have vulns.
	if len(data.SeverityCounts) > 0 {
		sb.WriteString("\nVulnerability severity breakdown:\n")
		for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
			if c, ok := data.SeverityCounts[sev]; ok && c > 0 {
				fmt.Fprintf(&sb, "  %s: %d\n", sev, c)
			}
		}
	}

	// Include notable findings (up to 20).
	sb.WriteString("\nNotable findings:\n")
	count := 0
	for _, et := range entityTypes {
		findings := data.FindingsByType[et]
		for _, f := range findings {
			if count >= 20 {
				break
			}
			sev := ""
			if f.Severity != "" {
				sev = fmt.Sprintf(" [%s]", f.Severity)
			}
			fmt.Fprintf(&sb, "- [%s] %s%s (source: %s)\n", et, f.Value, sev, f.SourceTool)
			count++
		}
		if count >= 20 {
			break
		}
	}
	if data.TotalFindings > 20 {
		fmt.Fprintf(&sb, "... and %d more findings\n", data.TotalFindings-20)
	}

	// Tools that ran.
	sb.WriteString("\nTools executed:\n")
	for _, run := range data.ToolRuns {
		exitStr := "OK"
		if run.ExitCode != 0 {
			exitStr = fmt.Sprintf("exit %d", run.ExitCode)
		}
		fmt.Fprintf(&sb, "- %s (%s, %dms, %d findings)\n",
			run.Tool, exitStr, run.DurationMs, run.FindingsCount)
	}

	systemPrompt := `You are a senior security analyst. The user stopped a security reconnaissance session early (Ctrl+C). 
Provide a concise summary (5-15 sentences) of what was discovered so far. Include:
1. What attack surface was mapped (hosts, subdomains, services found)
2. Any notable vulnerabilities or security issues discovered
3. What areas were not yet explored (based on the tools that ran vs. typical coverage)
4. A brief assessment of the most interesting findings that warrant follow-up

Be direct and factual. Focus on actionable intelligence. Do not use markdown headers — this will be displayed in a terminal.`

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: sb.String()},
	}

	resp, err := rg.router.Complete(ctx, "smart", messages)
	if err != nil {
		return "", fmt.Errorf("LLM summary: %w", err)
	}

	return strings.TrimSpace(resp.Content), nil
}

// Generate creates a full report with optional LLM-powered sections.
func (rg *ReportGenerator) Generate(ctx context.Context, sessionID string, opts ReportOptions) (string, error) {
	data, err := rg.assembleData(ctx, sessionID)
	if err != nil {
		return "", err
	}

	// Create the output directory if it doesn't exist.
	if opts.OutputDir != "" {
		if err := os.MkdirAll(opts.OutputDir, 0755); err != nil {
			return "", fmt.Errorf("create output dir: %w", err)
		}
	}

	// LLM-powered sections (only if router is available).
	if rg.router != nil {
		rg.enrichWithLLM(ctx, data)
	}

	var reportContent string
	var reportPath string

	switch opts.Format {
	case "markdown", "":
		reportContent = rg.renderMarkdown(data, opts)
		reportPath = filepath.Join(opts.OutputDir, fmt.Sprintf("zoidberg_report_%s.md", sessionID[:8]))
	case "json":
		return "", fmt.Errorf("json format not implemented yet")
	case "html":
		return "", fmt.Errorf("html format not implemented yet")
	default:
		return "", fmt.Errorf("unknown report format: %s", opts.Format)
	}

	if err := os.WriteFile(reportPath, []byte(reportContent), 0644); err != nil {
		return "", fmt.Errorf("write report: %w", err)
	}

	return reportPath, nil
}

// ── Data assembly ──────────────────────────────────────────────────────────

func (rg *ReportGenerator) assembleData(ctx context.Context, sessionID string) (*ReportData, error) {
	session, err := rg.store.GetSession(sessionID)
	if err != nil {
		return nil, fmt.Errorf("get session: %w", err)
	}

	entityCounts, err := rg.store.GetEntityCounts(sessionID)
	if err != nil {
		return nil, fmt.Errorf("get entity counts: %w", err)
	}

	// Get all findings grouped by type.
	findingsByType := make(map[string][]store.Finding)
	totalFindings := 0
	for _, ec := range entityCounts {
		findings, err := rg.store.GetNotableFindings(sessionID, ec.EntityType, 1000)
		if err != nil {
			return nil, fmt.Errorf("get %s findings: %w", ec.EntityType, err)
		}
		findingsByType[ec.EntityType] = findings
		totalFindings += len(findings)
	}

	// Filter junk findings (metadata blobs, raw data, false positives).
	findingsByType, totalFindings = filterJunkFindings(findingsByType)

	// Deduplicate intelligence signals with near-identical entity types.
	findingsByType, totalFindings = deduplicateFindings(findingsByType)

	// Sort vulnerability findings by severity.
	if vulns, ok := findingsByType["vulnerability"]; ok {
		sortBySeverity(vulns)
	}

	// Severity counts.
	sevCounts, err := rg.store.GetSeverityCounts(sessionID)
	if err != nil {
		log.Printf("[report] Failed to get severity counts: %v", err)
		sevCounts = make(map[string]int)
	}

	// Tool runs.
	runs, err := rg.store.GetToolRuns(sessionID)
	if err != nil {
		return nil, fmt.Errorf("get tool runs: %w", err)
	}

	// Recon tree for attack surface visualization.
	reconTree, err := rg.store.GetReconTree(sessionID)
	if err != nil {
		log.Printf("[report] Failed to get recon tree: %v", err)
	}
	treeText, err := rg.store.RenderTreeText(sessionID, 200)
	if err != nil {
		log.Printf("[report] Failed to render tree text: %v", err)
	}

	return &ReportData{
		Session:        session,
		SeverityCounts: sevCounts,
		FindingsByType: findingsByType,
		TotalFindings:  totalFindings,
		ToolRuns:       runs,
		ReconTree:      reconTree,
		ReconTreeText:  treeText,
	}, nil
}

// ── Junk filtering ────────────────────────────────────────────────────────

// junkEntityTypes are entity types that should never appear in reports.
// These are internal bookkeeping or raw tool output.
var junkEntityTypes = map[string]bool{
	"metadata": true,
	"raw":      true,
}

// filterJunkFindings removes noise from findings:
// - Suppresses junk entity types (metadata, raw)
// - Removes findings whose values are JSON blobs
// - Filters false-positive secrets (subdomain fragments)
// - Marks unverified websocket probes appropriately
func filterJunkFindings(findingsByType map[string][]store.Finding) (map[string][]store.Finding, int) {
	filtered := make(map[string][]store.Finding, len(findingsByType))
	total := 0

	for et, findings := range findingsByType {
		// Skip entire junk entity types.
		if junkEntityTypes[et] {
			continue
		}

		var kept []store.Finding
		for _, f := range findings {
			if shouldFilterFinding(et, f) {
				continue
			}
			kept = append(kept, f)
		}

		if len(kept) > 0 {
			filtered[et] = kept
			total += len(kept)
		}
	}

	return filtered, total
}

// shouldFilterFinding returns true if a single finding should be excluded.
func shouldFilterFinding(entityType string, f store.Finding) bool {
	val := f.Value

	// Filter findings whose value is a JSON blob (tool stats dumped as findings).
	if len(val) > 5 && (val[0] == '{' || val[0] == '[') {
		if json.Valid([]byte(val)) {
			return true
		}
	}

	// Filter false-positive secrets that are actually subdomain fragments.
	if entityType == "secret" {
		lower := strings.ToLower(val)
		// Subdomain fragments like "passwordreset.campuscloud" are not secrets.
		if strings.Count(lower, ".") >= 1 && !strings.Contains(lower, " ") &&
			!strings.ContainsAny(lower, "=:@/") {
			return true
		}
	}

	// Filter bare endpoint paths without host context (single words like "config", "debug").
	if entityType == "endpoint" {
		if !strings.Contains(val, "/") && !strings.Contains(val, ".") &&
			!strings.Contains(val, ":") && len(val) < 30 {
			return true
		}
	}

	// Filter unverified WebSocket probe candidates from webscope.
	// These are probe URLs like wss://host/ws that webscope generates as
	// candidates to test, not confirmed vulnerabilities.
	if entityType == "vulnerability" && f.SourceTool == "webscope" {
		if strings.HasPrefix(val, "wss://") || strings.HasPrefix(val, "ws://") {
			return true
		}
	}

	return false
}

// ── Signal deduplication ──────────────────────────────────────────────────

// deduplicateFindings normalizes entity types to the canonical taxonomy and
// deduplicates values within each group. Uses store.NormalizeEntityType()
// as the single source of truth for type canonicalization.
func deduplicateFindings(findingsByType map[string][]store.Finding) (map[string][]store.Finding, int) {
	merged := make(map[string][]store.Finding)
	total := 0

	for et, findings := range findingsByType {
		canonical := store.NormalizeEntityType(et)
		merged[canonical] = append(merged[canonical], findings...)
	}

	// Deduplicate values within each canonical group.
	deduped := make(map[string][]store.Finding, len(merged))
	for et, findings := range merged {
		unique := deduplicateValues(findings)
		deduped[et] = unique
		total += len(unique)
	}

	return deduped, total
}

// deduplicateValues removes findings with duplicate values within a group.
// Prefers tool-confirmed findings over AI-inferred, and higher confidence
// over lower. Since the upstream taxonomy fix constrains LLM output,
// exact-value dedup is sufficient — aggressive normalization is no longer needed.
func deduplicateValues(findings []store.Finding) []store.Finding {
	if len(findings) <= 1 {
		return findings
	}

	// Sort by: tool-confirmed first (no "/intelligence" or "/llm_review" suffix),
	// then by confidence (high first), then by value length (longer = more specific).
	confOrder := map[string]int{"high": 0, "medium": 1, "low": 2, "": 3}
	sort.SliceStable(findings, func(i, j int) bool {
		// Prefer tool-confirmed over AI-inferred.
		iConfirmed := !strings.Contains(findings[i].SourceTool, "/")
		jConfirmed := !strings.Contains(findings[j].SourceTool, "/")
		if iConfirmed != jConfirmed {
			return iConfirmed
		}
		ci := confOrder[findings[i].Confidence]
		cj := confOrder[findings[j].Confidence]
		if ci != cj {
			return ci < cj
		}
		// Prefer longer (more specific) values.
		return len(findings[i].Value) > len(findings[j].Value)
	})

	seen := make(map[string]bool)
	var unique []store.Finding
	for _, f := range findings {
		key := strings.ToLower(strings.TrimSpace(f.Value))
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, f)
	}

	return unique
}

// ── LLM enrichment ────────────────────────────────────────────────────────

func (rg *ReportGenerator) enrichWithLLM(ctx context.Context, data *ReportData) {
	// Executive summary.
	summary, err := rg.generateExecutiveSummary(ctx, data)
	if err != nil {
		log.Printf("[report] Executive summary generation failed: %v", err)
	} else {
		data.ExecutiveSummary = summary
	}

	// Attack path synthesis — enabled for all modes.
	// For recon mode, framed as "potential attack paths" in rendering.
	paths, err := rg.synthesizeAttackPaths(ctx, data)
	if err != nil {
		log.Printf("[report] Attack path synthesis failed: %v", err)
	} else {
		data.AttackPaths = paths
	}

	// Recommendations.
	recs, err := rg.generateRecommendations(ctx, data)
	if err != nil {
		log.Printf("[report] Recommendations generation failed: %v", err)
	} else {
		data.Recommendations = recs
	}
}

func (rg *ReportGenerator) generateExecutiveSummary(ctx context.Context, data *ReportData) (string, error) {
	systemPrompt := rg.loadPrompt("executive_summary.md",
		`You are a senior security consultant writing an executive summary for a security assessment report. 
Write a concise 3-5 paragraph executive summary that:
1. States the target and scope of the assessment
2. Summarizes the most significant findings with specific details (not vague counts)
3. Highlights the most critical risks and their business impact
4. Notes what infrastructure was mapped (cloud providers, environments, services)
5. Provides a brief risk posture assessment

Be specific — reference actual hosts, services, and findings. Do not pad with generic security advice.
Respond with only the summary text, no headers.`)

	// Build rich context for the LLM including the recon tree.
	var sb strings.Builder
	fmt.Fprintf(&sb, "Target: %s\n", data.Session.Target)
	fmt.Fprintf(&sb, "Mode: %s\n", data.Session.Mode)
	fmt.Fprintf(&sb, "Objective: %s\n", data.Session.Objective)
	fmt.Fprintf(&sb, "Total findings (after dedup): %d\n", data.TotalFindings)

	if len(data.SeverityCounts) > 0 {
		sb.WriteString("Severity breakdown: ")
		for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
			if c, ok := data.SeverityCounts[sev]; ok && c > 0 {
				fmt.Fprintf(&sb, "%d %s, ", c, sev)
			}
		}
		sb.WriteString("\n")
	}

	// Include the recon tree for infrastructure context.
	if data.ReconTreeText != "" {
		sb.WriteString("\nDiscovered infrastructure (recon tree):\n")
		sb.WriteString(data.ReconTreeText)
		sb.WriteString("\n")
	}

	// Include key findings by logical category.
	sections := buildReportSections(data.FindingsByType)
	for _, sec := range sections {
		if len(sec.Findings) == 0 {
			continue
		}
		fmt.Fprintf(&sb, "\n%s findings (%d):\n", sec.Title, len(sec.Findings))
		limit := 10
		if len(sec.Findings) < limit {
			limit = len(sec.Findings)
		}
		for _, f := range sec.Findings[:limit] {
			sev := ""
			if f.Severity != "" {
				sev = fmt.Sprintf(" [%s]", f.Severity)
			}
			fmt.Fprintf(&sb, "- %s%s (source: %s)\n", f.Value, sev, f.SourceTool)
		}
	}

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: sb.String()},
	}

	resp, err := rg.router.Complete(ctx, "smart", messages)
	if err != nil {
		return "", fmt.Errorf("executive summary LLM: %w", err)
	}

	return strings.TrimSpace(resp.Content), nil
}

func (rg *ReportGenerator) synthesizeAttackPaths(ctx context.Context, data *ReportData) ([]AttackPath, error) {
	modeContext := "penetration test"
	if data.Session.Mode == "recon" {
		modeContext = "reconnaissance assessment (identify potential attack paths based on discovered attack surface — these are theoretical until verified)"
	} else if data.Session.Mode == "bounty" {
		modeContext = "bug bounty assessment"
	}

	systemPrompt := rg.loadPrompt("report_synthesis.md",
		fmt.Sprintf(`You are a senior penetration tester analyzing findings from a %s.
Identify 1-5 realistic attack chains by combining related findings.
Each chain should connect multiple findings into a plausible exploitation path.
Be specific — reference actual hosts, services, and vulnerabilities found.
Respond with a JSON array of attack path objects.`, modeContext))

	// Collect exploitation-relevant findings.
	var sb strings.Builder
	sb.WriteString("Findings from the assessment:\n\n")

	// Include recon tree for context.
	if data.ReconTreeText != "" {
		sb.WriteString("Infrastructure discovered:\n")
		sb.WriteString(data.ReconTreeText)
		sb.WriteString("\n")
	}

	relevantTypes := []string{"vulnerability", "misconfiguration", "secret",
		"info_disclosure", "config_leak", "technology", "service", "endpoint",
		"infrastructure"}

	for _, entityType := range relevantTypes {
		findings, ok := data.FindingsByType[entityType]
		if !ok || len(findings) == 0 {
			continue
		}

		fmt.Fprintf(&sb, "## %s (%d)\n", entityType, len(findings))
		limit := 25
		if len(findings) < limit {
			limit = len(findings)
		}
		for _, f := range findings[:limit] {
			sev := ""
			if f.Severity != "" {
				sev = fmt.Sprintf(" [%s]", f.Severity)
			}
			meta := ""
			if f.Metadata != "" && len(f.Metadata) < 100 && json.Valid([]byte(f.Metadata)) {
				// Only include metadata if it's short and meaningful.
				meta = fmt.Sprintf(" — %s", f.Metadata)
			}
			fmt.Fprintf(&sb, "- %s%s (source: %s, confidence: %s)%s\n",
				f.Value, sev, f.SourceTool, f.Confidence, meta)
		}
		sb.WriteString("\n")
	}

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: sb.String()},
	}

	paths, err := llm.CompleteStructured[[]AttackPath](ctx, rg.router, "smart", messages)
	if err != nil {
		return nil, fmt.Errorf("attack path synthesis LLM: %w", err)
	}

	return paths, nil
}

func (rg *ReportGenerator) generateRecommendations(ctx context.Context, data *ReportData) ([]string, error) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Target: %s\nMode: %s\n\n", data.Session.Target, data.Session.Mode)

	if len(data.SeverityCounts) > 0 {
		sb.WriteString("Severity counts: ")
		for _, sev := range []string{"critical", "high", "medium", "low"} {
			if c, ok := data.SeverityCounts[sev]; ok && c > 0 {
				fmt.Fprintf(&sb, "%d %s, ", c, sev)
			}
		}
		sb.WriteString("\n\n")
	}

	// Include critical and high findings.
	if vulns, ok := data.FindingsByType["vulnerability"]; ok {
		sb.WriteString("Critical and high severity findings:\n")
		for _, f := range vulns {
			if f.Severity == "critical" || f.Severity == "high" {
				fmt.Fprintf(&sb, "- [%s] %s\n", f.Severity, f.Value)
			}
		}
	}

	// Include key security issues from deduplicated findings.
	secIssueTypes := []string{"misconfiguration", "info_disclosure", "config_leak",
		"infrastructure", "fingerprint"}
	for _, et := range secIssueTypes {
		if findings, ok := data.FindingsByType[et]; ok && len(findings) > 0 {
			fmt.Fprintf(&sb, "\n%s:\n", et)
			limit := 5
			if len(findings) < limit {
				limit = len(findings)
			}
			for _, f := range findings[:limit] {
				fmt.Fprintf(&sb, "- %s\n", f.Value)
			}
		}
	}

	messages := []llm.Message{
		{Role: "system", Content: `You are a security consultant providing remediation recommendations.
Based on the findings, provide 3-8 prioritized, actionable recommendations.
Each recommendation should be specific to the findings — not generic security advice.
Reference actual hosts and services where applicable.
Respond with a JSON array of strings, each being one recommendation. Most critical first.`},
		{Role: "user", Content: sb.String()},
	}

	recs, err := llm.CompleteStructured[[]string](ctx, rg.router, "smart", messages)
	if err != nil {
		return nil, fmt.Errorf("recommendations LLM: %w", err)
	}

	return recs, nil
}

// ── Report sections ───────────────────────────────────────────────────────

// buildReportSections groups findings into logical sections using the
// canonical taxonomy from store.EntityTypeSections (single source of truth).
func buildReportSections(findingsByType map[string][]store.Finding) []reportSection {
	// Track which entity types have been assigned to a section.
	assigned := make(map[string]bool)
	var sections []reportSection

	for _, def := range store.EntityTypeSections {
		sec := reportSection{
			Title:       def.Title,
			EntityTypes: def.EntityTypes,
		}
		for _, et := range def.EntityTypes {
			if findings, ok := findingsByType[et]; ok {
				sec.Findings = append(sec.Findings, findings...)
				assigned[et] = true
			}
		}
		if len(sec.Findings) > 0 {
			sections = append(sections, sec)
		}
	}

	// Collect unassigned entity types into "Other Findings".
	var otherFindings []store.Finding
	var otherTypes []string
	for et, findings := range findingsByType {
		if !assigned[et] {
			otherFindings = append(otherFindings, findings...)
			otherTypes = append(otherTypes, et)
		}
	}
	if len(otherFindings) > 0 {
		sections = append(sections, reportSection{
			Title:       "Other Findings",
			EntityTypes: otherTypes,
			Findings:    otherFindings,
		})
	}

	return sections
}

// ── Markdown rendering ─────────────────────────────────────────────────────

func (rg *ReportGenerator) renderMarkdown(data *ReportData, opts ReportOptions) string {
	var sb strings.Builder

	// Title — mode-aware.
	switch data.Session.Mode {
	case "pentest":
		sb.WriteString("# Penetration Test Report\n\n")
	case "bounty":
		sb.WriteString("# Bug Bounty Assessment Report\n\n")
	default:
		sb.WriteString("# Security Reconnaissance Report\n\n")
	}

	// Session information.
	sb.WriteString("## Session Information\n\n")
	fmt.Fprintf(&sb, "- **Session ID**: `%s`\n", data.Session.ID)
	fmt.Fprintf(&sb, "- **Target**: %s\n", data.Session.Target)
	fmt.Fprintf(&sb, "- **Mode**: %s\n", data.Session.Mode)
	fmt.Fprintf(&sb, "- **Objective**: %s\n", data.Session.Objective)
	fmt.Fprintf(&sb, "- **Date**: %s\n", data.Session.CreatedAt.Format(time.RFC1123))
	fmt.Fprintf(&sb, "- **Status**: %s\n", data.Session.Status)
	fmt.Fprintf(&sb, "- **Iterations**: %d\n", data.Session.Iteration)

	// Executive summary.
	if data.ExecutiveSummary != "" {
		sb.WriteString("\n## Executive Summary\n\n")
		sb.WriteString(data.ExecutiveSummary)
		sb.WriteString("\n")
	}

	// Risk overview.
	rg.renderRiskOverview(&sb, data)

	// Attack surface (recon tree).
	rg.renderAttackSurface(&sb, data)

	// Attack paths.
	if len(data.AttackPaths) > 0 {
		rg.renderAttackPaths(&sb, data)
	}

	// Critical & high findings table.
	rg.renderCriticalFindings(&sb, data)

	// Structured findings by logical section.
	rg.renderStructuredFindings(&sb, data)

	// Recommendations.
	if len(data.Recommendations) > 0 {
		sb.WriteString("\n## Recommendations\n\n")
		for i, rec := range data.Recommendations {
			fmt.Fprintf(&sb, "%d. %s\n", i+1, rec)
		}
	}

	// Tool execution history.
	if opts.IncludeStats {
		rg.renderToolExecution(&sb, data)
		rg.renderMetrics(&sb, data)
	}

	// Footer.
	sb.WriteString("\n---\n\n")
	sb.WriteString("*Generated by [Zoidberg](https://github.com/ResistanceIsUseless/zoidberg) autonomous security agent*\n")

	return sb.String()
}

func (rg *ReportGenerator) renderRiskOverview(sb *strings.Builder, data *ReportData) {
	sb.WriteString("\n## Risk Overview\n\n")

	// Count unique entity types and meaningful categories.
	sections := buildReportSections(data.FindingsByType)
	categoriesWithFindings := 0
	for _, sec := range sections {
		if len(sec.Findings) > 0 {
			categoriesWithFindings++
		}
	}

	fmt.Fprintf(sb, "- **Total Findings**: %d (after deduplication)\n", data.TotalFindings)
	fmt.Fprintf(sb, "- **Finding Categories**: %d\n", categoriesWithFindings)
	fmt.Fprintf(sb, "- **Tools Executed**: %d\n", len(data.ToolRuns))

	if len(data.SeverityCounts) > 0 {
		sb.WriteString("\n### Vulnerability Severity Distribution\n\n")
		sb.WriteString("| Severity | Count |\n")
		sb.WriteString("|----------|-------|\n")

		totalVulns := 0
		for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
			count := data.SeverityCounts[sev]
			if count > 0 {
				fmt.Fprintf(sb, "| **%s** | %d |\n", strings.ToUpper(sev[:1])+sev[1:], count)
				totalVulns += count
			}
		}
		// Include unseveritied vulnerabilities.
		if vulns, ok := data.FindingsByType["vulnerability"]; ok {
			unsev := len(vulns) - totalVulns
			if unsev > 0 {
				fmt.Fprintf(sb, "| Unclassified | %d |\n", unsev)
			}
		}
		sb.WriteString("\n")
	}

	// Summary table of findings by section.
	sb.WriteString("### Findings by Category\n\n")
	sb.WriteString("| Category | Count |\n")
	sb.WriteString("|----------|-------|\n")
	for _, sec := range sections {
		if len(sec.Findings) > 0 {
			fmt.Fprintf(sb, "| %s | %d |\n", sec.Title, len(sec.Findings))
		}
	}
	sb.WriteString("\n")
}

// renderAttackSurface renders the hierarchical recon tree as a visual
// representation of the discovered attack surface.
func (rg *ReportGenerator) renderAttackSurface(sb *strings.Builder, data *ReportData) {
	if len(data.ReconTree) == 0 {
		return
	}

	sb.WriteString("\n## Attack Surface\n\n")
	sb.WriteString("The following infrastructure was discovered during reconnaissance:\n\n")
	sb.WriteString("```\n")

	nodeCount := 0
	for _, root := range data.ReconTree {
		renderReconTreeNode(sb, root, 0, &nodeCount, 100)
		if nodeCount >= 100 {
			sb.WriteString("  ... (truncated, showing top 100 nodes)\n")
			break
		}
	}

	sb.WriteString("```\n\n")

	// Add summary statistics from the tree.
	typeCounts := countTreeNodeTypes(data.ReconTree)
	if len(typeCounts) > 0 {
		sb.WriteString("**Discovery Summary:**\n\n")
		// Render in a meaningful order.
		typeOrder := []string{"domain", "subdomain", "ip", "port", "service",
			"technology", "url", "tls_endpoint", "vulnerability"}
		for _, nt := range typeOrder {
			if count, ok := typeCounts[nt]; ok {
				label := strings.ReplaceAll(nt, "_", " ")
				label = strings.ToUpper(label[:1]) + label[1:]
				label = pluralize(label, count)
				fmt.Fprintf(sb, "- %d %s\n", count, label)
			}
		}
		// Any remaining types not in the ordered list.
		for nt, count := range typeCounts {
			found := false
			for _, ordered := range typeOrder {
				if nt == ordered {
					found = true
					break
				}
			}
			if !found {
				label := strings.ReplaceAll(nt, "_", " ")
				label = strings.ToUpper(label[:1]) + label[1:]
				label = pluralize(label, count)
				fmt.Fprintf(sb, "- %d %s\n", count, label)
			}
		}
		sb.WriteString("\n")
	}
}

// renderReconTreeNode recursively renders a tree node with indentation.
func renderReconTreeNode(sb *strings.Builder, node *store.ReconTreeNode, depth int, count *int, max int) {
	if *count >= max {
		return
	}
	*count++

	indent := strings.Repeat("  ", depth)
	marker := "[ ]"
	if node.Expanded {
		marker = "[+]"
	}

	// Format metadata inline if it's short and useful.
	extra := ""
	if len(node.Metadata) > 2 && len(node.Metadata) < 200 { // not just "{}"
		var meta map[string]interface{}
		if json.Unmarshal(node.Metadata, &meta) == nil {
			var parts []string
			for k, v := range meta {
				if k == "name" || k == "product" || k == "version" || k == "banner" {
					parts = append(parts, fmt.Sprintf("%v", v))
				}
			}
			if len(parts) > 0 {
				extra = " (" + strings.Join(parts, ", ") + ")"
			}
		}
	}

	source := ""
	if node.SourceTool != "" {
		source = fmt.Sprintf(" [%s]", node.SourceTool)
	}

	fmt.Fprintf(sb, "%s%s %s: %s%s%s\n", indent, marker, node.NodeType, node.Value, extra, source)

	for _, child := range node.Children {
		renderReconTreeNode(sb, child, depth+1, count, max)
	}
}

// countTreeNodeTypes counts nodes by type recursively.
func countTreeNodeTypes(nodes []*store.ReconTreeNode) map[string]int {
	counts := make(map[string]int)
	var walk func([]*store.ReconTreeNode)
	walk = func(nodes []*store.ReconTreeNode) {
		for _, n := range nodes {
			counts[n.NodeType]++
			walk(n.Children)
		}
	}
	walk(nodes)
	return counts
}

func (rg *ReportGenerator) renderAttackPaths(sb *strings.Builder, data *ReportData) {
	if data.Session.Mode == "recon" {
		sb.WriteString("\n## Potential Attack Paths\n\n")
		sb.WriteString("Based on the discovered attack surface, the following exploitation chains are plausible and should be verified:\n\n")
	} else {
		sb.WriteString("\n## Attack Paths\n\n")
		sb.WriteString("The following attack chains were identified by analyzing combinations of findings:\n\n")
	}

	for i, path := range data.AttackPaths {
		sevStr := path.Severity
		if len(sevStr) > 0 {
			sevStr = strings.ToUpper(sevStr[:1]) + sevStr[1:]
		}
		fmt.Fprintf(sb, "### %d. %s (%s)\n\n", i+1, path.Title, sevStr)

		sb.WriteString("**Steps:**\n\n")
		for j, step := range path.Steps {
			fmt.Fprintf(sb, "%d. %s\n", j+1, step)
		}

		fmt.Fprintf(sb, "\n**Impact:** %s\n\n", path.Impact)
		fmt.Fprintf(sb, "**Remediation:** %s\n\n", path.Remediation)
	}
}

func (rg *ReportGenerator) renderCriticalFindings(sb *strings.Builder, data *ReportData) {
	vulns, ok := data.FindingsByType["vulnerability"]
	if !ok || len(vulns) == 0 {
		return
	}

	// Filter to critical and high only.
	var critical []store.Finding
	for _, f := range vulns {
		if f.Severity == "critical" || f.Severity == "high" {
			critical = append(critical, f)
		}
	}

	if len(critical) == 0 {
		return
	}

	sb.WriteString("\n## Critical & High Severity Findings\n\n")
	sb.WriteString("| Finding | Severity | Location | OWASP Category | Source | Validated |\n")
	sb.WriteString("|---------|----------|----------|----------------|--------|----------|\n")

	for _, f := range critical {
		owasp := mapToOWASP(f)
		loc := extractLocation(f)
		if loc == "" {
			loc = "-"
		}
		fmt.Fprintf(sb, "| %s | %s | %s | %s | %s | %s |\n",
			escapeMarkdownTable(truncateValue(f.Value, 80)),
			strings.ToUpper(f.Severity[:1])+f.Severity[1:],
			escapeMarkdownTable(truncateValue(loc, 50)),
			owasp,
			baseToolName(f.SourceTool),
			validationLabel(f))
	}
	sb.WriteString("\n")
}

// renderStructuredFindings renders findings organized by logical sections
// instead of raw entity types.
func (rg *ReportGenerator) renderStructuredFindings(sb *strings.Builder, data *ReportData) {
	sb.WriteString("\n## Detailed Findings\n\n")

	sections := buildReportSections(data.FindingsByType)

	for _, sec := range sections {
		if len(sec.Findings) == 0 {
			continue
		}

		isVuln := sec.Title == "Vulnerabilities"
		isInfra := sec.Title == "Infrastructure"

		fmt.Fprintf(sb, "### %s (%d)\n\n", sec.Title, len(sec.Findings))

		// For infrastructure sections, render a compact list instead of a table.
		if isInfra {
			rg.renderInfraSection(sb, sec)
			continue
		}

		display := sec.Findings
		if len(display) > 50 {
			fmt.Fprintf(sb, "*Showing 50 of %d findings*\n\n", len(sec.Findings))
			display = display[:50]
		}

		if isVuln {
			sortBySeverity(display)
			sb.WriteString("| Finding | Severity | Location | Source | Validated |\n")
			sb.WriteString("|---------|----------|----------|--------|----------|\n")
			for _, f := range display {
				sev := f.Severity
				if sev == "" {
					sev = "-"
				} else {
					sev = strings.ToUpper(sev[:1]) + sev[1:]
				}
				loc := extractLocation(f)
				if loc == "" {
					loc = "-"
				}
				fmt.Fprintf(sb, "| %s | %s | %s | %s | %s |\n",
					escapeMarkdownTable(truncateValue(f.Value, 100)),
					sev,
					escapeMarkdownTable(truncateValue(loc, 60)),
					baseToolName(f.SourceTool),
					validationLabel(f))
			}
		} else {
			sb.WriteString("| Finding | Location | Source | Validated |\n")
			sb.WriteString("|---------|----------|--------|----------|\n")
			for _, f := range display {
				loc := extractLocation(f)
				if loc == "" {
					loc = "-"
				}
				fmt.Fprintf(sb, "| %s | %s | %s | %s |\n",
					escapeMarkdownTable(truncateValue(f.Value, 100)),
					escapeMarkdownTable(truncateValue(loc, 60)),
					baseToolName(f.SourceTool),
					validationLabel(f))
			}
		}
		sb.WriteString("\n")
	}
}

// renderInfraSection renders infrastructure findings as a compact grouped list.
func (rg *ReportGenerator) renderInfraSection(sb *strings.Builder, sec reportSection) {
	// Group by entity type for organized display.
	byType := make(map[string][]store.Finding)
	for _, f := range sec.Findings {
		byType[f.EntityType] = append(byType[f.EntityType], f)
	}

	types := sortedKeys(byType)

	for _, et := range types {
		findings := byType[et]
		label := strings.ReplaceAll(et, "_", " ")
		label = strings.ToUpper(label[:1]) + label[1:]
		fmt.Fprintf(sb, "**%s** (%d)\n\n", label, len(findings))

		display := findings
		if len(display) > 30 {
			display = display[:30]
			fmt.Fprintf(sb, "*Showing 30 of %d*\n\n", len(findings))
		}

		// Use bullet list for compact display.
		for _, f := range display {
			source := ""
			if f.SourceTool != "" {
				source = fmt.Sprintf(" — %s", f.SourceTool)
			}
			fmt.Fprintf(sb, "- `%s`%s\n", truncateValue(f.Value, 100), source)
		}
		sb.WriteString("\n")
	}
}

func (rg *ReportGenerator) renderToolExecution(sb *strings.Builder, data *ReportData) {
	sb.WriteString("\n## Tool Execution History\n\n")
	sb.WriteString("| Tool | Command | Exit Code | Duration | Findings |\n")
	sb.WriteString("|------|---------|-----------|----------|----------|\n")

	for _, run := range data.ToolRuns {
		cmd := run.Command
		if len(cmd) > 60 {
			cmd = cmd[:57] + "..."
		}
		duration := formatDuration(run.DurationMs)
		fmt.Fprintf(sb, "| %s | `%s` | %d | %s | %d |\n",
			run.Tool, escapeMarkdownTable(cmd), run.ExitCode, duration, run.FindingsCount)
	}
}

func (rg *ReportGenerator) renderMetrics(sb *strings.Builder, data *ReportData) {
	sb.WriteString("\n## Methodology & Metrics\n\n")

	var totalDuration int64
	successfulRuns := 0
	for _, run := range data.ToolRuns {
		totalDuration += run.DurationMs
		if run.ExitCode == 0 {
			successfulRuns++
		}
	}

	fmt.Fprintf(sb, "- **Total Duration**: %s\n", formatDuration(totalDuration))
	fmt.Fprintf(sb, "- **Tools Run**: %d (%d successful)\n", len(data.ToolRuns), successfulRuns)
	if data.Session.Iteration > 0 {
		fmt.Fprintf(sb, "- **Average Findings per Iteration**: %.1f\n",
			float64(data.TotalFindings)/float64(data.Session.Iteration))
	}
	if data.Session.TotalCost > 0 {
		fmt.Fprintf(sb, "- **LLM Cost**: $%.4f\n", data.Session.TotalCost)
		fmt.Fprintf(sb, "- **LLM Tokens**: %d\n", data.Session.TotalTokens)
	}
}

// ── OWASP mapping ──────────────────────────────────────────────────────────

// mapToOWASP maps a vulnerability finding to an OWASP Top 10 2021 category
// using keyword matching on the finding value and metadata.
func mapToOWASP(f store.Finding) string {
	text := strings.ToLower(f.Value + " " + f.Metadata)

	// A01:2021 — Broken Access Control
	if containsAny(text, "idor", "access control", "privilege escalation", "path traversal",
		"directory traversal", "unauthorized", "insecure direct object", "cors misconfiguration") {
		return "A01:2021 Broken Access Control"
	}

	// A02:2021 — Cryptographic Failures
	if containsAny(text, "ssl", "tls", "weak cipher", "http://", "cleartext",
		"certificate", "crypto", "sha1", "md5", "insecure transport") {
		return "A02:2021 Cryptographic Failures"
	}

	// A03:2021 — Injection
	if containsAny(text, "sqli", "sql injection", "xss", "cross-site scripting",
		"command injection", "ssti", "template injection", "ldap injection",
		"xxe", "xml external", "nosql injection", "os command") {
		return "A03:2021 Injection"
	}

	// A04:2021 — Insecure Design
	if containsAny(text, "insecure design", "business logic", "race condition") {
		return "A04:2021 Insecure Design"
	}

	// A05:2021 — Security Misconfiguration
	if containsAny(text, "misconfiguration", "directory listing", "default credential",
		"default password", "debug", "stack trace", "verbose error", "exposed panel",
		"admin panel", "phpinfo", "server-status", "elmah", ".env", "backup file") {
		return "A05:2021 Security Misconfiguration"
	}

	// A06:2021 — Vulnerable and Outdated Components
	if containsAny(text, "cve-", "outdated", "vulnerable version", "end of life",
		"eol", "known vulnerability", "unpatched") {
		return "A06:2021 Vulnerable Components"
	}

	// A07:2021 — Identification and Authentication Failures
	if containsAny(text, "brute force", "weak password", "credential", "authentication",
		"session fixation", "session hijack", "missing auth", "bypass auth") {
		return "A07:2021 Auth Failures"
	}

	// A08:2021 — Software and Data Integrity Failures
	if containsAny(text, "deserialization", "ci/cd", "integrity", "unsigned",
		"supply chain") {
		return "A08:2021 Integrity Failures"
	}

	// A09:2021 — Security Logging and Monitoring Failures
	if containsAny(text, "logging", "monitoring", "audit") {
		return "A09:2021 Logging Failures"
	}

	// A10:2021 — Server-Side Request Forgery
	if containsAny(text, "ssrf", "server-side request forgery") {
		return "A10:2021 SSRF"
	}

	return "-"
}

// ── Helpers ────────────────────────────────────────────────────────────────

// extractLocation extracts the host:port or URL context from a finding.
// Checks metadata JSON first (for context, evidence keys), then looks at
// the finding value itself for URLs/hosts, then falls back to SourceTool.
func extractLocation(f store.Finding) string {
	// 1. If the value itself is a URL or host:port, that IS the location.
	val := f.Value
	if strings.HasPrefix(val, "http://") || strings.HasPrefix(val, "https://") ||
		strings.HasPrefix(val, "wss://") || strings.HasPrefix(val, "ws://") {
		return "" // value already contains the location
	}

	// 2. Try extracting from metadata JSON.
	if f.Metadata != "" && len(f.Metadata) > 2 {
		var meta map[string]interface{}
		if json.Unmarshal([]byte(f.Metadata), &meta) == nil {
			// Intelligence layer 1 stores context with host info.
			if ctx, ok := meta["context"].(string); ok {
				// Extract hosts/URLs from context string.
				host := extractHostFromContext(ctx)
				if host != "" {
					return host
				}
			}
			// Intelligence layer 2 stores evidence.
			if ev, ok := meta["evidence"].(string); ok {
				host := extractHostFromContext(ev)
				if host != "" {
					return host
				}
			}
		}
	}

	return ""
}

// extractHostFromContext extracts a hostname or URL from a context/evidence string.
func extractHostFromContext(ctx string) string {
	// Look for URLs first.
	for _, prefix := range []string{"https://", "http://"} {
		if idx := strings.Index(ctx, prefix); idx >= 0 {
			end := idx + len(prefix)
			for end < len(ctx) && ctx[end] != ' ' && ctx[end] != ',' && ctx[end] != ')' && ctx[end] != '\'' && ctx[end] != '"' {
				end++
			}
			url := ctx[idx:end]
			// Strip trailing punctuation.
			url = strings.TrimRight(url, ".,;:)")
			return url
		}
	}
	// Look for hostnames (word.word.word pattern with common TLDs).
	words := strings.Fields(ctx)
	for _, w := range words {
		w = strings.Trim(w, "',\"()[]")
		if strings.Count(w, ".") >= 2 && !strings.Contains(w, " ") &&
			len(w) > 5 && len(w) < 100 &&
			!strings.HasPrefix(w, ".") {
			// Accept anything that looks like a FQDN (ends with a common TLD
			// or contains known cloud provider patterns).
			lower := strings.ToLower(w)
			if strings.HasSuffix(lower, ".io") || strings.HasSuffix(lower, ".com") ||
				strings.HasSuffix(lower, ".net") || strings.HasSuffix(lower, ".org") ||
				strings.HasSuffix(lower, ".dev") || strings.HasSuffix(lower, ".app") ||
				strings.HasSuffix(lower, ".co") || strings.HasSuffix(lower, ".edu") ||
				strings.HasSuffix(lower, ".gov") || strings.HasSuffix(lower, ".info") ||
				strings.Contains(lower, "azure") || strings.Contains(lower, "cloudfront") ||
				strings.Contains(lower, "amazonaws") || strings.Contains(lower, "cloudflare") ||
				strings.Contains(lower, "akamai") || strings.Contains(lower, "fastly") {
				return w
			}
		}
	}
	return ""
}

// validationLabel returns a human-readable label for how a finding was validated.
// Tool-direct findings are "Tool-confirmed", intelligence layer findings are
// "AI-inferred", and LLM review findings are "AI-reviewed".
func validationLabel(f store.Finding) string {
	src := f.SourceTool
	if strings.Contains(src, "/intelligence") {
		return "AI-inferred"
	}
	if strings.Contains(src, "/llm_review") {
		return "AI-reviewed"
	}
	return "Tool-confirmed"
}

// baseToolName returns the tool name without /intelligence or /llm_review suffix.
func baseToolName(source string) string {
	if idx := strings.Index(source, "/"); idx >= 0 {
		return source[:idx]
	}
	return source
}

// pluralize returns the proper English plural of a word.
func pluralize(word string, count int) string {
	if count == 1 {
		return word
	}
	lower := strings.ToLower(word)
	// Irregular plurals.
	irregulars := map[string]string{
		"technology":    "technologies",
		"vulnerability": "vulnerabilities",
		"address":       "addresses",
		"process":       "processes",
		"index":         "indices",
		"entry":         "entries",
	}
	if plural, ok := irregulars[lower]; ok {
		// Preserve original casing of first letter.
		if word[0] >= 'A' && word[0] <= 'Z' {
			return strings.ToUpper(plural[:1]) + plural[1:]
		}
		return plural
	}
	// Words ending in s, sh, ch, x, z → add "es".
	if strings.HasSuffix(lower, "s") || strings.HasSuffix(lower, "sh") ||
		strings.HasSuffix(lower, "ch") || strings.HasSuffix(lower, "x") ||
		strings.HasSuffix(lower, "z") {
		return word + "es"
	}
	// Words ending in y (consonant + y) → change y to ies.
	if strings.HasSuffix(lower, "y") && len(lower) > 1 {
		prev := lower[len(lower)-2]
		if prev != 'a' && prev != 'e' && prev != 'i' && prev != 'o' && prev != 'u' {
			return word[:len(word)-1] + "ies"
		}
	}
	return word + "s"
}

func (rg *ReportGenerator) loadPrompt(filename, fallback string) string {
	if rg.promptsDir == "" {
		return fallback
	}
	path := filepath.Join(rg.promptsDir, filename)
	data, err := os.ReadFile(path)
	if err != nil {
		return fallback
	}
	content := strings.TrimSpace(string(data))
	if content == "" {
		return fallback
	}
	return content
}

// sortBySeverity sorts findings with critical first, then high, medium, low, info, unknown.
func sortBySeverity(findings []store.Finding) {
	order := map[string]int{
		"critical": 0,
		"high":     1,
		"medium":   2,
		"low":      3,
		"info":     4,
		"":         5,
	}
	sort.SliceStable(findings, func(i, j int) bool {
		oi, ok := order[findings[i].Severity]
		if !ok {
			oi = 5
		}
		oj, ok := order[findings[j].Severity]
		if !ok {
			oj = 5
		}
		return oi < oj
	})
}

// containsAny returns true if text contains any of the keywords.
func containsAny(text string, keywords ...string) bool {
	for _, kw := range keywords {
		if strings.Contains(text, kw) {
			return true
		}
	}
	return false
}

// escapeMarkdownTable escapes pipe characters in table cell content.
func escapeMarkdownTable(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// truncateValue truncates a string to maxLen, appending "..." if truncated.
func truncateValue(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

// formatDuration formats milliseconds into a human-readable duration.
func formatDuration(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	if ms < 60000 {
		return fmt.Sprintf("%.1fs", float64(ms)/1000)
	}
	return fmt.Sprintf("%.1fm", float64(ms)/60000)
}

// sortedKeys returns the sorted keys of a map[string][]store.Finding.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
