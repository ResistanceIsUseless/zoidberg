// Package reporting generates security assessment reports from session data.
// Supports markdown output with optional LLM-powered executive summaries,
// attack path synthesis, and remediation recommendations.
package reporting

import (
	"context"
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
	entityTypes := make([]string, 0, len(data.FindingsByType))
	for et := range data.FindingsByType {
		entityTypes = append(entityTypes, et)
	}
	sort.Strings(entityTypes)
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

	return &ReportData{
		Session:        session,
		SeverityCounts: sevCounts,
		FindingsByType: findingsByType,
		TotalFindings:  totalFindings,
		ToolRuns:       runs,
	}, nil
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

	// Attack path synthesis (pentest and bounty modes only).
	if data.Session.Mode == "pentest" || data.Session.Mode == "bounty" {
		paths, err := rg.synthesizeAttackPaths(ctx, data)
		if err != nil {
			log.Printf("[report] Attack path synthesis failed: %v", err)
		} else {
			data.AttackPaths = paths
		}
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
		"You are a senior security consultant. Write a concise 3-5 sentence executive summary. Respond with only the summary text.")

	// Build context for the LLM.
	var sb strings.Builder
	fmt.Fprintf(&sb, "Target: %s\n", data.Session.Target)
	fmt.Fprintf(&sb, "Mode: %s\n", data.Session.Mode)
	fmt.Fprintf(&sb, "Objective: %s\n", data.Session.Objective)
	fmt.Fprintf(&sb, "Total findings: %d\n", data.TotalFindings)

	if len(data.SeverityCounts) > 0 {
		sb.WriteString("Severity breakdown: ")
		for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
			if c, ok := data.SeverityCounts[sev]; ok && c > 0 {
				fmt.Fprintf(&sb, "%d %s, ", c, sev)
			}
		}
		sb.WriteString("\n")
	}

	// Include top vulnerability findings.
	if vulns, ok := data.FindingsByType["vulnerability"]; ok && len(vulns) > 0 {
		sb.WriteString("\nTop vulnerability findings:\n")
		limit := 10
		if len(vulns) < limit {
			limit = len(vulns)
		}
		for _, f := range vulns[:limit] {
			sev := f.Severity
			if sev == "" {
				sev = "unknown"
			}
			fmt.Fprintf(&sb, "- [%s] %s (source: %s)\n", sev, f.Value, f.SourceTool)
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
	systemPrompt := rg.loadPrompt("report_synthesis.md",
		"You are a senior penetration tester. Identify 1-5 attack chains from the findings. Respond with a JSON array.")

	// Collect exploitation-relevant findings.
	var sb strings.Builder
	sb.WriteString("Findings from the assessment:\n\n")

	relevantTypes := []string{"vulnerability", "credential", "access_vector",
		"misconfiguration", "exposure", "secret", "technology", "service", "endpoint"}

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
			if f.Metadata != "" && len(f.Metadata) < 100 {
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

	// Include misconfigurations and exposures.
	for _, et := range []string{"misconfiguration", "exposure", "credential"} {
		if findings, ok := data.FindingsByType[et]; ok && len(findings) > 0 {
			fmt.Fprintf(&sb, "\n%s findings:\n", et)
			limit := 10
			if len(findings) < limit {
				limit = len(findings)
			}
			for _, f := range findings[:limit] {
				fmt.Fprintf(&sb, "- %s\n", f.Value)
			}
		}
	}

	messages := []llm.Message{
		{Role: "system", Content: "You are a security consultant providing remediation recommendations. Based on the findings, provide 3-8 prioritized, actionable recommendations. Respond with a JSON array of strings, each being one recommendation. Most critical recommendations first."},
		{Role: "user", Content: sb.String()},
	}

	recs, err := llm.CompleteStructured[[]string](ctx, rg.router, "smart", messages)
	if err != nil {
		return nil, fmt.Errorf("recommendations LLM: %w", err)
	}

	return recs, nil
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

	// Attack paths (pentest/bounty only).
	if len(data.AttackPaths) > 0 {
		rg.renderAttackPaths(&sb, data)
	}

	// Critical & high findings table.
	rg.renderCriticalFindings(&sb, data)

	// All findings by entity type.
	rg.renderAllFindings(&sb, data)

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

	entityTypes := make([]string, 0, len(data.FindingsByType))
	for et := range data.FindingsByType {
		entityTypes = append(entityTypes, et)
	}
	sort.Strings(entityTypes)

	fmt.Fprintf(sb, "- **Total Findings**: %d\n", data.TotalFindings)
	fmt.Fprintf(sb, "- **Entity Types**: %d\n", len(entityTypes))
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
}

func (rg *ReportGenerator) renderAttackPaths(sb *strings.Builder, data *ReportData) {
	sb.WriteString("\n## Attack Paths\n\n")
	sb.WriteString("The following attack chains were identified by analyzing combinations of findings:\n\n")

	for i, path := range data.AttackPaths {
		sev := strings.ToUpper(path.Severity[:1]) + path.Severity[1:]
		fmt.Fprintf(sb, "### %d. %s (%s)\n\n", i+1, path.Title, sev)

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
	sb.WriteString("| Finding | Severity | OWASP Category | Source | Confidence |\n")
	sb.WriteString("|---------|----------|----------------|--------|------------|\n")

	for _, f := range critical {
		owasp := mapToOWASP(f)
		fmt.Fprintf(sb, "| %s | %s | %s | %s | %s |\n",
			escapeMarkdownTable(f.Value),
			strings.ToUpper(f.Severity[:1])+f.Severity[1:],
			owasp,
			f.SourceTool,
			f.Confidence)
	}
	sb.WriteString("\n")
}

func (rg *ReportGenerator) renderAllFindings(sb *strings.Builder, data *ReportData) {
	sb.WriteString("\n## All Findings\n\n")

	// Order: vulnerabilities first, then alphabetical.
	entityTypes := make([]string, 0, len(data.FindingsByType))
	for et := range data.FindingsByType {
		entityTypes = append(entityTypes, et)
	}
	sort.Strings(entityTypes)

	// Vulnerabilities first.
	if vulns, ok := data.FindingsByType["vulnerability"]; ok {
		renderFindingsSection(sb, "Vulnerabilities", vulns, true)
	}

	for _, et := range entityTypes {
		if et == "vulnerability" {
			continue
		}
		findings := data.FindingsByType[et]
		title := strings.ToUpper(et[:1]) + strings.ReplaceAll(et[1:], "_", " ")
		renderFindingsSection(sb, title, findings, false)
	}
}

func renderFindingsSection(sb *strings.Builder, title string, findings []store.Finding, showSeverity bool) {
	fmt.Fprintf(sb, "### %s (%d)\n\n", title, len(findings))

	display := findings
	if len(display) > 50 {
		fmt.Fprintf(sb, "*Showing 50 of %d findings*\n\n", len(findings))
		display = display[:50]
	}

	if showSeverity {
		sb.WriteString("| Value | Severity | Source | Confidence | Metadata |\n")
		sb.WriteString("|-------|----------|--------|------------|----------|\n")
		for _, f := range display {
			sev := f.Severity
			if sev == "" {
				sev = "-"
			}
			meta := f.Metadata
			if len(meta) > 80 {
				meta = meta[:77] + "..."
			}
			fmt.Fprintf(sb, "| %s | %s | %s | %s | %s |\n",
				escapeMarkdownTable(f.Value), sev, f.SourceTool, f.Confidence,
				escapeMarkdownTable(meta))
		}
	} else {
		sb.WriteString("| Value | Source | Confidence |\n")
		sb.WriteString("|-------|--------|------------|\n")
		for _, f := range display {
			fmt.Fprintf(sb, "| %s | %s | %s |\n",
				escapeMarkdownTable(f.Value), f.SourceTool, f.Confidence)
		}
	}
	sb.WriteString("\n")
}

func (rg *ReportGenerator) renderToolExecution(sb *strings.Builder, data *ReportData) {
	sb.WriteString("\n## Tool Execution History\n\n")
	sb.WriteString("| Tool | Command | Exit Code | Duration (ms) | Findings |\n")
	sb.WriteString("|------|---------|-----------|---------------|----------|\n")

	for _, run := range data.ToolRuns {
		cmd := run.Command
		if len(cmd) > 60 {
			cmd = cmd[:57] + "..."
		}
		fmt.Fprintf(sb, "| %s | `%s` | %d | %d | %d |\n",
			run.Tool, escapeMarkdownTable(cmd), run.ExitCode, run.DurationMs, run.FindingsCount)
	}
}

func (rg *ReportGenerator) renderMetrics(sb *strings.Builder, data *ReportData) {
	sb.WriteString("\n## Methodology & Metrics\n\n")

	var totalDuration int64
	for _, run := range data.ToolRuns {
		totalDuration += run.DurationMs
	}

	fmt.Fprintf(sb, "- **Total Duration**: %.2f minutes\n", float64(totalDuration)/60000)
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
