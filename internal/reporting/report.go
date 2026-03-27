package reporting

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// ReportOptions defines configuration for report generation.
type ReportOptions struct {
	OutputDir    string
	Format       string // "markdown", "json", "html" (future)
	IncludeStats bool
	IncludeRaw   bool
}

// GenerateReport creates a report for the given session.
func GenerateReport(db *store.Store, sessionID string, opts ReportOptions) (string, error) {
	session, err := db.GetSession(sessionID)
	if err != nil {
		return "", fmt.Errorf("failed to get session: %w", err)
	}

	// Create the output directory if it doesn't exist
	if opts.OutputDir != "" {
		if err := os.MkdirAll(opts.OutputDir, 0755); err != nil {
			return "", fmt.Errorf("failed to create output directory: %w", err)
		}
	}

	// Get entity counts first
	entityCounts, err := db.GetEntityCounts(sessionID)
	if err != nil {
		return "", fmt.Errorf("failed to get entity counts: %w", err)
	}

	// Get findings for each entity type
	var findings []store.Finding
	for _, ec := range entityCounts {
		typedFindings, err := db.GetNotableFindings(sessionID, ec.EntityType, 1000) // Limit to 1000 per type
		if err != nil {
			return "", fmt.Errorf("failed to get %s findings: %w", ec.EntityType, err)
		}
		findings = append(findings, typedFindings...)
	}

	// Group findings by entity type
	findingsByType := make(map[string][]store.Finding)
	for _, f := range findings {
		findingsByType[f.EntityType] = append(findingsByType[f.EntityType], f)
	}

	// Get all tool runs
	runs, err := db.GetToolRuns(sessionID)
	if err != nil {
		return "", fmt.Errorf("failed to get tool runs: %w", err)
	}

	// Format based on requested output
	var reportContent string
	var reportPath string

	switch opts.Format {
	case "markdown", "":
		reportContent = generateMarkdownReport(session, findingsByType, runs, opts)
		reportPath = filepath.Join(opts.OutputDir, fmt.Sprintf("zoidberg_report_%s.md", sessionID[:8]))
	case "json":
		// TODO: implement JSON report format
		return "", fmt.Errorf("json format not implemented yet")
	case "html":
		// TODO: implement HTML report format
		return "", fmt.Errorf("html format not implemented yet")
	default:
		return "", fmt.Errorf("unknown report format: %s", opts.Format)
	}

	// Write the report to a file
	if err := os.WriteFile(reportPath, []byte(reportContent), 0644); err != nil {
		return "", fmt.Errorf("failed to write report file: %w", err)
	}

	return reportPath, nil
}

// generateMarkdownReport creates a markdown-formatted report.
func generateMarkdownReport(session *store.Session, findingsByType map[string][]store.Finding, runs []store.ToolRun, opts ReportOptions) string {
	var sb strings.Builder

	// Header
	sb.WriteString(fmt.Sprintf("# Zoidberg Security Report\n\n"))
	sb.WriteString(fmt.Sprintf("## Session Information\n\n"))
	sb.WriteString(fmt.Sprintf("- **Session ID**: %s\n", session.ID))
	sb.WriteString(fmt.Sprintf("- **Target**: %s\n", session.Target))
	sb.WriteString(fmt.Sprintf("- **Mode**: %s\n", session.Mode))
	sb.WriteString(fmt.Sprintf("- **Objective**: %s\n", session.Objective))
	sb.WriteString(fmt.Sprintf("- **Start Time**: %s\n", session.CreatedAt.Format(time.RFC1123)))
	sb.WriteString(fmt.Sprintf("- **Status**: %s\n", session.Status))
	sb.WriteString(fmt.Sprintf("- **Iterations**: %d\n", session.Iteration))

	// Summary stats
	sb.WriteString(fmt.Sprintf("\n## Summary\n\n"))

	totalFindings := 0
	entityTypes := make([]string, 0, len(findingsByType))
	for entityType, findings := range findingsByType {
		totalFindings += len(findings)
		entityTypes = append(entityTypes, entityType)
	}
	sort.Strings(entityTypes)

	sb.WriteString(fmt.Sprintf("- **Total Findings**: %d\n", totalFindings))
	sb.WriteString(fmt.Sprintf("- **Entity Types**: %d\n", len(entityTypes)))
	sb.WriteString(fmt.Sprintf("- **Tools Executed**: %d\n", len(runs)))

	// Findings by type
	sb.WriteString(fmt.Sprintf("\n## Findings\n\n"))

	// Order: vulnerabilities first, then other entity types alphabetically
	if vulns, hasVulns := findingsByType["vulnerability"]; hasVulns {
		sb.WriteString(fmt.Sprintf("### Vulnerabilities (%d)\n\n", len(vulns)))

		sb.WriteString("| Value | Source | Confidence | Metadata |\n")
		sb.WriteString("|-------|--------|------------|----------|\n")

		for _, f := range vulns {
			metadata := f.Metadata
			if len(metadata) > 100 {
				metadata = metadata[:97] + "..."
			}
			sb.WriteString(fmt.Sprintf("| %s | %s | %s | %s |\n",
				f.Value, f.SourceTool, f.Confidence, metadata))
		}
		sb.WriteString("\n")
	}

	// Other entity types
	for _, entityType := range entityTypes {
		if entityType == "vulnerability" {
			continue // Already handled
		}

		findings := findingsByType[entityType]
		sb.WriteString(fmt.Sprintf("### %s (%d)\n\n", strings.Title(entityType), len(findings)))

		// For brevity, limit large findings sets to top 25
		if len(findings) > 25 {
			sb.WriteString(fmt.Sprintf("*Showing 25 of %d findings*\n\n", len(findings)))
			findings = findings[:25]
		}

		sb.WriteString("| Value | Source |\n")
		sb.WriteString("|-------|--------|\n")

		for _, f := range findings {
			sb.WriteString(fmt.Sprintf("| %s | %s |\n", f.Value, f.SourceTool))
		}
		sb.WriteString("\n")
	}

	// Tool execution history
	if opts.IncludeStats {
		sb.WriteString(fmt.Sprintf("\n## Tool Execution\n\n"))
		sb.WriteString("| Tool | Command | Exit Code | Duration (ms) | Findings |\n")
		sb.WriteString("|------|---------|-----------|---------------|----------|\n")

		for _, run := range runs {
			sb.WriteString(fmt.Sprintf("| %s | %s | %d | %d | %d |\n",
				run.Tool, run.Command, run.ExitCode, run.DurationMs, run.FindingsCount))
		}
	}

	// Execution metrics
	if opts.IncludeStats {
		sb.WriteString(fmt.Sprintf("\n## Execution Metrics\n\n"))

		// Calculate total duration across all tool runs
		var totalDuration int64
		for _, run := range runs {
			totalDuration += run.DurationMs
		}

		sb.WriteString(fmt.Sprintf("- **Total Duration**: %.2f minutes\n", float64(totalDuration)/60000))
		sb.WriteString(fmt.Sprintf("- **Average Findings per Iteration**: %.2f\n", float64(totalFindings)/float64(session.Iteration)))

		if session.TotalCost > 0 {
			sb.WriteString(fmt.Sprintf("- **LLM Cost**: $%.4f\n", session.TotalCost))
			sb.WriteString(fmt.Sprintf("- **LLM Tokens**: %d\n", session.TotalTokens))
		}
	}

	return sb.String()
}
