// Package reporting generates security assessment reports from session data.
// Supports markdown output with optional LLM-powered executive summaries,
// attack path synthesis, and remediation recommendations.
package reporting

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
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
	Apexes           []*ApexReport          // apex → subdomain hierarchy
	Hosts            []*HostReport          // flat list for backwards compat
	Unattributed     []store.Finding        // findings not linked to any host
	Fixes            []store.Fix            // remediation linked to findings
	ExploitAttempts  []store.ExploitAttempt  // exploitation attempt records
}

// ApexReport groups subdomains under a single registered (apex) domain.
type ApexReport struct {
	Apex       string        // registered domain, e.g. "campuscloud.io"
	Subdomains []*HostReport // hosts under this apex (including the apex itself if probed)
}

// HostReport groups all findings and metadata for a single host.
type HostReport struct {
	Hostname     string                 // primary hostname or IP
	Aliases      []string               // other names that resolve to the same endpoint
	IPs          []string               // resolved IP addresses
	ASN          string                 // AS number if known
	SourceTool   string                 // tool that discovered this host
	Ports        []PortInfo             // open ports with services
	Findings     []store.Finding        // security findings attributed to this host
	Technologies []string               // technologies detected on this host
	URLs         []string               // endpoints/URLs found on this host
	Children     []*store.ReconTreeNode // raw tree children for detail
	FirstSeen    time.Time              // when this host was first discovered
	LastSeen     time.Time              // when this host was last probed
	Validated    bool                   // has at least one validated finding
	NewExposure  bool                   // newly discovered exposure this cycle

	// Rich data for per-host rendering.
	DNSRecords    []DNSRecord // A, AAAA, CNAME, PTR, SOA records
	URLPaths      []URLPath   // discovered URL paths with status codes
	CloudServices []string    // e.g., "Azure-AppService", "AWS-CloudFront"
	Hosting       string      // e.g., "Azure (eastus)", "Self-hosted"
	Tags          []string    // e.g., "mail", "production", "internet-facing"
}

// PortInfo represents an open port with its service details.
type PortInfo struct {
	Port      string // e.g., "443/tcp"
	Service   string // e.g., "https"
	Product   string // e.g., "nginx"
	Version   string // e.g., "1.25.3"
	TLS       bool   // whether TLS was detected
	CertCN    string // TLS certificate CN if known
	CertExp   string // TLS certificate expiry date if known
	TLSVers   string // e.g., "TLS 1.2/1.3"
	State     string // "open", "filtered", etc.
	ExtraInfo string // additional context (redirect target, banner, etc.)
}

// DNSRecord represents a single DNS record for a host.
type DNSRecord struct {
	Type  string `json:"type"`  // A, AAAA, CNAME, PTR, SOA, etc.
	Value string `json:"value"` // the record value
}

// URLPath represents a discovered URL path with response details.
type URLPath struct {
	Path       string `json:"path"`              // e.g., "/owa/auth/logon.aspx"
	Port       string `json:"port"`              // e.g., "443" — which port this was found on
	StatusCode string `json:"status_code"`       // e.g., "200", "301"
	Title      string `json:"title,omitempty"`   // page title or notes
	Notable    string `json:"notable,omitempty"` // "star banner leak", etc.
}

// reportSection groups related entity types for structured rendering.
type reportSection struct {
	Title       string
	EntityTypes []string // canonical entity types in this section
	Findings    []store.Finding
}

// ReportGenerator assembles and renders security reports.
type ReportGenerator struct {
	store       *store.Store
	router      *llm.Router // nil = skip LLM-powered sections
	promptsDir  string
	sessionMode string // set during Generate() for per-mode prompt overlay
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

	// Set session mode for per-mode prompt overlay lookup.
	if data.Session != nil {
		rg.sessionMode = data.Session.Mode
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
		reportContent, err = rg.renderJSON(data)
		if err != nil {
			return "", fmt.Errorf("render json: %w", err)
		}
		reportPath = filepath.Join(opts.OutputDir, fmt.Sprintf("zoidberg_report_%s.json", sessionID[:8]))
	case "html":
		reportContent = rg.renderHTML(data, opts)
		reportPath = filepath.Join(opts.OutputDir, fmt.Sprintf("zoidberg_report_%s.html", sessionID[:8]))
	case "pdf":
		// PDF generation: render HTML first, then convert via wkhtmltopdf.
		htmlContent := rg.renderHTML(data, opts)
		htmlPath := filepath.Join(opts.OutputDir, fmt.Sprintf("zoidberg_report_%s_tmp.html", sessionID[:8]))
		reportPath = filepath.Join(opts.OutputDir, fmt.Sprintf("zoidberg_report_%s.pdf", sessionID[:8]))
		if wErr := os.WriteFile(htmlPath, []byte(htmlContent), 0644); wErr != nil {
			return "", fmt.Errorf("write temp HTML for PDF: %w", wErr)
		}
		defer os.Remove(htmlPath)
		if pdfErr := htmlToPDF(htmlPath, reportPath); pdfErr != nil {
			// Fallback: keep the HTML version.
			htmlFallback := filepath.Join(opts.OutputDir, fmt.Sprintf("zoidberg_report_%s.html", sessionID[:8]))
			os.Rename(htmlPath, htmlFallback)
			return htmlFallback, fmt.Errorf("PDF conversion failed (HTML saved instead): %w", pdfErr)
		}
		return reportPath, nil
	default:
		return "", fmt.Errorf("unknown report format: %s (supported: markdown, html, json, pdf)", opts.Format)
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

	// Load remediation fixes and exploit attempts.
	fixes, _ := rg.store.GetFixesForSession(sessionID)
	exploitAttempts, _ := rg.store.GetExploitAttempts(sessionID)

	data := &ReportData{
		Session:         session,
		SeverityCounts:  sevCounts,
		FindingsByType:  findingsByType,
		TotalFindings:   totalFindings,
		ToolRuns:        runs,
		ReconTree:       reconTree,
		ReconTreeText:   treeText,
		Fixes:           fixes,
		ExploitAttempts: exploitAttempts,
	}

	// Build hierarchical per-host inventory from the recon tree + findings.
	data.Hosts, data.Unattributed = buildHostInventory(data)

	// Group hosts into apex → subdomain hierarchy.
	data.Apexes = buildApexHierarchy(data.Hosts)

	return data, nil
}

// ── Host inventory builder ─────────────────────────────────────────────────

// buildHostInventory walks the ReconTree and attributes flat findings to
// specific hosts, producing a per-host view for the hierarchical report.
// Returns the host inventory and any findings that couldn't be attributed.
func buildHostInventory(data *ReportData) ([]*HostReport, []store.Finding) {
	// Step 1: Extract all known hostnames from the recon tree.
	// A "host" is a root-level domain, subdomain, or IP node.
	hostMap := make(map[string]*HostReport) // normalized hostname → report
	var hostOrder []string                  // preserve insertion order

	// Walk tree roots to identify hosts.
	for _, root := range data.ReconTree {
		switch root.NodeType {
		case "domain", "subdomain", "ip":
			key := strings.ToLower(root.Value)
			if _, exists := hostMap[key]; !exists {
				hr := &HostReport{
					Hostname:   root.Value,
					SourceTool: root.SourceTool,
					Children:   root.Children,
				}
				// Extract port/service/tech info from tree children.
				extractTreeChildren(root, hr)
				hostMap[key] = hr
				hostOrder = append(hostOrder, key)
			}
		}
	}

	// Step 2: Also walk non-root tree nodes for subdomains nested under domains.
	var walkTree func(nodes []*store.ReconTreeNode)
	walkTree = func(nodes []*store.ReconTreeNode) {
		for _, n := range nodes {
			if n.NodeType == "subdomain" || n.NodeType == "ip" {
				key := strings.ToLower(n.Value)
				if _, exists := hostMap[key]; !exists {
					hr := &HostReport{
						Hostname:   n.Value,
						SourceTool: n.SourceTool,
						Children:   n.Children,
					}
					extractTreeChildren(n, hr)
					hostMap[key] = hr
					hostOrder = append(hostOrder, key)
				}
			}
			walkTree(n.Children)
		}
	}
	walkTree(data.ReconTree)

	// Step 2.5: Cross-reference root-level IP nodes with hostname nodes.
	// When an IP exists as a root node (not a child of a hostname), its
	// port/service data won't be linked to the hostname. Fix this by:
	// (a) Finding hostname→IP relationships from the hr.IPs already extracted.
	// (b) Checking findings for DNS resolution data (ip entities whose value
	//     is referenced by a hostname's metadata or findings).
	ipHosts := make(map[string]*HostReport) // ip string → HostReport for root-level IPs
	for key, hr := range hostMap {
		if isIPLike(key) && len(hr.Ports) > 0 {
			ipHosts[key] = hr
		}
	}
	if len(ipHosts) > 0 {
		// For each hostname that already has IPs recorded (from extractTreeChildren
		// finding an IP child), merge port data from the root-level IP HostReport.
		for _, hr := range hostMap {
			if isIPLike(hr.Hostname) {
				continue // skip IP entries themselves
			}
			for _, ip := range hr.IPs {
				ipKey := strings.ToLower(ip)
				if ipHR, ok := ipHosts[ipKey]; ok {
					mergePortInfo(hr, ipHR)
				}
			}
		}

		// Scan findings for hostname→IP co-occurrences in values and metadata.
		// Patterns: "hostname (IP)", "hostname/IP", URLs with IP, metadata fields.
		hostnameForIP := make(map[string]string) // IP → first hostname found
		for _, findings := range data.FindingsByType {
			for _, f := range findings {
				val := f.Value
				// Pattern: "hostname (IP)" or "hostname/IP" in value text.
				for ipKey := range ipHosts {
					if !strings.Contains(val, ipKey) {
						continue
					}
					// Already linked?
					if _, ok := hostnameForIP[ipKey]; ok {
						continue
					}
					// Find hostname near the IP in the value.
					for hk := range hostMap {
						if isIPLike(hk) || !strings.Contains(val, hk) {
							continue
						}
						hostnameForIP[ipKey] = hk
						break
					}
				}

				// Also check ip-type findings with metadata.
				if f.EntityType == "ip" && isIPLike(f.Value) {
					ipKey := strings.ToLower(f.Value)
					if _, ok := ipHosts[ipKey]; !ok {
						continue
					}
					if _, ok := hostnameForIP[ipKey]; ok {
						continue
					}
					if f.Metadata != "" && len(f.Metadata) > 2 {
						var meta map[string]interface{}
						if json.Unmarshal([]byte(f.Metadata), &meta) == nil {
							for _, mk := range []string{"host", "hostname", "domain", "target"} {
								if v, ok := meta[mk].(string); ok && looksLikeFQDN(v) {
									hostnameForIP[ipKey] = strings.ToLower(v)
									break
								}
							}
						}
					}
				}
			}
		}

		// Apply discovered IP→hostname links.
		for ipKey, hostname := range hostnameForIP {
			hr, ok := hostMap[hostname]
			if !ok {
				continue
			}
			ipHR, ok := ipHosts[ipKey]
			if !ok {
				continue
			}
			// Add IP to hostname's IP list if not already there.
			hasIP := false
			for _, existing := range hr.IPs {
				if strings.ToLower(existing) == ipKey {
					hasIP = true
					break
				}
			}
			if !hasIP {
				hr.IPs = append(hr.IPs, ipHR.Hostname)
			}
			mergePortInfo(hr, ipHR)
		}
	}

	// Step 3: Attribute findings to hosts.
	// Security-relevant entity types that should appear under hosts.
	securityTypes := map[string]bool{
		"vulnerability":    true,
		"misconfiguration": true,
		"secret":           true,
		"info_disclosure":  true,
		"config_leak":      true,
		"fingerprint":      true,
		"infrastructure":   true,
		"other":            true,
	}

	attributed := make(map[int64]bool) // finding IDs already assigned

	for _, findings := range data.FindingsByType {
		for _, f := range findings {
			if !securityTypes[f.EntityType] {
				// Asset types (domain, subdomain, ip, port, etc.) are
				// already in the tree — don't double-count.
				attributed[f.ID] = true
				continue
			}

			host := extractHostFromFinding(f)
			if host == "" {
				continue
			}

			key := strings.ToLower(host)
			if hr, ok := hostMap[key]; ok {
				hr.Findings = append(hr.Findings, f)
				attributed[f.ID] = true
			} else {
				// Finding references a host we don't have in the tree.
				// Try partial match (finding mentions subdomain, tree has domain).
				matched := false
				for hk, hr := range hostMap {
					if strings.Contains(key, hk) || strings.Contains(hk, key) {
						hr.Findings = append(hr.Findings, f)
						attributed[f.ID] = true
						matched = true
						break
					}
				}
				if !matched {
					// Only create a new host entry if the extracted host looks like
					// a real FQDN or IP — not junk like CSS filenames or JSON keys.
					if !looksLikeFQDN(host) && !isIPLike(host) {
						// Let it fall through to unattributed.
						continue
					}
					hr := &HostReport{
						Hostname: host,
						Findings: []store.Finding{f},
					}
					hostMap[key] = hr
					hostOrder = append(hostOrder, key)
					attributed[f.ID] = true
				}
			}
		}
	}

	// Step 4: Collect unattributed findings (security types only).
	var unattributed []store.Finding
	for _, findings := range data.FindingsByType {
		for _, f := range findings {
			if !attributed[f.ID] && securityTypes[f.EntityType] {
				unattributed = append(unattributed, f)
			}
		}
	}

	// Step 5: Mark validation status and filter hosts.
	// Sort: hosts with validated findings first, then by finding count desc.
	sort.SliceStable(hostOrder, func(i, j int) bool {
		a, b := hostMap[hostOrder[i]], hostMap[hostOrder[j]]
		aFindings := len(a.Findings)
		bFindings := len(b.Findings)
		if aFindings != bFindings {
			return aFindings > bFindings
		}
		return a.Hostname < b.Hostname
	})

	var hosts []*HostReport
	for _, key := range hostOrder {
		hr := hostMap[key]

		// Mark validated: has at least one tool-confirmed security finding.
		for _, f := range hr.Findings {
			isConfirmed := !strings.Contains(f.SourceTool, "/")
			isHighSev := f.Severity == "critical" || f.Severity == "high"
			if isConfirmed || isHighSev {
				hr.Validated = true
				break
			}
		}

		// Mark new exposure: any finding or port discovery exists.
		if len(hr.Findings) > 0 || len(hr.Ports) > 0 {
			hr.NewExposure = true
		}

		// Filter: only include hosts with validated finding OR new exposure.
		if hr.Validated || hr.NewExposure {
			sortBySeverity(hr.Findings)
			hosts = append(hosts, hr)
		}
	}

	return hosts, unattributed
}

// extractTreeChildren populates a HostReport's ports, technologies, URLs, and IPs
// from its recon tree children.
func extractTreeChildren(node *store.ReconTreeNode, hr *HostReport) {
	for _, child := range node.Children {
		switch child.NodeType {
		case "port":
			pi := PortInfo{Port: cleanPortDisplay(child.Value)}
			// Look for service children.
			for _, svc := range child.Children {
				if svc.NodeType == "service" {
					pi.Service = svc.Value
					// Check for product/version in metadata.
					if len(svc.Metadata) > 2 {
						var meta map[string]interface{}
						if json.Unmarshal(svc.Metadata, &meta) == nil {
							if p, ok := meta["product"].(string); ok {
								pi.Product = p
							}
							if v, ok := meta["version"].(string); ok {
								pi.Version = v
							}
						}
					}
				}
				if svc.NodeType == "tls_endpoint" {
					pi.TLS = true
				}
			}
			hr.Ports = append(hr.Ports, pi)
		case "technology":
			hr.Technologies = append(hr.Technologies, child.Value)
		case "url", "endpoint":
			hr.URLs = append(hr.URLs, child.Value)
		case "service":
			// Service directly under host (not under port).
			pi := PortInfo{Service: child.Value}
			hr.Ports = append(hr.Ports, pi)
		case "tls_endpoint":
			// Note TLS presence but don't duplicate as port.
		case "ip":
			hr.IPs = append(hr.IPs, child.Value)
			// Also recurse into IP children for ports/services.
			extractTreeChildren(child, hr)
		case "subdomain":
			// Track as alias.
			hr.Aliases = append(hr.Aliases, child.Value)
		}
	}
}

// cleanPortDisplay converts raw recon-tree port node values into human-friendly
// display strings. Values like "2379/20.231.251.159" (IP-qualified) become
// "2379/tcp" since the IP is already shown in the host header. Values like
// "80/tcp" are left as-is. Annotations like "(filtered)" in the port part
// (e.g., "2379 (filtered)/20.231.251.159" → "2379 (filtered)/tcp") are preserved.
func cleanPortDisplay(raw string) string {
	// Split on "/" to separate port from qualifier.
	idx := strings.Index(raw, "/")
	if idx < 0 {
		return raw // bare port
	}
	portPart := raw[:idx]
	qualifier := raw[idx+1:]

	// If the qualifier looks like an IP address, replace with "tcp".
	// Strip any trailing annotation before checking.
	qualClean := qualifier
	if spIdx := strings.Index(qualClean, " "); spIdx > 0 {
		qualClean = qualClean[:spIdx]
	}
	if net.ParseIP(qualClean) != nil {
		return portPart + "/tcp"
	}
	return raw
}

// mergePortInfo copies port/service/tech data from src into dst, avoiding duplicates.
func mergePortInfo(dst, src *HostReport) {
	existingPorts := make(map[string]bool)
	for _, p := range dst.Ports {
		existingPorts[p.Port+"|"+p.Service] = true
	}
	for _, p := range src.Ports {
		if !existingPorts[p.Port+"|"+p.Service] {
			dst.Ports = append(dst.Ports, p)
			existingPorts[p.Port+"|"+p.Service] = true
		}
	}
	existingTech := make(map[string]bool)
	for _, t := range dst.Technologies {
		existingTech[strings.ToLower(t)] = true
	}
	for _, t := range src.Technologies {
		if !existingTech[strings.ToLower(t)] {
			dst.Technologies = append(dst.Technologies, t)
		}
	}
}

// ── Rich data enrichment ───────────────────────────────────────────────────

// enrichHostReports populates DNS records, URL paths, cloud/hosting info,
// and timestamps on each HostReport by mining the full findings dataset.
func enrichHostReports(hosts []*HostReport, data *ReportData) {
	hostMap := make(map[string]*HostReport, len(hosts))
	for _, hr := range hosts {
		hostMap[strings.ToLower(hr.Hostname)] = hr
	}

	// 1. DNS records + cloud services from subscope finding groups.
	enrichDNSFromSubscope(hosts, hostMap, data)

	// 2. URL paths with status codes from endpoint + httpx/raw findings.
	enrichURLPaths(hosts, hostMap, data)

	// 3. Hosting/cloud info from cloud_service + infrastructure findings.
	enrichHostingInfo(hosts, hostMap, data)

	// 4. Port state annotations from infrastructure/fingerprint findings.
	enrichPortDetails(hosts, hostMap, data)

	// 5. Tags derived from hostname patterns and finding types.
	enrichTags(hosts, data)

	// 6. First/last seen timestamps from finding CreatedAt.
	enrichTimestamps(hosts, data)
}

// enrichDNSFromSubscope scans subscope findings in ID order to reconstruct
// per-host DNS record groups. Subscope emits findings in order:
// subdomain → ip → dns_record(s) → cloud_service → technology → next subdomain...
func enrichDNSFromSubscope(hosts []*HostReport, hostMap map[string]*HostReport, data *ReportData) {
	// Gather all subscope findings across relevant entity types.
	var scopeFindings []store.Finding
	for _, et := range []string{"subdomain", "ip", "dns_record", "cloud_service", "technology"} {
		for _, f := range data.FindingsByType[et] {
			if f.SourceTool == "subscope" {
				scopeFindings = append(scopeFindings, f)
			}
		}
	}
	// Sort by ID to reconstruct the emission order.
	sort.Slice(scopeFindings, func(i, j int) bool {
		return scopeFindings[i].ID < scopeFindings[j].ID
	})

	var currentHost *HostReport
	for _, f := range scopeFindings {
		switch f.EntityType {
		case "subdomain":
			key := strings.ToLower(f.Value)
			currentHost = hostMap[key]
		case "ip":
			if currentHost != nil && net.ParseIP(f.Value) != nil {
				// Add A record (IPv4) or AAAA record (IPv6).
				recType := "A"
				if strings.Contains(f.Value, ":") {
					recType = "AAAA"
				}
				addDNSRecord(currentHost, recType, f.Value)
			}
		case "dns_record":
			if currentHost == nil {
				continue
			}
			if f.Metadata != "" {
				var meta map[string]interface{}
				if json.Unmarshal([]byte(f.Metadata), &meta) == nil {
					if v, ok := meta["cname"].(string); ok {
						addDNSRecord(currentHost, "CNAME", v)
					}
					if v, ok := meta["soa"].(string); ok {
						// SOA records are verbose; take just the primary nameserver.
						parts := strings.Fields(v)
						if len(parts) > 0 {
							addDNSRecord(currentHost, "SOA", parts[0])
						}
					}
					if v, ok := meta["ptr"].(string); ok {
						addDNSRecord(currentHost, "PTR", v)
					}
					if v, ok := meta["aaaa"].(string); ok {
						addDNSRecord(currentHost, "AAAA", v)
					}
					if v, ok := meta["mx"].(string); ok {
						addDNSRecord(currentHost, "MX", v)
					}
					if v, ok := meta["ns"].(string); ok {
						addDNSRecord(currentHost, "NS", v)
					}
					if v, ok := meta["txt"].(string); ok {
						addDNSRecord(currentHost, "TXT", v)
					}
				}
			}
		case "cloud_service":
			if currentHost != nil && f.Value != "" {
				// Deduplicate.
				found := false
				for _, cs := range currentHost.CloudServices {
					if strings.EqualFold(cs, f.Value) {
						found = true
						break
					}
				}
				if !found {
					currentHost.CloudServices = append(currentHost.CloudServices, f.Value)
				}
			}
		}
	}

	// Also add "Also resolves" aliases from subscope. If multiple subdomains
	// share the same IP, note the siblings in the Aliases field.
	ipToHosts := make(map[string][]string)
	for _, hr := range hosts {
		for _, ip := range hr.IPs {
			ipToHosts[ip] = append(ipToHosts[ip], hr.Hostname)
		}
		// Also check DNS A records.
		for _, r := range hr.DNSRecords {
			if r.Type == "A" || r.Type == "AAAA" {
				ipToHosts[r.Value] = append(ipToHosts[r.Value], hr.Hostname)
			}
		}
	}
	for _, hr := range hosts {
		seen := map[string]bool{strings.ToLower(hr.Hostname): true}
		for _, alias := range hr.Aliases {
			seen[strings.ToLower(alias)] = true
		}
		for _, ip := range hr.IPs {
			for _, sibling := range ipToHosts[ip] {
				if !seen[strings.ToLower(sibling)] {
					hr.Aliases = append(hr.Aliases, sibling)
					seen[strings.ToLower(sibling)] = true
				}
			}
		}
	}
}

// addDNSRecord appends a DNS record to a HostReport, avoiding duplicates.
func addDNSRecord(hr *HostReport, recType, value string) {
	for _, existing := range hr.DNSRecords {
		if existing.Type == recType && strings.EqualFold(existing.Value, value) {
			return
		}
	}
	hr.DNSRecords = append(hr.DNSRecords, DNSRecord{Type: recType, Value: value})
}

// enrichURLPaths extracts URL paths from endpoint findings, httpx raw data,
// and waybackurls/katana/ffuf results.
func enrichURLPaths(hosts []*HostReport, hostMap map[string]*HostReport, data *ReportData) {
	// First pass: collect httpx raw data (status codes, titles) keyed by host.
	type httpxInfo struct {
		statusChain string
		title       string
	}
	httpxByHost := make(map[string]*httpxInfo)
	for _, f := range data.FindingsByType["raw"] {
		if !strings.Contains(f.SourceTool, "httpx") {
			continue
		}
		if f.Metadata != "" {
			var meta map[string]interface{}
			if json.Unmarshal([]byte(f.Metadata), &meta) == nil {
				if chain, ok := meta["redirect_chain"].(string); ok {
					// Find which host this httpx run is for by looking at nearby endpoint findings.
					for hk := range hostMap {
						if strings.Contains(strings.ToLower(f.Value), hk) {
							httpxByHost[hk] = &httpxInfo{statusChain: chain}
							break
						}
					}
				}
			}
		}
		// Title findings from httpx.
		if strings.Contains(f.SourceTool, "httpx") && !strings.Contains(f.Value, ",") && len(f.Value) < 200 {
			for hk := range hostMap {
				if _, exists := httpxByHost[hk]; !exists {
					httpxByHost[hk] = &httpxInfo{}
				}
				if httpxByHost[hk].title == "" {
					httpxByHost[hk].title = f.Value
				}
				break
			}
		}
	}

	// Second pass: build URL paths from endpoint findings.
	// Track which paths we've already seen per host.
	seenPaths := make(map[string]map[string]bool) // hostname → path → seen
	for _, hr := range hosts {
		seenPaths[strings.ToLower(hr.Hostname)] = make(map[string]bool)
	}

	// Process all endpoint findings.
	for _, f := range data.FindingsByType["endpoint"] {
		host, path, port := parseEndpointURL(f.Value)
		if host == "" {
			continue
		}
		hostKey := strings.ToLower(host)
		hr, ok := hostMap[hostKey]
		if !ok {
			continue
		}
		if path == "" {
			path = "/"
		}
		pathKey := path + "|" + port
		if seenPaths[hostKey][pathKey] {
			continue
		}
		seenPaths[hostKey][pathKey] = true

		up := URLPath{
			Path: path,
			Port: port,
		}

		// Try to extract status code and title from the finding value or nearby httpx data.
		if info, ok := httpxByHost[hostKey]; ok && info.statusChain != "" {
			// The redirect chain gives us status codes like "301,200".
			codes := strings.Split(info.statusChain, ",")
			if len(codes) > 0 {
				up.StatusCode = codes[len(codes)-1] // final status
			}
		}

		hr.URLPaths = append(hr.URLPaths, up)
	}

	// Process info_disclosure and misconfiguration findings for additional URL-like paths
	// and to enrich existing paths with titles/notes.
	for _, et := range []string{"info_disclosure", "misconfiguration", "fingerprint"} {
		for _, f := range data.FindingsByType[et] {
			host, path, port := parseEndpointURL(f.Value)
			if host == "" || path == "" {
				// Try to extract URL from inside the value text.
				host, path, port = extractURLFromText(f.Value)
				if host == "" {
					continue
				}
			}
			hostKey := strings.ToLower(host)
			hr, ok := hostMap[hostKey]
			if !ok {
				continue
			}

			// Check if we already have this path.
			found := false
			for i := range hr.URLPaths {
				if hr.URLPaths[i].Path == path {
					// Enrich with title/notable if we have intelligence context.
					enrichURLPathFromFinding(&hr.URLPaths[i], f)
					found = true
					break
				}
			}
			if !found {
				up := URLPath{Path: path, Port: port}
				enrichURLPathFromFinding(&up, f)
				pathKey := path + "|" + port
				if !seenPaths[hostKey][pathKey] {
					hr.URLPaths = append(hr.URLPaths, up)
					seenPaths[hostKey][pathKey] = true
				}
			}
		}
	}

	// Process waybackurls/katana endpoint findings.
	for _, f := range data.FindingsByType["endpoint"] {
		if f.SourceTool != "waybackurls" && f.SourceTool != "katana" {
			continue
		}
		host, path, port := parseEndpointURL(f.Value)
		if host == "" {
			continue
		}
		hostKey := strings.ToLower(host)
		hr, ok := hostMap[hostKey]
		if !ok {
			continue
		}
		pathKey := path + "|" + port
		if seenPaths[hostKey][pathKey] {
			continue
		}
		seenPaths[hostKey][pathKey] = true
		hr.URLPaths = append(hr.URLPaths, URLPath{
			Path:  path,
			Port:  port,
			Title: fmt.Sprintf("(%s)", f.SourceTool),
		})
	}
}

// parseEndpointURL extracts host, path, and port from a URL string.
func parseEndpointURL(val string) (host, path, port string) {
	val = strings.TrimSpace(val)
	for _, prefix := range []string{"https://", "http://", "wss://", "ws://"} {
		if strings.HasPrefix(val, prefix) {
			isHTTPS := strings.HasPrefix(prefix, "https") || strings.HasPrefix(prefix, "wss")
			rest := val[len(prefix):]
			// Split host from path.
			slashIdx := strings.Index(rest, "/")
			hostPart := rest
			if slashIdx >= 0 {
				hostPart = rest[:slashIdx]
				path = rest[slashIdx:]
			} else {
				path = "/"
			}
			// Strip query string from path for display.
			if qIdx := strings.Index(path, "?"); qIdx >= 0 {
				path = path[:qIdx]
			}
			// Extract port from host.
			host = hostPart
			if colonIdx := strings.LastIndex(hostPart, ":"); colonIdx > 0 {
				host = hostPart[:colonIdx]
				port = hostPart[colonIdx+1:]
			} else if isHTTPS {
				port = "443"
			} else {
				port = "80"
			}
			return host, path, port
		}
	}
	return "", "", ""
}

// extractURLFromText tries to find a URL embedded in free-form text.
func extractURLFromText(text string) (host, path, port string) {
	for _, prefix := range []string{"https://", "http://"} {
		idx := strings.Index(text, prefix)
		if idx >= 0 {
			// Extract URL-like substring starting from the prefix.
			sub := text[idx:]
			// End at space, newline, or common delimiters.
			endIdx := strings.IndexAny(sub, " \t\n\r\"'>),;|")
			if endIdx > 0 {
				sub = sub[:endIdx]
			}
			return parseEndpointURL(sub)
		}
	}
	return "", "", ""
}

// enrichURLPathFromFinding adds title/notable markers to a URLPath from finding context.
func enrichURLPathFromFinding(up *URLPath, f store.Finding) {
	if f.Metadata == "" || len(f.Metadata) < 3 {
		return
	}
	var meta map[string]interface{}
	if json.Unmarshal([]byte(f.Metadata), &meta) != nil {
		return
	}

	priority, _ := meta["priority"].(float64)
	context, _ := meta["context"].(string)

	// Extract a short title from the context.
	if up.Title == "" && context != "" {
		// Take first sentence or first 80 chars.
		title := context
		if dotIdx := strings.Index(title, ". "); dotIdx > 0 && dotIdx < 100 {
			title = title[:dotIdx]
		}
		if len(title) > 80 {
			title = title[:80] + "..."
		}
		up.Title = title
	}

	// Mark as notable if high priority.
	if priority <= 2 && up.Notable == "" {
		switch f.EntityType {
		case "misconfiguration":
			up.Notable = "★ misconfiguration"
		case "info_disclosure":
			up.Notable = "★ info leak"
		case "vulnerability":
			up.Notable = "★ vuln"
		}
	}
}

// enrichHostingInfo populates Hosting and CloudServices from infrastructure/cloud findings.
func enrichHostingInfo(hosts []*HostReport, hostMap map[string]*HostReport, data *ReportData) {
	// Cloud service findings are already assigned per-host via enrichDNSFromSubscope.
	// Here we also check infrastructure findings for hosting clues.
	for _, f := range data.FindingsByType["infrastructure"] {
		host := extractHostFromFinding(f)
		if host == "" {
			continue
		}
		hr, ok := hostMap[strings.ToLower(host)]
		if !ok {
			continue
		}

		val := strings.ToLower(f.Value)
		switch {
		case strings.Contains(val, "azure") && hr.Hosting == "":
			hr.Hosting = "Azure"
			// Try to extract region from CNAME or value.
			if strings.Contains(val, "eastus") {
				hr.Hosting = "Azure (eastus)"
			} else if strings.Contains(val, "westus") {
				hr.Hosting = "Azure (westus)"
			}
		case strings.Contains(val, "aws") || strings.Contains(val, "amazon"):
			if hr.Hosting == "" {
				hr.Hosting = "AWS"
			}
		case strings.Contains(val, "cloudfront"):
			if hr.Hosting == "" {
				hr.Hosting = "AWS CloudFront"
			}
		case strings.Contains(val, "gcp") || strings.Contains(val, "google cloud"):
			if hr.Hosting == "" {
				hr.Hosting = "GCP"
			}
		}
	}

	// Also infer hosting from CNAME targets.
	for _, hr := range hosts {
		if hr.Hosting != "" {
			continue
		}
		for _, r := range hr.DNSRecords {
			if r.Type != "CNAME" {
				continue
			}
			cname := strings.ToLower(r.Value)
			switch {
			case strings.Contains(cname, ".azure") || strings.Contains(cname, "azurewebsites") || strings.Contains(cname, "cloudapp.azure"):
				hr.Hosting = "Azure"
				if strings.Contains(cname, "eastus") {
					hr.Hosting = "Azure (eastus)"
				} else if strings.Contains(cname, "westus") {
					hr.Hosting = "Azure (westus)"
				}
			case strings.Contains(cname, ".amazonaws.com") || strings.Contains(cname, ".elb.") || strings.Contains(cname, "cloudfront"):
				hr.Hosting = "AWS"
			case strings.Contains(cname, ".appspot.com") || strings.Contains(cname, ".googleapis.com"):
				hr.Hosting = "GCP"
			}
		}
	}
}

// enrichPortDetails adds state (filtered/open) and TLS details to ports
// from infrastructure and fingerprint findings.
func enrichPortDetails(hosts []*HostReport, hostMap map[string]*HostReport, data *ReportData) {
	// Mark ports as "open" by default if not already set.
	for _, hr := range hosts {
		for i := range hr.Ports {
			if hr.Ports[i].State == "" {
				// Ports discovered in the recon tree are assumed open unless annotated.
				if strings.Contains(hr.Ports[i].Port, "filtered") {
					hr.Ports[i].State = "filtered"
				} else {
					hr.Ports[i].State = "open"
				}
			}
		}
	}

	// Extract TLS cert details from tls_endpoint and nmap findings.
	for _, f := range data.FindingsByType["tls_endpoint"] {
		host := extractHostFromFinding(f)
		if host == "" {
			continue
		}
		hr, ok := hostMap[strings.ToLower(host)]
		if !ok {
			continue
		}
		// Mark the corresponding port as TLS.
		port := "443"
		if colonIdx := strings.LastIndex(f.Value, ":"); colonIdx > 0 {
			port = f.Value[colonIdx+1:]
		}
		for i := range hr.Ports {
			portNum := hr.Ports[i].Port
			if idx := strings.Index(portNum, "/"); idx > 0 {
				portNum = portNum[:idx]
			}
			if strings.TrimSpace(portNum) == port {
				hr.Ports[i].TLS = true
			}
		}
	}

	// Extract TLS cert info (CN, expiry, issuer) from fingerprint/info_disclosure findings.
	for _, et := range []string{"fingerprint", "info_disclosure"} {
		for _, f := range data.FindingsByType[et] {
			if !strings.Contains(f.Value, "TLS") && !strings.Contains(f.Value, "tls") &&
				!strings.Contains(f.Value, "SSL") && !strings.Contains(f.Value, "ssl") &&
				!strings.Contains(f.Value, "certificate") && !strings.Contains(f.Value, "cert") {
				continue
			}
			host := extractHostFromFinding(f)
			if host == "" {
				continue
			}
			hr, ok := hostMap[strings.ToLower(host)]
			if !ok {
				continue
			}
			// Try to find cert details in value or metadata context.
			val := f.Value
			if f.Metadata != "" {
				var meta map[string]interface{}
				if json.Unmarshal([]byte(f.Metadata), &meta) == nil {
					if ctx, ok := meta["context"].(string); ok {
						val = val + " " + ctx
					}
				}
			}
			// Look for Let's Encrypt, cert issuer, CN.
			for i := range hr.Ports {
				if !hr.Ports[i].TLS {
					continue
				}
				if hr.Ports[i].CertCN == "" {
					if strings.Contains(val, "Let's Encrypt") || strings.Contains(val, "lencr.org") {
						hr.Ports[i].CertCN = "Let's Encrypt"
					}
				}
			}
		}
	}
}

// enrichTags derives semantic tags from hostname patterns and finding types.
func enrichTags(hosts []*HostReport, data *ReportData) {
	for _, hr := range hosts {
		hostname := strings.ToLower(hr.Hostname)

		// Environment tags from hostname.
		switch {
		case strings.Contains(hostname, "-dev") || strings.Contains(hostname, ".dev.") || strings.HasPrefix(hostname, "dev-") || strings.HasPrefix(hostname, "dev."):
			hr.Tags = append(hr.Tags, "development")
		case strings.Contains(hostname, "-qa") || strings.Contains(hostname, ".qa.") || strings.HasPrefix(hostname, "qa-") || strings.HasPrefix(hostname, "qa."):
			hr.Tags = append(hr.Tags, "qa/testing")
		case strings.Contains(hostname, "-staging") || strings.Contains(hostname, ".staging."):
			hr.Tags = append(hr.Tags, "staging")
		case strings.Contains(hostname, "alpha"):
			hr.Tags = append(hr.Tags, "alpha")
		case strings.Contains(hostname, "beta"):
			hr.Tags = append(hr.Tags, "beta")
		case strings.Contains(hostname, "-poc") || strings.Contains(hostname, ".poc."):
			hr.Tags = append(hr.Tags, "proof-of-concept")
		case strings.Contains(hostname, "-test") || strings.Contains(hostname, ".test."):
			hr.Tags = append(hr.Tags, "testing")
		}

		// Function tags from hostname.
		switch {
		case strings.Contains(hostname, "exchange") || strings.Contains(hostname, "mail"):
			hr.Tags = append(hr.Tags, "mail")
		case strings.Contains(hostname, "api"):
			hr.Tags = append(hr.Tags, "api")
		case strings.Contains(hostname, "auth"):
			hr.Tags = append(hr.Tags, "authentication")
		case strings.Contains(hostname, "admin"):
			hr.Tags = append(hr.Tags, "admin")
		case strings.Contains(hostname, "webui") || strings.Contains(hostname, "portal"):
			hr.Tags = append(hr.Tags, "web-portal")
		case strings.Contains(hostname, "cdn") || strings.Contains(hostname, "static"):
			hr.Tags = append(hr.Tags, "cdn/static")
		}

		// Internet-facing tag if it has open ports.
		if len(hr.Ports) > 0 {
			hasOpen := false
			for _, p := range hr.Ports {
				if p.State == "open" {
					hasOpen = true
					break
				}
			}
			if hasOpen {
				hr.Tags = append(hr.Tags, "internet-facing")
			}
		}
	}
}

// enrichTimestamps sets FirstSeen/LastSeen from finding CreatedAt timestamps.
func enrichTimestamps(hosts []*HostReport, data *ReportData) {
	for _, hr := range hosts {
		hostKey := strings.ToLower(hr.Hostname)
		var earliest, latest time.Time

		for _, f := range hr.Findings {
			if earliest.IsZero() || f.CreatedAt.Before(earliest) {
				earliest = f.CreatedAt
			}
			if f.CreatedAt.After(latest) {
				latest = f.CreatedAt
			}
		}

		// Also check all findings that reference this host (by value).
		for _, findings := range data.FindingsByType {
			for _, f := range findings {
				if !strings.Contains(strings.ToLower(f.Value), hostKey) {
					continue
				}
				if earliest.IsZero() || f.CreatedAt.Before(earliest) {
					earliest = f.CreatedAt
				}
				if f.CreatedAt.After(latest) {
					latest = f.CreatedAt
				}
			}
		}

		if !earliest.IsZero() {
			hr.FirstSeen = earliest
		}
		if !latest.IsZero() {
			hr.LastSeen = latest
		}
	}
}

// buildApexHierarchy groups HostReports under their apex (registered) domain.
// IPs that don't belong to any apex are grouped under a synthetic "[IP Addresses]" apex.
func buildApexHierarchy(hosts []*HostReport) []*ApexReport {
	apexMap := make(map[string]*ApexReport)
	var apexOrder []string

	for _, hr := range hosts {
		apex := extractApex(hr.Hostname)
		ar, exists := apexMap[apex]
		if !exists {
			ar = &ApexReport{Apex: apex}
			apexMap[apex] = ar
			apexOrder = append(apexOrder, apex)
		}
		ar.Subdomains = append(ar.Subdomains, hr)
	}

	// Sort: apexes with validated findings first, then by subdomain count desc.
	sort.SliceStable(apexOrder, func(i, j int) bool {
		ai, aj := apexMap[apexOrder[i]], apexMap[apexOrder[j]]
		iValid := apexHasValidated(ai)
		jValid := apexHasValidated(aj)
		if iValid != jValid {
			return iValid
		}
		return len(ai.Subdomains) > len(aj.Subdomains)
	})

	var result []*ApexReport
	for _, apex := range apexOrder {
		result = append(result, apexMap[apex])
	}
	return result
}

// apexHasValidated returns true if any subdomain in the apex has a validated finding.
func apexHasValidated(ar *ApexReport) bool {
	for _, hr := range ar.Subdomains {
		if hr.Validated {
			return true
		}
	}
	return false
}

// extractApex returns the registered (apex) domain from a hostname.
// For IPs, returns "[IP Addresses]". Uses simple suffix heuristics
// rather than a full public suffix list.
func extractApex(hostname string) string {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if hostname == "" {
		return "[Other]"
	}
	if isIPLike(hostname) {
		return "[IP Addresses]"
	}

	parts := strings.Split(hostname, ".")
	if len(parts) <= 2 {
		return hostname // already an apex like "campuscloud.io"
	}

	// Handle known multi-part TLDs.
	multiPartSuffixes := []string{
		".co.uk", ".co.jp", ".co.in", ".com.au", ".com.br", ".co.nz",
		".cloudapp.net", ".cloudapp.azure.com", ".azurewebsites.net",
		".blob.core.windows.net", ".amazonaws.com", ".s3.amazonaws.com",
		".elasticbeanstalk.com", ".cloudfront.net", ".herokuapp.com",
		".appspot.com", ".firebaseapp.com", ".netlify.app",
		".azurefd.net", ".trafficmanager.net",
	}
	for _, suffix := range multiPartSuffixes {
		if strings.HasSuffix(hostname, suffix) {
			// The apex is the part before the suffix + the suffix.
			prefix := hostname[:len(hostname)-len(suffix)]
			lastDot := strings.LastIndex(prefix, ".")
			if lastDot >= 0 {
				return prefix[lastDot+1:] + suffix
			}
			return hostname
		}
	}

	// Default: last two labels are the apex.
	return strings.Join(parts[len(parts)-2:], ".")
}

// extractHostFromFinding tries to determine which host a finding belongs to
// by examining its value, metadata, and source tool context.
func extractHostFromFinding(f store.Finding) string {
	val := f.Value

	// 1. Extract host from URLs in the finding value.
	for _, prefix := range []string{"https://", "http://", "wss://", "ws://"} {
		if strings.HasPrefix(val, prefix) {
			rest := val[len(prefix):]
			// Take host part (before / or end).
			host := rest
			if idx := strings.IndexAny(host, "/:?#"); idx >= 0 {
				host = host[:idx]
			}
			return host
		}
	}

	// 2. Check if the value itself looks like a hostname or IP.
	if looksLikeHost(val) {
		// Strip port if present.
		if idx := strings.LastIndex(val, ":"); idx > 0 {
			maybeHost := val[:idx]
			if looksLikeHost(maybeHost) {
				return maybeHost
			}
		}
		return val
	}

	// 3. Look for a hostname within the value (e.g., "... exchange-alpha.campuscloud.io ...").
	words := strings.Fields(val)
	for _, w := range words {
		w = strings.Trim(w, "',\"()[]<>")
		if looksLikeHost(w) && len(w) > 5 {
			return w
		}
	}

	// 4. Check metadata for host context.
	if f.Metadata != "" && len(f.Metadata) > 2 {
		var meta map[string]interface{}
		if json.Unmarshal([]byte(f.Metadata), &meta) == nil {
			for _, key := range []string{"host", "target", "url", "context", "evidence"} {
				if v, ok := meta[key].(string); ok {
					h := extractHostString(v)
					if h != "" {
						return h
					}
				}
			}
		}
	}

	return ""
}

// looksLikeHost returns true if s looks like a hostname or IP address.
func looksLikeHost(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, " ") {
		return false
	}
	// IP address pattern (simple check).
	if isIPLike(s) {
		return true
	}
	// Hostname: at least one dot, alphanumeric + hyphens.
	if strings.Count(s, ".") >= 1 && len(s) > 3 && len(s) < 200 {
		// Must not start/end with dot.
		if s[0] == '.' || s[len(s)-1] == '.' {
			return false
		}
		// Should contain only valid hostname chars.
		for _, c := range s {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
				return false
			}
		}
		// Reject known file extensions that get misidentified as hostnames.
		lower := strings.ToLower(s)
		for _, ext := range []string{
			".js", ".css", ".json", ".xml", ".html", ".htm", ".png", ".jpg",
			".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot",
			".map", ".txt", ".md", ".yaml", ".yml", ".toml", ".cfg", ".ini",
			".log", ".csv", ".pdf", ".zip", ".tar", ".gz", ".bz2",
			".py", ".go", ".rs", ".rb", ".php", ".sh", ".bat",
		} {
			if strings.HasSuffix(lower, ext) {
				return false
			}
		}
		// TLD must be alphabetic and at least 2 chars.
		parts := strings.Split(lower, ".")
		tld := parts[len(parts)-1]
		if len(tld) < 2 {
			return false
		}
		for _, c := range tld {
			if c < 'a' || c > 'z' {
				return false
			}
		}
		return true
	}
	return false
}

// looksLikeFQDN is a stricter check: requires at least 2 labels and a
// plausible TLD, and no label is purely numeric (to reject version strings like "1.2.3").
func looksLikeFQDN(s string) bool {
	if !looksLikeHost(s) {
		return false
	}
	if isIPLike(s) {
		return false // IPs pass looksLikeHost but are not FQDNs
	}
	parts := strings.Split(strings.ToLower(s), ".")
	if len(parts) < 2 {
		return false
	}
	// Reject if ALL non-TLD labels are purely numeric (e.g., "1.2.com" is fine,
	// but "12345.67890" with all-digit labels is suspicious).
	allNumeric := true
	for _, p := range parts[:len(parts)-1] {
		isNum := true
		for _, c := range p {
			if c < '0' || c > '9' {
				isNum = false
				break
			}
		}
		if !isNum {
			allNumeric = false
			break
		}
	}
	if allNumeric {
		return false
	}
	return true
}

// isIPLike checks if a string looks like an IPv4 address.
func isIPLike(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// extractHostString tries to pull a hostname out of an arbitrary string.
func extractHostString(s string) string {
	// Look for URLs first.
	for _, prefix := range []string{"https://", "http://"} {
		if idx := strings.Index(s, prefix); idx >= 0 {
			rest := s[idx+len(prefix):]
			host := rest
			if end := strings.IndexAny(host, "/:?# ,;)\"'"); end >= 0 {
				host = host[:end]
			}
			if looksLikeHost(host) {
				return host
			}
		}
	}
	// Look for bare hostnames.
	for _, w := range strings.Fields(s) {
		w = strings.Trim(w, "',\"()[]<>")
		if looksLikeHost(w) && len(w) > 5 {
			return w
		}
	}
	return ""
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

	// Generate AI-powered fixes linked to vulnerability findings.
	if vulns, ok := data.FindingsByType["vulnerability"]; ok && len(vulns) > 0 {
		fixes := rg.generateFixes(ctx, data.Session.ID, vulns)
		if len(fixes) > 0 {
			data.Fixes = append(data.Fixes, fixes...)
		}
	}
}

// generateFixes creates AI-powered remediation recommendations linked to
// specific vulnerability findings. Up to 20 vulns are processed; each gets
// a targeted fix with title, description, and optional CVE reference.
func (rg *ReportGenerator) generateFixes(ctx context.Context, sessionID string, vulns []store.Finding) []store.Fix {
	if rg.router == nil {
		return nil
	}

	limit := 20
	if len(vulns) < limit {
		limit = len(vulns)
	}

	// Build a batch prompt listing all vulns.
	var sb strings.Builder
	sb.WriteString("Generate remediation recommendations for these vulnerabilities.\n")
	sb.WriteString("For each, provide: title (short), description (1-3 sentences), and CVE ID if applicable.\n\n")
	for i, v := range vulns[:limit] {
		sev := v.Severity
		if sev == "" {
			sev = "unknown"
		}
		fmt.Fprintf(&sb, "%d. [%s] %s (source: %s, ID: %d)\n", i+1, sev, v.Value, v.SourceTool, v.ID)
	}
	sb.WriteString("\nRespond as a JSON array: [{\"finding_id\": N, \"title\": \"...\", \"description\": \"...\", \"cve\": \"CVE-XXXX-XXXXX or empty\"}]")

	messages := []llm.Message{
		{Role: "system", Content: "You are a senior security consultant generating remediation recommendations. Be specific and actionable."},
		{Role: "user", Content: sb.String()},
	}

	type fixResponse struct {
		FindingID   int64  `json:"finding_id"`
		Title       string `json:"title"`
		Description string `json:"description"`
		CVE         string `json:"cve"`
	}

	fixResponses, err := llm.CompleteStructured[[]fixResponse](ctx, rg.router, "smart", messages)
	if err != nil {
		log.Printf("[report] Fix generation failed: %v", err)
		return nil
	}

	var fixes []store.Fix
	for _, fr := range fixResponses {
		fix := store.Fix{
			SessionID:   sessionID,
			FindingID:   fr.FindingID,
			Title:       fr.Title,
			Description: fr.Description,
			Source:      "ai",
			CVE:         fr.CVE,
		}
		// Persist to DB.
		if id, saveErr := rg.store.SaveFix(sessionID, fr.FindingID, fr.Title, fr.Description, "ai", fr.CVE); saveErr == nil {
			fix.ID = id
		}
		fixes = append(fixes, fix)
	}
	return fixes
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
	case "pentest", "pentest-deep":
		sb.WriteString("# Penetration Test Report\n\n")
	case "bounty":
		sb.WriteString("# Bug Bounty Assessment Report\n\n")
	default:
		sb.WriteString("# Security Reconnaissance Report\n\n")
	}

	// ── Section 1: Session information ──
	sb.WriteString("## Session Information\n\n")
	fmt.Fprintf(&sb, "| Field | Value |\n|-------|-------|\n")
	fmt.Fprintf(&sb, "| Session ID | `%s` |\n", data.Session.ID)
	fmt.Fprintf(&sb, "| Target | %s |\n", data.Session.Target)
	fmt.Fprintf(&sb, "| Mode | %s |\n", data.Session.Mode)
	fmt.Fprintf(&sb, "| Objective | %s |\n", escapeMarkdownTable(data.Session.Objective))
	fmt.Fprintf(&sb, "| Date | %s |\n", data.Session.CreatedAt.Format(time.RFC1123))
	fmt.Fprintf(&sb, "| Status | %s |\n", data.Session.Status)
	fmt.Fprintf(&sb, "| Iterations | %d |\n", data.Session.Iteration)
	sb.WriteString("\n")

	// ── Section 2: Executive Summary ──
	sb.WriteString("## Executive Summary\n\n")

	// 2a: Metrics table.
	rg.renderMetricsTable(&sb, data)

	// 2b: LLM-generated executive text (if available).
	if data.ExecutiveSummary != "" {
		sb.WriteString(data.ExecutiveSummary)
		sb.WriteString("\n\n")
	}

	// 2c: Validated findings table.
	rg.renderValidatedFindingsTable(&sb, data)

	// 2d: Scope reminder.
	rg.renderScopeReminder(&sb, data)

	// ── Section 3: Hierarchical Host Breakdown ──
	rg.renderHierarchicalBreakdown(&sb, data)

	// ── Section 4: Scan Breakdown ──
	rg.renderScanBreakdown(&sb, data)

	// ── Attack Paths (if available) ──
	if len(data.AttackPaths) > 0 {
		rg.renderAttackPaths(&sb, data)
	}

	// ── Recommendations ──
	if len(data.Recommendations) > 0 {
		sb.WriteString("\n## Recommendations\n\n")
		for i, rec := range data.Recommendations {
			fmt.Fprintf(&sb, "%d. %s\n", i+1, rec)
		}
	}

	// ── Remediation Fixes ──
	if len(data.Fixes) > 0 {
		sb.WriteString("\n## Remediation\n\n")
		sb.WriteString("| # | Vulnerability | Fix | CVE | Source |\n")
		sb.WriteString("|---|---|---|---|---|\n")
		for i, fix := range data.Fixes {
			cve := fix.CVE
			if cve == "" {
				cve = "—"
			}
			fmt.Fprintf(&sb, "| %d | %s | **%s** | %s | %s |\n",
				i+1, truncate(fix.Description, 60), fix.Title, cve, fix.Source)
		}
	}

	// ── Exploit Attempts ──
	if len(data.ExploitAttempts) > 0 {
		sb.WriteString("\n## Exploit Attempts\n\n")
		sb.WriteString("| Tool | Payload | Result | Success | Notes |\n")
		sb.WriteString("|---|---|---|---|---|\n")
		for _, ea := range data.ExploitAttempts {
			successStr := "No"
			if ea.Success {
				successStr = "**Yes**"
			}
			payload := truncate(ea.Payload, 40)
			if payload == "" {
				payload = "—"
			}
			notes := truncate(ea.Notes, 40)
			if notes == "" {
				notes = "—"
			}
			fmt.Fprintf(&sb, "| %s | `%s` | %s | %s | %s |\n",
				ea.Tool, payload, ea.Result, successStr, notes)
		}
	}

	// Footer.
	sb.WriteString("\n---\n\n")
	sb.WriteString("*Generated by [Zoidberg](https://github.com/ResistanceIsUseless/zoidberg) autonomous security agent*\n")

	return sb.String()
}

// ── Section 2a: Metrics table ──

func (rg *ReportGenerator) renderMetricsTable(sb *strings.Builder, data *ReportData) {
	// Count apexes.
	apexSet := make(map[string]bool)
	for _, ar := range data.Apexes {
		apexSet[ar.Apex] = true
	}
	// Don't count synthetic groupings as apexes.
	delete(apexSet, "[IP Addresses]")
	delete(apexSet, "[Other]")
	apexCount := len(apexSet)

	// Count subdomains (all hosts minus IPs and apex-bare entries).
	subdomainCount := 0
	for _, hr := range data.Hosts {
		if !isIPLike(hr.Hostname) {
			subdomainCount++
		}
	}

	// Count live hosts (hosts with at least one open port).
	liveHosts := 0
	for _, hr := range data.Hosts {
		if len(hr.Ports) > 0 {
			liveHosts++
		}
	}

	// Count validated vs unvalidated.
	validated, unvalidated := countValidatedFindings(data)

	sb.WriteString("### Metrics\n\n")
	sb.WriteString("| Metric | Count |\n|--------|-------|\n")
	fmt.Fprintf(sb, "| Apex domains | %d |\n", apexCount)
	fmt.Fprintf(sb, "| Subdomains / hosts | %d |\n", subdomainCount)
	fmt.Fprintf(sb, "| Live hosts (with open ports) | %d |\n", liveHosts)
	fmt.Fprintf(sb, "| Validated findings | %d |\n", validated)
	fmt.Fprintf(sb, "| Unvalidated findings | %d |\n", unvalidated)
	fmt.Fprintf(sb, "| Total findings (deduped) | %d |\n", data.TotalFindings)
	sb.WriteString("\n")
}

// countValidatedFindings separates tool-confirmed / high-severity security
// findings from unvalidated (AI-inferred only, low severity).
func countValidatedFindings(data *ReportData) (validated, unvalidated int) {
	securityTypes := map[string]bool{
		"vulnerability": true, "misconfiguration": true, "secret": true,
		"info_disclosure": true, "config_leak": true,
	}
	for _, findings := range data.FindingsByType {
		for _, f := range findings {
			if !securityTypes[f.EntityType] {
				continue
			}
			isConfirmed := !strings.Contains(f.SourceTool, "/")
			isHighSev := f.Severity == "critical" || f.Severity == "high"
			if isConfirmed || isHighSev {
				validated++
			} else {
				unvalidated++
			}
		}
	}
	return
}

// ── Section 2c: Validated findings table ──

func (rg *ReportGenerator) renderValidatedFindingsTable(sb *strings.Builder, data *ReportData) {
	// Build reverse map: finding ID → hostname from the host inventory.
	findingHost := make(map[int64]string)
	for _, hr := range data.Hosts {
		for _, f := range hr.Findings {
			findingHost[f.ID] = hr.Hostname
		}
	}

	// Collect tool-confirmed or high-severity security findings ONLY.
	var validated []store.Finding
	securityTypes := map[string]bool{
		"vulnerability": true, "misconfiguration": true, "secret": true,
		"info_disclosure": true, "config_leak": true,
	}

	for _, findings := range data.FindingsByType {
		for _, f := range findings {
			if !securityTypes[f.EntityType] {
				continue
			}
			isConfirmed := !strings.Contains(f.SourceTool, "/")
			isHighSev := f.Severity == "critical" || f.Severity == "high"
			if isConfirmed || isHighSev {
				validated = append(validated, f)
			}
		}
	}

	if len(validated) == 0 {
		sb.WriteString("### Validated Findings\n\n")
		sb.WriteString("No validated findings this cycle.\n\n")
		return
	}

	sortBySeverity(validated)

	sb.WriteString("### Validated Findings\n\n")
	sb.WriteString("| ID | Severity | Host | Finding | Validated By |\n")
	sb.WriteString("|----|----------|------|---------|--------------|\n")

	for i, f := range validated {
		if i >= 40 {
			fmt.Fprintf(sb, "\n*... and %d more validated findings*\n", len(validated)-40)
			break
		}
		sev := f.Severity
		if sev == "" {
			sev = "-"
		} else {
			sev = strings.ToUpper(sev[:1]) + sev[1:]
		}
		// Look up host from inventory first, then try extraction, then session target.
		host := findingHost[f.ID]
		if host == "" {
			host = extractHostFromFinding(f)
		}
		if host == "" && data.Session != nil {
			host = data.Session.Target
		}
		if host == "" {
			host = "-"
		}
		validatedBy := baseToolName(f.SourceTool)
		fmt.Fprintf(sb, "| F-%d | %s | %s | %s | %s |\n",
			f.ID,
			sev,
			escapeMarkdownTable(truncateValue(host, 40)),
			escapeMarkdownTable(truncateValue(f.Value, 80)),
			validatedBy)
	}
	sb.WriteString("\n")
}

// ── Section 2d: Scope reminder ──

func (rg *ReportGenerator) renderScopeReminder(sb *strings.Builder, data *ReportData) {
	var apexNames []string
	for _, ar := range data.Apexes {
		if ar.Apex == "[IP Addresses]" || ar.Apex == "[Other]" {
			continue
		}
		// Filter out junk apex names (CSS files, JS bundles, JSON blobs, etc.).
		if !looksLikeFQDN(ar.Apex) {
			continue
		}
		apexNames = append(apexNames, ar.Apex)
	}
	if len(apexNames) == 0 {
		// Fall back to session target.
		apexNames = []string{data.Session.Target}
	}
	fmt.Fprintf(sb, "**Scope:** %s\n\n", strings.Join(apexNames, ", "))
}

// ── Section 3: Hierarchical Host Breakdown ──

func (rg *ReportGenerator) renderHierarchicalBreakdown(sb *strings.Builder, data *ReportData) {
	if len(data.Apexes) == 0 {
		return
	}

	sb.WriteString("## Hierarchical Host Breakdown\n\n")

	for _, apex := range data.Apexes {
		// Filter: only subdomains with validated findings or new exposure.
		var relevant []*HostReport
		for _, hr := range apex.Subdomains {
			if hr.Validated || hr.NewExposure {
				relevant = append(relevant, hr)
			}
		}
		if len(relevant) == 0 {
			continue
		}

		// Apex heading (H3).
		fmt.Fprintf(sb, "### %s\n\n", apex.Apex)

		for _, hr := range relevant {
			// Subdomain heading (H4).
			fmt.Fprintf(sb, "#### %s\n\n", hr.Hostname)

			// Host metadata block.
			rg.renderHostMetadata(sb, hr, data)

			// Validated findings subsection.
			rg.renderHostFindings(sb, hr)

			// Verification / re-test commands.
			rg.renderVerificationCommands(sb, hr)

			// Pull detailed data from DB.
			rg.renderHostDBQueries(sb, hr, data)
		}
	}
}

// renderHostMetadata writes the metadata block for a single host.
func (rg *ReportGenerator) renderHostMetadata(sb *strings.Builder, hr *HostReport, data *ReportData) {
	// IP addresses.
	if len(hr.IPs) > 0 {
		fmt.Fprintf(sb, "**IP:** %s\n", strings.Join(hr.IPs, ", "))
	}

	// ASN.
	if hr.ASN != "" {
		fmt.Fprintf(sb, "**ASN:** %s\n", hr.ASN)
	}

	// Ports table.
	if len(hr.Ports) > 0 {
		sb.WriteString("\n| Port | Service | Product | TLS |\n")
		sb.WriteString("|------|---------|---------|-----|\n")
		for _, p := range hr.Ports {
			port := p.Port
			if port == "" {
				port = "-"
			}
			svc := p.Service
			if svc == "" {
				svc = "-"
			}
			product := p.Product
			if p.Version != "" {
				product += " " + p.Version
			}
			if product == "" {
				product = "-"
			}
			tls := "-"
			if p.TLS {
				tls = "Yes"
			}
			fmt.Fprintf(sb, "| %s | %s | %s | %s |\n",
				escapeMarkdownTable(port), svc,
				escapeMarkdownTable(strings.TrimSpace(product)), tls)
		}
		sb.WriteString("\n")
	}

	// Technologies.
	if len(hr.Technologies) > 0 {
		seen := make(map[string]bool)
		var techs []string
		for _, t := range hr.Technologies {
			key := strings.ToLower(t)
			if !seen[key] {
				seen[key] = true
				techs = append(techs, t)
			}
		}
		fmt.Fprintf(sb, "**Tech:** %s\n", strings.Join(techs, ", "))
	}

	// First seen.
	if !hr.FirstSeen.IsZero() {
		fmt.Fprintf(sb, "**First seen:** %s\n", hr.FirstSeen.Format("2006-01-02 15:04"))
	}

	// Finding IDs attached to this host.
	if len(hr.Findings) > 0 {
		var ids []string
		for _, f := range hr.Findings {
			ids = append(ids, fmt.Sprintf("F-%d", f.ID))
		}
		fmt.Fprintf(sb, "**Findings:** %s\n", strings.Join(ids, ", "))
	}

	sb.WriteString("\n")
}

// renderHostFindings writes the validated findings detail for a host.
func (rg *ReportGenerator) renderHostFindings(sb *strings.Builder, hr *HostReport) {
	if len(hr.Findings) == 0 {
		return
	}

	// Separate validated from unvalidated.
	var validated, other []store.Finding
	for _, f := range hr.Findings {
		isConfirmed := !strings.Contains(f.SourceTool, "/")
		isHighSev := f.Severity == "critical" || f.Severity == "high"
		if isConfirmed || isHighSev {
			validated = append(validated, f)
		} else {
			other = append(other, f)
		}
	}

	if len(validated) > 0 {
		sb.WriteString("**Validated Findings**\n\n")
		for _, f := range validated {
			sev := f.Severity
			if sev == "" {
				sev = "info"
			}
			fmt.Fprintf(sb, "- **F-%d** [%s] %s\n", f.ID, strings.ToUpper(sev), truncateValue(f.Value, 120))
			fmt.Fprintf(sb, "  - *Source:* %s | *Validation:* %s\n", baseToolName(f.SourceTool), validationLabel(f))

			// OWASP mapping.
			owasp := mapToOWASP(f)
			if owasp != "-" {
				fmt.Fprintf(sb, "  - *OWASP:* %s\n", owasp)
			}

			// Evidence from metadata.
			if f.Metadata != "" && len(f.Metadata) > 2 {
				var meta map[string]interface{}
				if json.Unmarshal([]byte(f.Metadata), &meta) == nil {
					if ev, ok := meta["evidence"].(string); ok && ev != "" {
						fmt.Fprintf(sb, "  - *Evidence:* %s\n", truncateValue(ev, 200))
					}
					if ctx, ok := meta["context"].(string); ok && ctx != "" {
						fmt.Fprintf(sb, "  - *Context:* %s\n", truncateValue(ctx, 200))
					}
				}
			}
		}
		sb.WriteString("\n")
	}

	if len(other) > 0 {
		sb.WriteString("**Other Findings**\n\n")
		display := other
		if len(display) > 15 {
			display = display[:15]
		}
		for _, f := range display {
			sev := f.Severity
			if sev == "" {
				sev = "info"
			}
			fmt.Fprintf(sb, "- F-%d [%s] %s — *%s, %s*\n",
				f.ID, sev, truncateValue(f.Value, 100),
				baseToolName(f.SourceTool), validationLabel(f))
		}
		if len(other) > 15 {
			fmt.Fprintf(sb, "- *... and %d more*\n", len(other)-15)
		}
		sb.WriteString("\n")
	}
}

// renderVerificationCommands generates real, runnable shell commands for a host.
func (rg *ReportGenerator) renderVerificationCommands(sb *strings.Builder, hr *HostReport) {
	if len(hr.Findings) == 0 && len(hr.Ports) == 0 {
		return
	}

	sb.WriteString("**Validation / Re-test Commands**\n\n")
	sb.WriteString("```bash\n")

	host := hr.Hostname

	// Port scan re-verification.
	if len(hr.Ports) > 0 {
		portSet := make(map[string]bool)
		for _, p := range hr.Ports {
			port := p.Port
			// Strip protocol/IP suffix: "2379/tcp" → "2379"
			if idx := strings.Index(port, "/"); idx >= 0 {
				port = port[:idx]
			}
			// Strip annotations: "2379 (filtered)" → "2379"
			if idx := strings.Index(port, " "); idx >= 0 {
				port = port[:idx]
			}
			if port != "" && port != "-" {
				portSet[port] = true
			}
		}
		var portNums []string
		for p := range portSet {
			portNums = append(portNums, p)
		}
		sort.Strings(portNums)
		if len(portNums) > 0 {
			fmt.Fprintf(sb, "# Port scan re-verification\nnmap -Pn -sV -p %s %s\n\n", strings.Join(portNums, ","), host)
		}
	}

	// HTTP probing.
	hasHTTP := false
	for _, p := range hr.Ports {
		if p.Service == "http" || p.Service == "https" ||
			strings.Contains(p.Port, "80") || strings.Contains(p.Port, "443") {
			hasHTTP = true
			break
		}
	}
	if hasHTTP || len(hr.URLs) > 0 {
		fmt.Fprintf(sb, "# HTTP probe\nhttpx -u %s -silent -status-code -title -tech-detect -follow-redirects\n\n", host)
		fmt.Fprintf(sb, "# Curl check\ncurl -v -L --max-time 30 https://%s\n\n", host)
	}

	// Nuclei for vulns/misconfigs.
	hasVulns := false
	for _, f := range hr.Findings {
		if f.EntityType == "vulnerability" || f.EntityType == "misconfiguration" {
			hasVulns = true
			break
		}
	}
	if hasVulns {
		fmt.Fprintf(sb, "# Vulnerability re-scan\nnuclei -u %s -severity critical,high,medium\n\n", host)
	}

	// TLS checks.
	hasTLS := false
	for _, p := range hr.Ports {
		if p.TLS || p.Service == "https" || strings.Contains(p.Port, "443") {
			hasTLS = true
			break
		}
	}
	if hasTLS {
		fmt.Fprintf(sb, "# TLS verification\nopenssl s_client -connect %s:443 -servername %s </dev/null 2>/dev/null | openssl x509 -noout -dates -subject -issuer\n\n", host, host)
	}

	// DNS verification.
	if !isIPLike(host) {
		fmt.Fprintf(sb, "# DNS resolution\ndnsx -d %s -silent -a -aaaa -cname -resp\n", host)
	}

	// Secret scanning.
	hasSecrets := false
	for _, f := range hr.Findings {
		if f.EntityType == "secret" || f.EntityType == "config_leak" {
			hasSecrets = true
			break
		}
	}
	if hasSecrets && hasHTTP {
		fmt.Fprintf(sb, "\n# Secret / config leak scanning\ntrufflehog url https://%s --only-verified\n", host)
	}

	// Crawling for endpoints.
	if hasHTTP && len(hr.URLs) > 0 {
		fmt.Fprintf(sb, "\n# Crawl for endpoints\nkatana -u https://%s -d 3 -jc -silent\n", host)
	}

	sb.WriteString("```\n\n")
}

// renderHostDBQueries writes SQL queries parameterized to a specific host.
func (rg *ReportGenerator) renderHostDBQueries(sb *strings.Builder, hr *HostReport, data *ReportData) {
	sb.WriteString("**Pull detailed data from DB**\n\n")
	sb.WriteString("```sql\n")

	host := hr.Hostname
	sid := data.Session.ID

	fmt.Fprintf(sb, "-- All findings for %s\n", host)
	fmt.Fprintf(sb, "SELECT id, entity_type, value, severity, source_tool, confidence\n")
	fmt.Fprintf(sb, "FROM findings WHERE session_id = '%s'\n", sid)
	fmt.Fprintf(sb, "  AND (value LIKE '%%%s%%' OR metadata LIKE '%%%s%%')\n", host, host)
	fmt.Fprintf(sb, "ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END;\n\n")

	fmt.Fprintf(sb, "-- Recon tree nodes under %s\n", host)
	fmt.Fprintf(sb, "SELECT n.id, n.node_type, n.value, n.source_tool, n.metadata\n")
	fmt.Fprintf(sb, "FROM recon_nodes n WHERE n.session_id = '%s'\n", sid)
	fmt.Fprintf(sb, "  AND (n.value = '%s' OR n.parent_id IN (\n", host)
	fmt.Fprintf(sb, "    SELECT id FROM recon_nodes WHERE session_id = '%s' AND value = '%s'));\n\n", sid, host)

	fmt.Fprintf(sb, "-- Raw tool output that touched %s\n", host)
	fmt.Fprintf(sb, "SELECT t.tool, t.command, t.exit_code, t.duration_ms\n")
	fmt.Fprintf(sb, "FROM tool_runs t WHERE t.session_id = '%s'\n", sid)
	fmt.Fprintf(sb, "  AND t.command LIKE '%%%s%%';\n", host)

	sb.WriteString("```\n\n")
}

// ── Section 4: Scan Breakdown ──

// knownToolPhases maps tool names to their typical assessment phase.
var knownToolPhases = map[string]string{
	"subfinder":   "Recon",
	"subscope":    "Recon",
	"dnsx":        "Recon",
	"naabu":       "Discovery",
	"nmap":        "Discovery",
	"httpx":       "Discovery",
	"katana":      "Crawling",
	"waybackurls": "Crawling",
	"ffuf":        "Crawling",
	"jsrecon":     "Crawling",
	"webscope":    "Crawling",
	"nuclei":      "Vuln Scan",
	"curl":        "Probing",
	"trufflehog":  "Secret Scan",
	"semgrep":     "Code Analysis",
	"pip-audit":   "Code Analysis",
	"reposentry":  "Code Analysis",
}

// knownToolTables maps tool names to the DB table(s) they populate.
var knownToolTables = map[string]string{
	"subfinder":   "findings (subdomain), recon_nodes",
	"subscope":    "findings (subdomain, ip), recon_nodes",
	"dnsx":        "findings (ip, domain), recon_nodes",
	"naabu":       "findings (port), recon_nodes",
	"nmap":        "findings (port, service), recon_nodes",
	"httpx":       "findings (technology, endpoint), recon_nodes",
	"katana":      "findings (endpoint, url)",
	"waybackurls": "findings (endpoint)",
	"ffuf":        "findings (endpoint)",
	"jsrecon":     "findings (endpoint, secret)",
	"webscope":    "findings (endpoint, technology)",
	"nuclei":      "findings (vulnerability, misconfiguration)",
	"curl":        "findings (misconfiguration, info_disclosure)",
	"trufflehog":  "findings (secret)",
	"semgrep":     "findings (vulnerability, source_file)",
	"pip-audit":   "findings (dependency, vulnerability)",
	"reposentry":  "findings (secret, config_leak)",
}

// allKnownTools is the full set of tools available to zoidberg.
var allKnownTools = []string{
	"subfinder", "subscope", "dnsx", "naabu", "nmap", "httpx",
	"katana", "waybackurls", "ffuf", "jsrecon", "webscope",
	"nuclei", "curl", "trufflehog", "semgrep", "pip-audit", "reposentry",
}

func (rg *ReportGenerator) renderScanBreakdown(sb *strings.Builder, data *ReportData) {
	sb.WriteString("\n## Scan Breakdown\n\n")

	// Summary metrics.
	var totalDuration int64
	successfulRuns := 0
	for _, run := range data.ToolRuns {
		totalDuration += run.DurationMs
		if run.ExitCode == 0 {
			successfulRuns++
		}
	}

	fmt.Fprintf(sb, "- **Total Duration**: %s\n", formatDuration(totalDuration))
	fmt.Fprintf(sb, "- **Tools Run**: %d (%d successful, %d failed)\n",
		len(data.ToolRuns), successfulRuns, len(data.ToolRuns)-successfulRuns)
	fmt.Fprintf(sb, "- **Iterations**: %d\n", data.Session.Iteration)
	if data.Session.TotalCost > 0 {
		fmt.Fprintf(sb, "- **LLM Cost**: $%.4f (%d tokens)\n",
			data.Session.TotalCost, data.Session.TotalTokens)
	}
	sb.WriteString("\n")

	// Tool execution table.
	sb.WriteString("| Phase | Tool | Target Scope | Invocation | Dest Table |\n")
	sb.WriteString("|-------|------|-------------|------------|------------|\n")

	for _, run := range data.ToolRuns {
		toolName := run.Tool
		phase := knownToolPhases[toolName]
		if phase == "" {
			phase = "Other"
		}

		// Extract target scope from command (abbreviated).
		scope := extractTargetScope(run.Command)

		// Abbreviated invocation.
		cmd := run.Command
		if len(cmd) > 70 {
			cmd = cmd[:67] + "..."
		}

		dest := knownToolTables[toolName]
		if dest == "" {
			dest = "findings"
		}

		exitMark := ""
		if run.ExitCode != 0 {
			exitMark = fmt.Sprintf(" (exit %d)", run.ExitCode)
		}

		fmt.Fprintf(sb, "| %s | %s%s | %s | `%s` | %s |\n",
			phase,
			toolName, exitMark,
			escapeMarkdownTable(scope),
			escapeMarkdownTable(cmd),
			escapeMarkdownTable(dest))
	}

	// Tools NOT run this cycle.
	ranTools := make(map[string]bool)
	for _, run := range data.ToolRuns {
		ranTools[run.Tool] = true
	}
	var notRun []string
	for _, tool := range allKnownTools {
		if !ranTools[tool] {
			notRun = append(notRun, tool)
		}
	}
	if len(notRun) > 0 {
		fmt.Fprintf(sb, "\n**Tools NOT run this cycle:** %s — consider running these for broader coverage.\n", strings.Join(notRun, ", "))
	}
	sb.WriteString("\n")
}

// extractTargetScope pulls the target host/domain from a tool invocation command.
func extractTargetScope(cmd string) string {
	// Look for common patterns: -d <domain>, -host <host>, -u <url>, -target <target>
	for _, flag := range []string{"-d ", "-host ", "-u ", "-target ", "--target "} {
		if idx := strings.Index(cmd, flag); idx >= 0 {
			rest := cmd[idx+len(flag):]
			// Take until next space or end.
			if end := strings.IndexByte(rest, ' '); end >= 0 {
				rest = rest[:end]
			}
			if len(rest) > 50 {
				rest = rest[:47] + "..."
			}
			return rest
		}
	}
	// For split commands, extract a compact summary.
	if idx := strings.Index(cmd, "[split:"); idx >= 0 {
		end := strings.Index(cmd[idx:], "]")
		if end >= 0 {
			content := cmd[idx : idx+end+1]
			// Parse shard count for compact display, e.g. "[split: 20 shards from ...]" → "[20 shards]"
			if parts := strings.Fields(content); len(parts) >= 3 {
				for i, p := range parts {
					if p == "shards" || p == "targets" {
						return fmt.Sprintf("[%s %s]", parts[i-1], p)
					}
				}
			}
			if len(content) > 30 {
				content = content[:27] + "...]"
			}
			return content
		}
	}
	// Last resort: just the first few words.
	parts := strings.Fields(cmd)
	if len(parts) > 1 {
		scope := strings.Join(parts[1:], " ")
		if len(scope) > 50 {
			scope = scope[:47] + "..."
		}
		return scope
	}
	return "-"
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

	// Try mode-specific override first.
	if rg.sessionMode != "" {
		modePath := filepath.Join(rg.promptsDir, rg.sessionMode, filename)
		if data, err := os.ReadFile(modePath); err == nil {
			if content := strings.TrimSpace(string(data)); content != "" {
				return content
			}
		}
	}

	// Fall back to base prompt.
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

// ── JSON rendering ────────────────────────────────────────────────────────

// jsonReport is the top-level JSON export structure. It maps closely to
// ReportData but uses json-friendly field names and omits internal state.
type jsonReport struct {
	Session          jsonSession              `json:"session"`
	Summary          jsonSummary              `json:"summary"`
	SeverityCounts   map[string]int           `json:"severity_counts"`
	ExecutiveSummary string                   `json:"executive_summary,omitempty"`
	AttackPaths      []AttackPath             `json:"attack_paths,omitempty"`
	Recommendations  []string                 `json:"recommendations,omitempty"`
	Apexes           []jsonApex               `json:"apexes"`
	Unattributed     []jsonFinding            `json:"unattributed_findings,omitempty"`
	ToolRuns         []jsonToolRun            `json:"tool_runs"`
	ScanBreakdown    jsonScanBreakdown        `json:"scan_breakdown"`
	FindingsByType   map[string][]jsonFinding `json:"findings_by_type"`
}

type jsonSession struct {
	ID        string `json:"id"`
	Target    string `json:"target"`
	Mode      string `json:"mode"`
	Objective string `json:"objective,omitempty"`
	Status    string `json:"status"`
	Iteration int    `json:"iteration"`
	StartedAt string `json:"started_at"`
}

type jsonSummary struct {
	TotalFindings    int `json:"total_findings"`
	TotalHosts       int `json:"total_hosts"`
	TotalApexDomains int `json:"total_apex_domains"`
	TotalToolRuns    int `json:"total_tool_runs"`
}

type jsonApex struct {
	Domain string     `json:"domain"`
	Hosts  []jsonHost `json:"hosts"`
}

type jsonHost struct {
	Hostname     string        `json:"hostname"`
	Aliases      []string      `json:"aliases,omitempty"`
	IPs          []string      `json:"ips,omitempty"`
	ASN          string        `json:"asn,omitempty"`
	Ports        []jsonPort    `json:"ports,omitempty"`
	Technologies []string      `json:"technologies,omitempty"`
	URLs         []string      `json:"urls,omitempty"`
	DNSRecords   []DNSRecord   `json:"dns_records,omitempty"`
	URLPaths     []URLPath     `json:"url_paths,omitempty"`
	Hosting      string        `json:"hosting,omitempty"`
	Tags         []string      `json:"tags,omitempty"`
	Findings     []jsonFinding `json:"findings,omitempty"`
	FirstSeen    string        `json:"first_seen,omitempty"`
	LastSeen     string        `json:"last_seen,omitempty"`
}

type jsonPort struct {
	Port      string `json:"port"`
	Service   string `json:"service,omitempty"`
	Product   string `json:"product,omitempty"`
	Version   string `json:"version,omitempty"`
	TLS       bool   `json:"tls,omitempty"`
	State     string `json:"state,omitempty"`
	ExtraInfo string `json:"extra_info,omitempty"`
}

type jsonFinding struct {
	ID         int64  `json:"id"`
	EntityType string `json:"entity_type"`
	Value      string `json:"value"`
	SourceTool string `json:"source_tool"`
	Confidence string `json:"confidence,omitempty"`
	Severity   string `json:"severity,omitempty"`
	CreatedAt  string `json:"created_at"`
}

type jsonToolRun struct {
	Tool          string `json:"tool"`
	Command       string `json:"command"`
	ExitCode      int    `json:"exit_code"`
	DurationMs    int64  `json:"duration_ms"`
	FindingsCount int    `json:"findings_count"`
	CreatedAt     string `json:"created_at"`
}

type jsonScanBreakdown struct {
	TotalDuration  string   `json:"total_duration"`
	SuccessfulRuns int      `json:"successful_runs"`
	FailedRuns     int      `json:"failed_runs"`
	Iterations     int      `json:"iterations"`
	LLMCost        float64  `json:"llm_cost,omitempty"`
	LLMTokens      int      `json:"llm_tokens,omitempty"`
	ToolsNotRun    []string `json:"tools_not_run,omitempty"`
}

func (rg *ReportGenerator) renderJSON(data *ReportData) (string, error) {
	report := jsonReport{
		Session: jsonSession{
			ID:        data.Session.ID,
			Target:    data.Session.Target,
			Mode:      data.Session.Mode,
			Objective: data.Session.Objective,
			Status:    data.Session.Status,
			Iteration: data.Session.Iteration,
			StartedAt: data.Session.CreatedAt.Format(time.RFC3339),
		},
		Summary: jsonSummary{
			TotalFindings:    data.TotalFindings,
			TotalHosts:       countHosts(data),
			TotalApexDomains: len(data.Apexes),
			TotalToolRuns:    len(data.ToolRuns),
		},
		SeverityCounts:   data.SeverityCounts,
		ExecutiveSummary: data.ExecutiveSummary,
		AttackPaths:      data.AttackPaths,
		Recommendations:  data.Recommendations,
	}

	// Apexes -> hosts.
	for _, apex := range data.Apexes {
		ja := jsonApex{Domain: apex.Apex}
		for _, h := range apex.Subdomains {
			ja.Hosts = append(ja.Hosts, convertHost(h))
		}
		report.Apexes = append(report.Apexes, ja)
	}

	// Unattributed findings.
	for _, f := range data.Unattributed {
		report.Unattributed = append(report.Unattributed, convertFinding(f))
	}

	// Tool runs.
	for _, r := range data.ToolRuns {
		report.ToolRuns = append(report.ToolRuns, jsonToolRun{
			Tool:          r.Tool,
			Command:       r.Command,
			ExitCode:      r.ExitCode,
			DurationMs:    r.DurationMs,
			FindingsCount: r.FindingsCount,
			CreatedAt:     r.CreatedAt.Format(time.RFC3339),
		})
	}

	// Scan breakdown.
	var totalDuration int64
	successfulRuns := 0
	for _, run := range data.ToolRuns {
		totalDuration += run.DurationMs
		if run.ExitCode == 0 {
			successfulRuns++
		}
	}
	ranTools := make(map[string]bool)
	for _, run := range data.ToolRuns {
		ranTools[run.Tool] = true
	}
	var notRun []string
	for _, tool := range allKnownTools {
		if !ranTools[tool] {
			notRun = append(notRun, tool)
		}
	}
	report.ScanBreakdown = jsonScanBreakdown{
		TotalDuration:  formatDuration(totalDuration),
		SuccessfulRuns: successfulRuns,
		FailedRuns:     len(data.ToolRuns) - successfulRuns,
		Iterations:     data.Session.Iteration,
		LLMCost:        data.Session.TotalCost,
		LLMTokens:      data.Session.TotalTokens,
		ToolsNotRun:    notRun,
	}

	// Findings by type.
	report.FindingsByType = make(map[string][]jsonFinding)
	for typ, findings := range data.FindingsByType {
		for _, f := range findings {
			report.FindingsByType[typ] = append(report.FindingsByType[typ], convertFinding(f))
		}
	}

	out, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func countHosts(data *ReportData) int {
	n := 0
	for _, apex := range data.Apexes {
		n += len(apex.Subdomains)
	}
	return n
}

func convertHost(h *HostReport) jsonHost {
	jh := jsonHost{
		Hostname:     h.Hostname,
		Aliases:      h.Aliases,
		IPs:          h.IPs,
		ASN:          h.ASN,
		Technologies: h.Technologies,
		URLs:         h.URLs,
		DNSRecords:   h.DNSRecords,
		URLPaths:     h.URLPaths,
		Hosting:      h.Hosting,
		Tags:         h.Tags,
	}
	if !h.FirstSeen.IsZero() {
		jh.FirstSeen = h.FirstSeen.Format(time.RFC3339)
	}
	if !h.LastSeen.IsZero() {
		jh.LastSeen = h.LastSeen.Format(time.RFC3339)
	}
	for _, p := range h.Ports {
		jh.Ports = append(jh.Ports, jsonPort{
			Port:      p.Port,
			Service:   p.Service,
			Product:   p.Product,
			Version:   p.Version,
			TLS:       p.TLS,
			State:     p.State,
			ExtraInfo: p.ExtraInfo,
		})
	}
	for _, f := range h.Findings {
		jh.Findings = append(jh.Findings, convertFinding(f))
	}
	return jh
}

func convertFinding(f store.Finding) jsonFinding {
	return jsonFinding{
		ID:         f.ID,
		EntityType: f.EntityType,
		Value:      f.Value,
		SourceTool: f.SourceTool,
		Confidence: f.Confidence,
		Severity:   f.Severity,
		CreatedAt:  f.CreatedAt.Format(time.RFC3339),
	}
}

// ── HTML rendering ────────────────────────────────────────────────────────

func (rg *ReportGenerator) renderHTML(data *ReportData, opts ReportOptions) string {
	// Render markdown first, then wrap in a self-contained HTML document
	// with basic styling. This avoids duplicating all the section rendering
	// logic and produces a reasonable output that can be opened in a browser.
	md := rg.renderMarkdown(data, opts)

	var sb strings.Builder
	sb.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Zoidberg Security Report</title>
<style>
  :root { --bg: #0d1117; --fg: #c9d1d9; --accent: #58a6ff; --border: #30363d; --code-bg: #161b22; --table-hover: #161b22; --sev-critical: #f85149; --sev-high: #f0883e; --sev-medium: #d29922; --sev-low: #3fb950; --sev-info: #58a6ff; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; line-height: 1.6; max-width: 1100px; margin: 0 auto; padding: 2rem; background: var(--bg); color: var(--fg); }
  h1 { border-bottom: 2px solid var(--accent); padding-bottom: 0.5rem; color: #f0f6fc; }
  h2 { border-bottom: 1px solid var(--border); padding-bottom: 0.3rem; margin-top: 2rem; color: #f0f6fc; }
  h3, h4 { color: #f0f6fc; }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
  table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
  th, td { border: 1px solid var(--border); padding: 0.5rem 0.75rem; text-align: left; }
  th { background: var(--code-bg); font-weight: 600; color: #f0f6fc; }
  tr:hover { background: var(--table-hover); }
  code { background: var(--code-bg); padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 0.9em; }
  pre { background: var(--code-bg); padding: 1rem; border-radius: 6px; overflow-x: auto; border: 1px solid var(--border); }
  pre code { padding: 0; background: none; }
  blockquote { border-left: 3px solid var(--accent); padding-left: 1rem; margin-left: 0; color: #8b949e; }
  .severity-critical { color: var(--sev-critical); font-weight: bold; }
  .severity-high { color: var(--sev-high); font-weight: bold; }
  .severity-medium { color: var(--sev-medium); }
  .severity-low { color: var(--sev-low); }
  .severity-info { color: var(--sev-info); }
  strong { color: #f0f6fc; }
  hr { border: none; border-top: 1px solid var(--border); margin: 2rem 0; }
  ul, ol { padding-left: 1.5rem; }
  li { margin: 0.25rem 0; }
</style>
</head>
<body>
<div class="markdown-body">
`)

	// Convert markdown to basic HTML.
	sb.WriteString(markdownToHTML(md))

	sb.WriteString(`
</div>
</body>
</html>`)

	return sb.String()
}

// markdownToHTML performs a lightweight markdown-to-HTML conversion. It handles
// the subset of markdown emitted by the report renderer: headings, tables,
// code blocks, lists, bold, inline code, and horizontal rules.
func markdownToHTML(md string) string {
	var sb strings.Builder
	lines := strings.Split(md, "\n")
	inCodeBlock := false
	inTable := false
	inList := false
	listOrdered := false

	for i := 0; i < len(lines); i++ {
		line := lines[i]

		// Code blocks.
		if strings.HasPrefix(line, "```") {
			if inCodeBlock {
				sb.WriteString("</code></pre>\n")
				inCodeBlock = false
			} else {
				lang := strings.TrimPrefix(line, "```")
				lang = strings.TrimSpace(lang)
				if lang != "" {
					sb.WriteString(fmt.Sprintf("<pre><code class=\"language-%s\">", htmlEsc(lang)))
				} else {
					sb.WriteString("<pre><code>")
				}
				inCodeBlock = true
			}
			continue
		}
		if inCodeBlock {
			sb.WriteString(htmlEsc(line))
			sb.WriteString("\n")
			continue
		}

		// Close table if we're in one and hit a non-table line.
		if inTable && !strings.HasPrefix(strings.TrimSpace(line), "|") {
			sb.WriteString("</tbody></table>\n")
			inTable = false
		}

		// Close list if we're in one and hit a non-list line.
		trimmed := strings.TrimSpace(line)
		isBullet := strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ")
		isOrdered := len(trimmed) > 2 && trimmed[0] >= '0' && trimmed[0] <= '9' && strings.Contains(trimmed[:minInt(4, len(trimmed))], ". ")
		if inList && !isBullet && !isOrdered && trimmed != "" {
			if listOrdered {
				sb.WriteString("</ol>\n")
			} else {
				sb.WriteString("</ul>\n")
			}
			inList = false
		}

		// Empty line.
		if trimmed == "" {
			if inList {
				continue
			}
			sb.WriteString("<br>\n")
			continue
		}

		// Headings (check longer prefixes first).
		if strings.HasPrefix(line, "#### ") {
			sb.WriteString("<h4>" + inlineMarkdown(strings.TrimPrefix(line, "#### ")) + "</h4>\n")
			continue
		}
		if strings.HasPrefix(line, "### ") {
			sb.WriteString("<h3>" + inlineMarkdown(strings.TrimPrefix(line, "### ")) + "</h3>\n")
			continue
		}
		if strings.HasPrefix(line, "## ") {
			sb.WriteString("<h2>" + inlineMarkdown(strings.TrimPrefix(line, "## ")) + "</h2>\n")
			continue
		}
		if strings.HasPrefix(line, "# ") {
			sb.WriteString("<h1>" + inlineMarkdown(strings.TrimPrefix(line, "# ")) + "</h1>\n")
			continue
		}

		// Horizontal rule.
		if trimmed == "---" || trimmed == "***" || trimmed == "___" {
			sb.WriteString("<hr>\n")
			continue
		}

		// Tables.
		if strings.HasPrefix(trimmed, "|") {
			if !inTable {
				sb.WriteString("<table><thead><tr>")
				cells := splitTableRow(line)
				for _, cell := range cells {
					sb.WriteString("<th>" + inlineMarkdown(strings.TrimSpace(cell)) + "</th>")
				}
				sb.WriteString("</tr></thead>\n")
				if i+1 < len(lines) && strings.Contains(lines[i+1], "---") {
					i++
				}
				sb.WriteString("<tbody>\n")
				inTable = true
			} else {
				sb.WriteString("<tr>")
				cells := splitTableRow(line)
				for _, cell := range cells {
					sb.WriteString("<td>" + inlineMarkdown(strings.TrimSpace(cell)) + "</td>")
				}
				sb.WriteString("</tr>\n")
			}
			continue
		}

		// Unordered list.
		if isBullet {
			if !inList {
				sb.WriteString("<ul>\n")
				inList = true
				listOrdered = false
			}
			content := strings.TrimPrefix(trimmed, "- ")
			content = strings.TrimPrefix(content, "* ")
			sb.WriteString("<li>" + inlineMarkdown(content) + "</li>\n")
			continue
		}

		// Ordered list.
		if isOrdered {
			if !inList {
				sb.WriteString("<ol>\n")
				inList = true
				listOrdered = true
			}
			dotIdx := strings.Index(trimmed, ". ")
			if dotIdx >= 0 {
				content := trimmed[dotIdx+2:]
				sb.WriteString("<li>" + inlineMarkdown(content) + "</li>\n")
			}
			continue
		}

		// Paragraph.
		sb.WriteString("<p>" + inlineMarkdown(line) + "</p>\n")
	}

	// Close any open constructs.
	if inCodeBlock {
		sb.WriteString("</code></pre>\n")
	}
	if inTable {
		sb.WriteString("</tbody></table>\n")
	}
	if inList {
		if listOrdered {
			sb.WriteString("</ol>\n")
		} else {
			sb.WriteString("</ul>\n")
		}
	}

	return sb.String()
}

// inlineMarkdown converts inline markdown (bold, code) to HTML.
func inlineMarkdown(s string) string {
	s = htmlEsc(s)

	// Inline code: `code`.
	for {
		start := strings.Index(s, "`")
		if start < 0 {
			break
		}
		end := strings.Index(s[start+1:], "`")
		if end < 0 {
			break
		}
		end += start + 1
		code := s[start+1 : end]
		s = s[:start] + "<code>" + code + "</code>" + s[end+1:]
	}

	// Bold: **text**.
	for {
		start := strings.Index(s, "**")
		if start < 0 {
			break
		}
		end := strings.Index(s[start+2:], "**")
		if end < 0 {
			break
		}
		end += start + 2
		bold := s[start+2 : end]
		s = s[:start] + "<strong>" + bold + "</strong>" + s[end+2:]
	}

	return s
}

// splitTableRow splits a markdown table row by pipes.
func splitTableRow(line string) []string {
	line = strings.TrimSpace(line)
	line = strings.Trim(line, "|")
	return strings.Split(line, "|")
}

// htmlEsc escapes HTML special characters.
func htmlEsc(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}

// minInt returns the smaller of two ints.
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// sortedKeys returns the sorted keys of a map[string][]store.Finding.
// htmlToPDF converts an HTML file to PDF using an available system tool.
// Tries wkhtmltopdf first, then headless Chrome/Chromium.
func htmlToPDF(htmlPath, pdfPath string) error {
	// Try wkhtmltopdf first — purpose-built for this.
	if path, err := exec.LookPath("wkhtmltopdf"); err == nil {
		cmd := exec.Command(path,
			"--enable-local-file-access",
			"--no-stop-slow-scripts",
			"--page-size", "A4",
			"--margin-top", "15mm",
			"--margin-bottom", "15mm",
			htmlPath, pdfPath,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("wkhtmltopdf: %w\n%s", err, out)
		}
		return nil
	}

	// Try headless Chrome/Chromium.
	for _, browser := range []string{"chromium", "google-chrome", "chromium-browser",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"} {
		if path, err := exec.LookPath(browser); err == nil {
			absHTML, _ := filepath.Abs(htmlPath)
			cmd := exec.Command(path,
				"--headless", "--disable-gpu", "--no-sandbox",
				"--print-to-pdf="+pdfPath,
				"file://"+absHTML,
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				log.Printf("[report] %s PDF conversion failed: %v\n%s", browser, err, out)
				continue
			}
			return nil
		}
	}

	return fmt.Errorf("no PDF converter found — install wkhtmltopdf or Google Chrome")
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
