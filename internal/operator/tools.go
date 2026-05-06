// Package operator implements a conversational AI operator that orchestrates
// security scanning, chain execution, and data querying through natural language.
package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/resistanceisuseless/autotron"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/fleet"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/skills"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ServiceHealth holds health info for an upstream service.
type ServiceHealth struct {
	Name      string `json:"name"`
	Healthy   bool   `json:"healthy"`
	LatencyMs int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// HealthChecker provides upstream service health information.
type HealthChecker interface {
	StatusAll() map[string]ServiceHealth
}

// ToolDefs returns the operator tool definitions for the LLM.
func ToolDefs() []llm.ToolDef {
	return []llm.ToolDef{
		// ── Direct tool execution ──
		{
			Type: "function",
			Function: llm.FunctionDef{
				Name:        "list_tools",
				Description: "List all available security tools with their descriptions, what they produce, and available presets. Use this to discover what tools can be run directly.",
				Parameters: llm.Schema{
					Type:       "object",
					Properties: map[string]llm.Schema{},
				},
			},
		},
		{
			Type: "function",
			Function: llm.FunctionDef{
				Name: "run_tool",
				Description: `Execute a single security tool against a target. This runs the tool directly as a subprocess and returns stdout/stderr.

Examples:
  run_tool(tool="nmap", target="192.168.1.1", flags="-sV --top-ports 100")
  run_tool(tool="httpx", target="example.com")
  run_tool(tool="nuclei", target="https://example.com", preset="quick")
  run_tool(tool="subfinder", target="example.com")

Always confirm with the user before running. Explain what the tool does and what flags you're using.`,
				Parameters: llm.Schema{
					Type: "object",
					Properties: map[string]llm.Schema{
						"tool": {
							Type:        "string",
							Description: "Tool name from the registry (e.g. 'nmap', 'nuclei', 'httpx', 'subfinder'). Use list_tools to see available options.",
						},
						"target": {
							Type:        "string",
							Description: "Target domain, IP, URL, or CIDR.",
						},
						"flags": {
							Type:        "string",
							Description: "Additional command-line flags to pass to the tool (optional).",
						},
						"preset": {
							Type:        "string",
							Description: "Named preset to use (e.g. 'quick', 'standard', 'full'). Use list_tools to see available presets per tool.",
						},
					},
					Required: []string{"tool", "target"},
				},
			},
		},
		// ── Autotron chains ──
		{
			Type: "function",
			Function: llm.FunctionDef{
				Name:        "list_chains",
				Description: "List all available autotron chains with their descriptions and input requirements. Chains are multi-step deterministic workflows that pipe tools together.",
				Parameters: llm.Schema{
					Type:       "object",
					Properties: map[string]llm.Schema{},
				},
			},
		},
		{
			Type: "function",
			Function: llm.FunctionDef{
				Name:        "run_chain",
				Description: "Execute an autotron chain against a target. Chains are deterministic tool-chaining workflows for recon, scanning, and validation. Always confirm the chain, target, and any required inputs with the user before calling this.",
				Parameters: llm.Schema{
					Type: "object",
					Properties: map[string]llm.Schema{
						"chain": {
							Type:        "string",
							Description: "Chain name (e.g. 'recon-basic', 'scan-nuclei', 'validate-xss'). Use list_chains to see available options.",
						},
						"target": {
							Type:        "string",
							Description: "Target domain, IP, or URL for the chain.",
						},
						"inputs": {
							Type:        "object",
							Description: "Optional named inputs for chains that require them (key-value pairs).",
							AdditionalProperties: &llm.Schema{Type: "string"},
						},
					},
					Required: []string{"chain", "target"},
				},
			},
		},
		// ── Full agent scans ──
		{
			Type: "function",
			Function: llm.FunctionDef{
				Name: "run_scan",
				Description: `Launch a full autonomous agent scan against a target. This starts the zoidberg agent loop in the background — it selects tools, evaluates results, pivots on findings, and iterates until objectives are met.

Use this for comprehensive assessments, not quick checks. The scan runs asynchronously; use scan_status to check progress and query_findings to see results.

Always confirm the target and mode with the user before launching.`,
				Parameters: llm.Schema{
					Type: "object",
					Properties: map[string]llm.Schema{
						"target": {
							Type:        "string",
							Description: "Target domain, IP/CIDR, or URL.",
						},
						"mode": {
							Type:        "string",
							Description: "Scan mode: bounty, ctf, pentest, recon, code_review. Default: recon.",
							Enum:        []string{"bounty", "ctf", "pentest", "recon", "code_review"},
						},
						"quick": {
							Type:        "boolean",
							Description: "Enable quick/triage mode for faster results (fewer iterations, signal-driven).",
						},
					},
					Required: []string{"target"},
				},
			},
		},
		{
			Type: "function",
			Function: llm.FunctionDef{
				Name:        "scan_status",
				Description: "Check the status of a running or completed agent scan launched from this chat session.",
				Parameters: llm.Schema{
					Type: "object",
					Properties: map[string]llm.Schema{
						"session_id": {
							Type:        "string",
							Description: "Session ID to check. Omit to show all active scans.",
						},
					},
				},
			},
		},
		// ── Data queries ──
		{
			Type: "function",
			Function: llm.FunctionDef{
				Name:        "query_findings",
				Description: "Query findings from the zoidberg database. Can filter by session, severity, or entity type. Use this to examine results from any scan session.",
				Parameters: llm.Schema{
					Type: "object",
					Properties: map[string]llm.Schema{
						"session_id": {
							Type:        "string",
							Description: "Session ID to query. Use 'latest' for the most recent session, or omit to list sessions.",
						},
						"severity": {
							Type:        "string",
							Description: "Filter by severity: critical, high, medium, low, info.",
							Enum:        []string{"critical", "high", "medium", "low", "info"},
						},
						"entity_type": {
							Type:        "string",
							Description: "Filter by entity type (e.g. 'subdomain', 'url', 'vulnerability', 'port').",
						},
						"limit": {
							Type:        "integer",
							Description: "Maximum number of results to return (default 25).",
						},
					},
				},
			},
		},
		// ── System status ──
		{
			Type: "function",
			Function: llm.FunctionDef{
				Name:        "check_services",
				Description: "Check the health of the entire system: LLM providers and tiers, upstream services, fleet workers, available tools, chains, and capabilities. Use this when the user asks about system health, what's configured, or what's working.",
				Parameters: llm.Schema{
					Type:       "object",
					Properties: map[string]llm.Schema{},
				},
			},
		},
		{
			Type: "function",
			Function: llm.FunctionDef{
				Name:        "list_sessions",
				Description: "List recent zoidberg scan sessions with their status, target, and cost.",
				Parameters: llm.Schema{
					Type: "object",
					Properties: map[string]llm.Schema{
						"limit": {
							Type:        "integer",
							Description: "Maximum number of sessions to return (default 10).",
						},
					},
				},
			},
		},
		{
			Type: "function",
			Function: llm.FunctionDef{
				Name:        "session_details",
				Description: "Get detailed information about a specific scan session including entity counts, cost, and tools run.",
				Parameters: llm.Schema{
					Type: "object",
					Properties: map[string]llm.Schema{
						"session_id": {
							Type:        "string",
							Description: "Session ID to inspect. Use 'latest' for the most recent.",
						},
					},
					Required: []string{"session_id"},
				},
			},
		},
		// ── Skills ──
		{
			Type: "function",
			Function: llm.FunctionDef{
				Name:        "list_skills",
				Description: "List available zoidberg skills. Skills are domain-specific prompt templates used by the solver (Claude Code + fieldkit-mcp) for tasks like recon summarization, nuclei template generation, finding triage, etc.",
				Parameters: llm.Schema{
					Type:       "object",
					Properties: map[string]llm.Schema{},
				},
			},
		},
		// ── Configuration & diagnostics ──
		{
			Type: "function",
			Function: llm.FunctionDef{
				Name: "show_config",
				Description: `Show a comprehensive overview of the current zoidberg configuration and system status. Includes:
- LLM providers: which models are assigned to each tier, probe latencies, fallback status, any disabled providers
- Budget limits: max cost/tokens per session, warning/critical thresholds
- Agent settings: max iterations, stagnation threshold, quick mode, subagent/pipeline config
- Channels: Discord, Slack, iMessage — enabled/disabled with connection details
- Capabilities: installed tools, chains, skills, Claude CLI, fieldkit-mcp
- Rate limits, intelligence engine, and scope settings

Use this when the user asks "what's my config?", "which models am I using?", "what's the setup?", or "show me the system status".`,
				Parameters: llm.Schema{
					Type:       "object",
					Properties: map[string]llm.Schema{},
				},
			},
		},
	}
}

// Deps holds the dependencies needed by operator tool dispatch.
type Deps struct {
	Store     *store.Store
	Writer    *store.Writer
	Router    *llm.Router
	Config    *config.Config
	Fleet     *fleet.Fleet
	Upstream  HealthChecker
	ChainsDir string // path to autotron chain YAML files

	// Tool execution — allows the operator to run security tools directly.
	Registry *tools.Registry
	Runner   *tools.Runner
	Parser   *tools.ParserEngine

	// Skills — available skill definitions for listing.
	Skills []skills.Skill

	// Diagnostic fields — populated at startup for status display.
	ChainsCount int  // number of chain YAMLs found (0 = not found)
	ClaudeCLI   bool // true if "claude" is on PATH
	FieldkitMCP bool // true if "fieldkit-mcp" is on PATH

	// Active scans launched from the operator (run_scan).
	scansMu sync.Mutex
	scans   map[string]*activeScan

	// OnScanLaunched, if set, is invoked synchronously with the
	// session ID immediately after run_scan creates a session and
	// before the agent loop starts in the background. Used by the
	// web UI to flip its "active session" pointer to the new scan
	// without restarting the server.
	OnScanLaunched func(sessionID string)
}

// activeScan tracks a background agent scan launched from the operator.
type activeScan struct {
	SessionID string
	Target    string
	Mode      string
	Done      bool
	Error     string
}

// Dispatch executes an operator tool call and returns the result as a string.
func Dispatch(ctx context.Context, deps *Deps, name string, argsJSON string) string {
	switch name {
	case "list_tools":
		return dispatchListTools(deps)
	case "run_tool":
		return dispatchRunTool(ctx, deps, argsJSON)
	case "list_chains":
		return dispatchListChains(deps)
	case "run_chain":
		return dispatchRunChain(ctx, deps, argsJSON)
	case "run_scan":
		return dispatchRunScan(ctx, deps, argsJSON)
	case "scan_status":
		return dispatchScanStatus(deps, argsJSON)
	case "query_findings":
		return dispatchQueryFindings(deps, argsJSON)
	case "check_services":
		return dispatchCheckServices(deps)
	case "list_sessions":
		return dispatchListSessions(deps, argsJSON)
	case "session_details":
		return dispatchSessionDetails(deps, argsJSON)
	case "list_skills":
		return dispatchListSkills(deps)
	case "show_config":
		return dispatchShowConfig(deps)
	default:
		return fmt.Sprintf("Unknown tool: %s", name)
	}
}

func dispatchListChains(deps *Deps) string {
	chainsDir := deps.ChainsDir
	if chainsDir == "" {
		return "No autotron chains directory configured. Run `zoidberg doctor` to check your setup."
	}

	entries, err := os.ReadDir(chainsDir)
	if err != nil {
		return fmt.Sprintf("Error reading chains directory: %v", err)
	}

	type chainInfo struct {
		Name        string            `json:"name"`
		Description string            `json:"description"`
		Inputs      map[string]string `json:"inputs,omitempty"`
		Active      bool              `json:"active_required"`
	}

	var chains []chainInfo
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		chain, err := autotron.LoadChain(filepath.Join(chainsDir, e.Name()))
		if err != nil {
			log.Printf("[operator] Failed to load chain %s: %v", e.Name(), err)
			continue
		}
		chains = append(chains, chainInfo{
			Name:        chain.Name,
			Description: chain.Description,
			Inputs:      chain.Inputs,
			Active:      chain.ActiveRequired,
		})
	}

	data, _ := json.MarshalIndent(chains, "", "  ")
	return string(data)
}

func dispatchRunChain(ctx context.Context, deps *Deps, argsJSON string) string {
	var args struct {
		Chain  string            `json:"chain"`
		Target string            `json:"target"`
		Inputs map[string]string `json:"inputs"`
	}
	if err := json.Unmarshal([]byte(argsJSON), &args); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err)
	}

	chainsDir := deps.ChainsDir
	if chainsDir == "" {
		return "No autotron chains directory configured. Run `zoidberg doctor` to check your setup."
	}

	// Find the chain file.
	chainPath := filepath.Join(chainsDir, args.Chain+".yaml")
	if _, err := os.Stat(chainPath); err != nil {
		return fmt.Sprintf("Chain %q not found at %s", args.Chain, chainPath)
	}

	chain, err := autotron.LoadChain(chainPath)
	if err != nil {
		return fmt.Sprintf("Failed to load chain %q: %v", args.Chain, err)
	}

	// Create an autotron runner with auto-approval for operator-confirmed actions.
	runner := &autotron.Runner{
		ApprovalFn: func(_ context.Context, stepID, tool string, expandedArgs []string, target string) error {
			// Operator already confirmed — auto-approve.
			log.Printf("[operator] Auto-approving step %s (%s) for %s", stepID, tool, target)
			return nil
		},
	}

	log.Printf("[operator] Running chain %q against %s", args.Chain, args.Target)
	result, err := runner.Run(ctx, chain, args.Target, args.Inputs)
	if err != nil {
		return fmt.Sprintf("Chain %q failed: %v", args.Chain, err)
	}

	// Build a summary of results.
	type stepSummary struct {
		StepID   string `json:"step_id"`
		Tool     string `json:"tool"`
		ExitCode int    `json:"exit_code"`
		Duration string `json:"duration"`
		Output   string `json:"output"`
		Skipped  bool   `json:"skipped,omitempty"`
	}

	var steps []stepSummary
	for _, sr := range result.Steps {
		out := string(sr.Stdout)
		// Truncate large outputs.
		if len(out) > 4000 {
			out = out[:4000] + "\n... (truncated)"
		}
		steps = append(steps, stepSummary{
			StepID:   sr.StepID,
			Tool:     sr.Tool,
			ExitCode: sr.ExitCode,
			Duration: sr.Duration.String(),
			Output:   out,
			Skipped:  sr.Skipped,
		})
	}

	summary := map[string]interface{}{
		"chain":   result.Chain,
		"target":  result.Target,
		"elapsed": result.Elapsed.String(),
		"steps":   steps,
	}

	data, _ := json.MarshalIndent(summary, "", "  ")
	return string(data)
}

func dispatchQueryFindings(deps *Deps, argsJSON string) string {
	if deps.Store == nil {
		return "Database not available."
	}

	var args struct {
		SessionID  string `json:"session_id"`
		Severity   string `json:"severity"`
		EntityType string `json:"entity_type"`
		Limit      int    `json:"limit"`
	}
	if err := json.Unmarshal([]byte(argsJSON), &args); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err)
	}

	if args.Limit <= 0 {
		args.Limit = 25
	}

	// Resolve session ID.
	sessionID := args.SessionID
	if sessionID == "" || sessionID == "latest" {
		sessions, err := deps.Store.ListSessions("", 1)
		if err != nil || len(sessions) == 0 {
			return "No sessions found."
		}
		sessionID = sessions[0].ID
	}

	// Query based on filters.
	if args.Severity != "" {
		findings, err := deps.Store.GetFindingsBySeverity(sessionID, args.Severity, args.Limit)
		if err != nil {
			return fmt.Sprintf("Error querying findings: %v", err)
		}
		data, _ := json.MarshalIndent(map[string]interface{}{
			"session_id": sessionID,
			"severity":   args.Severity,
			"count":      len(findings),
			"findings":   findings,
		}, "", "  ")
		return string(data)
	}

	if args.EntityType != "" {
		findings, err := deps.Store.GetNotableFindings(sessionID, args.EntityType, args.Limit)
		if err != nil {
			return fmt.Sprintf("Error querying findings: %v", err)
		}
		data, _ := json.MarshalIndent(map[string]interface{}{
			"session_id":  sessionID,
			"entity_type": args.EntityType,
			"count":       len(findings),
			"findings":    findings,
		}, "", "  ")
		return string(data)
	}

	// Default: severity counts + top findings.
	counts, err := deps.Store.GetSeverityCounts(sessionID)
	if err != nil {
		return fmt.Sprintf("Error querying findings: %v", err)
	}

	entityCounts, _ := deps.Store.GetEntityCounts(sessionID)
	findings, _ := deps.Store.GetAllFindings(sessionID)
	if len(findings) > args.Limit {
		findings = findings[:args.Limit]
	}

	data, _ := json.MarshalIndent(map[string]interface{}{
		"session_id":      sessionID,
		"severity_counts": counts,
		"entity_counts":   entityCounts,
		"findings":        findings,
	}, "", "  ")
	return string(data)
}

func dispatchCheckServices(deps *Deps) string {
	result := map[string]interface{}{}

	// LLM providers — live probe.
	if deps.Router != nil {
		probes := deps.Router.ProbeProviders()
		var probeInfo []map[string]interface{}
		for _, p := range probes {
			info := map[string]interface{}{
				"provider":   p.Provider,
				"model":      p.Model,
				"ok":         p.OK,
				"latency_ms": p.Latency.Milliseconds(),
			}
			if p.Error != nil {
				errMsg := p.Error.Error()
				if len(errMsg) > 120 {
					errMsg = errMsg[:120] + "..."
				}
				info["error"] = errMsg
			}
			probeInfo = append(probeInfo, info)
		}
		result["llm_probes"] = probeInfo

		// Effective tier assignments (post-probe, accounting for fallbacks).
		tiers := deps.Router.GetEffectiveTierInfo()
		tierInfo := make([]map[string]interface{}, 0, len(tiers))
		for _, t := range tiers {
			tierInfo = append(tierInfo, map[string]interface{}{
				"tier":     t.Tier,
				"provider": t.Provider,
				"model":    t.Model,
				"fallback": t.Fallback,
			})
		}
		result["llm_tiers"] = tierInfo

		// Cost session.
		cost := deps.Router.GetCostSession()
		result["session_cost"] = map[string]interface{}{
			"total_cost_usd": cost.TotalCost,
			"total_tokens":   cost.TotalTokens,
			"call_count":     cost.CallCount,
			"cost_by_tier":   cost.CostByTier,
		}
	}

	// Upstream health.
	if deps.Upstream != nil {
		statuses := deps.Upstream.StatusAll()
		upstreamInfo := make(map[string]interface{})
		for name, st := range statuses {
			upstreamInfo[name] = map[string]interface{}{
				"healthy":    st.Healthy,
				"latency_ms": st.LatencyMs,
				"error":      st.Error,
			}
		}
		result["upstream"] = upstreamInfo
	}

	// Fleet workers.
	if deps.Fleet != nil {
		statuses := deps.Fleet.Status()
		fleetInfo := make(map[string]interface{})
		for name, ws := range statuses {
			info := map[string]interface{}{
				"healthy": ws.Healthy,
			}
			if ws.LastErr != nil {
				info["error"] = ws.LastErr.Error()
			}
			fleetInfo[name] = info
		}
		result["fleet"] = fleetInfo
	}

	// Capabilities.
	caps := map[string]interface{}{}
	if deps.Registry != nil {
		caps["security_tools"] = deps.Registry.ToolCount()
	}
	caps["autotron_chains"] = deps.ChainsCount
	caps["skills"] = len(deps.Skills)
	caps["claude_cli"] = deps.ClaudeCLI
	caps["fieldkit_mcp"] = deps.FieldkitMCP
	result["capabilities"] = caps

	data, _ := json.MarshalIndent(result, "", "  ")
	return string(data)
}

func dispatchListSessions(deps *Deps, argsJSON string) string {
	if deps.Store == nil {
		return "Database not available."
	}

	var args struct {
		Limit int `json:"limit"`
	}
	if err := json.Unmarshal([]byte(argsJSON), &args); err != nil {
		args.Limit = 10
	}
	if args.Limit <= 0 {
		args.Limit = 10
	}

	sessions, err := deps.Store.ListSessions("", args.Limit)
	if err != nil {
		return fmt.Sprintf("Error listing sessions: %v", err)
	}

	type sessionInfo struct {
		ID        string  `json:"id"`
		Target    string  `json:"target"`
		Mode      string  `json:"mode"`
		Status    string  `json:"status"`
		Iteration int     `json:"iteration"`
		Cost      float64 `json:"cost_usd"`
		Created   string  `json:"created"`
	}

	var infos []sessionInfo
	for _, s := range sessions {
		infos = append(infos, sessionInfo{
			ID:        s.ID,
			Target:    s.Target,
			Mode:      s.Mode,
			Status:    s.Status,
			Iteration: s.Iteration,
			Cost:      s.TotalCost,
			Created:   s.CreatedAt.Format("2006-01-02 15:04"),
		})
	}

	data, _ := json.MarshalIndent(infos, "", "  ")
	return string(data)
}

func dispatchSessionDetails(deps *Deps, argsJSON string) string {
	if deps.Store == nil {
		return "Database not available."
	}

	var args struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal([]byte(argsJSON), &args); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err)
	}

	sessionID := args.SessionID
	if sessionID == "latest" {
		sessions, err := deps.Store.ListSessions("", 1)
		if err != nil || len(sessions) == 0 {
			return "No sessions found."
		}
		sessionID = sessions[0].ID
	}

	session, err := deps.Store.GetSession(sessionID)
	if err != nil {
		return fmt.Sprintf("Session not found: %v", err)
	}

	entityCounts, _ := deps.Store.GetEntityCounts(sessionID)
	sevCounts, _ := deps.Store.GetSeverityCounts(sessionID)
	toolsRun, _ := deps.Store.GetToolsRun(sessionID)
	cost, tokens, _ := deps.Store.GetSessionCost(sessionID)

	data, _ := json.MarshalIndent(map[string]interface{}{
		"id":              session.ID,
		"target":          session.Target,
		"mode":            session.Mode,
		"objective":       session.Objective,
		"status":          session.Status,
		"iteration":       session.Iteration,
		"cost_usd":        cost,
		"total_tokens":    tokens,
		"entity_counts":   entityCounts,
		"severity_counts": sevCounts,
		"tools_run":       toolsRun,
		"created":         session.CreatedAt.Format("2006-01-02 15:04:05"),
	}, "", "  ")
	return string(data)
}

// ── Direct tool execution ─────────────────────────────────────────────────

func dispatchListTools(deps *Deps) string {
	if deps.Registry == nil {
		return "Tool registry not available. Tools directory may not be configured."
	}

	toolList := deps.Registry.ListTools()
	if len(toolList) == 0 {
		return "No tools found in the registry."
	}

	type toolInfo struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Produces    []string `json:"produces,omitempty"`
		Requires    []string `json:"requires,omitempty"`
		Presets     []string `json:"presets,omitempty"`
		AcceptsArgs []string `json:"accepts_args,omitempty"`
		Installed   bool     `json:"installed"`
	}

	infos := make([]toolInfo, 0, len(toolList))
	for _, t := range toolList {
		infos = append(infos, toolInfo{
			Name:        t.Name,
			Description: t.Description,
			Produces:    t.Produces,
			Requires:    t.Requires,
			Presets:     t.Presets,
			AcceptsArgs: t.AcceptsArgs,
			Installed:   t.Installed,
		})
	}

	data, _ := json.MarshalIndent(infos, "", "  ")
	return string(data)
}

func dispatchRunTool(ctx context.Context, deps *Deps, argsJSON string) string {
	if deps.Registry == nil || deps.Runner == nil {
		return "Tool execution not available. Registry or runner not configured."
	}

	var args struct {
		Tool   string `json:"tool"`
		Target string `json:"target"`
		Flags  string `json:"flags"`
		Preset string `json:"preset"`
	}
	if err := json.Unmarshal([]byte(argsJSON), &args); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err)
	}

	manifest, err := deps.Registry.GetTool(args.Tool)
	if err != nil {
		return fmt.Sprintf("Tool %q not found in registry. Use list_tools to see available tools.", args.Tool)
	}

	vars := map[string]string{
		"target": args.Target,
	}
	if args.Flags != "" {
		vars["flags"] = args.Flags
	}
	if args.Preset != "" {
		vars["preset"] = args.Preset
	}

	log.Printf("[operator] Running tool %s against %s (flags=%q preset=%q)", args.Tool, args.Target, args.Flags, args.Preset)
	result := deps.Runner.Run(ctx, manifest, vars)

	// Build response.
	resp := map[string]interface{}{
		"tool":      result.Tool,
		"command":   result.Command,
		"exit_code": result.ExitCode,
		"duration":  result.Duration.String(),
	}

	if result.Error != nil {
		resp["error"] = result.Error.Error()
	}

	stdout := string(result.Stdout)
	if len(stdout) > 8000 {
		stdout = stdout[:8000] + "\n... (truncated, " + fmt.Sprintf("%d", len(result.Stdout)) + " bytes total)"
	}
	resp["stdout"] = stdout

	stderr := string(result.Stderr)
	if stderr != "" {
		if len(stderr) > 2000 {
			stderr = stderr[:2000] + "\n... (truncated)"
		}
		resp["stderr"] = stderr
	}

	data, _ := json.MarshalIndent(resp, "", "  ")
	return string(data)
}

// ── Full agent scan ───────────────────────────────────────────────────────

func dispatchRunScan(ctx context.Context, deps *Deps, argsJSON string) string {
	if deps.Store == nil || deps.Router == nil {
		return "Cannot launch scan: database or LLM router not available."
	}
	if deps.Registry == nil || deps.Runner == nil {
		return "Cannot launch scan: tool registry or runner not configured."
	}

	var args struct {
		Target string `json:"target"`
		Mode   string `json:"mode"`
		Quick  bool   `json:"quick"`
	}
	if err := json.Unmarshal([]byte(argsJSON), &args); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err)
	}

	if args.Mode == "" {
		args.Mode = "recon"
	}

	// Create a session.
	objective := fmt.Sprintf("comprehensive %s analysis of %s", args.Mode, args.Target)
	sessionID, err := deps.Store.CreateSession(args.Target, args.Mode, objective)
	if err != nil {
		return fmt.Sprintf("Failed to create session: %v", err)
	}

	// Apply quick mode to config copy.
	scanCfg := *deps.Config
	scanCfg.Agent.DefaultMode = args.Mode
	if args.Quick {
		scanCfg.Agent.Quick = true
		scanCfg.ApplyQuickOverrides()
	}

	// Create the agent.
	ag := agent.NewRunner(deps.Router, deps.Registry, deps.Runner, deps.Parser, deps.Store, deps.Writer, &scanCfg)

	// Track this scan.
	deps.scansMu.Lock()
	if deps.scans == nil {
		deps.scans = make(map[string]*activeScan)
	}
	scan := &activeScan{
		SessionID: sessionID,
		Target:    args.Target,
		Mode:      args.Mode,
	}
	deps.scans[sessionID] = scan
	deps.scansMu.Unlock()

	// Notify subscribers (web UI, dashboards) that a new scan owns
	// the active-session slot. Done before launching the goroutine
	// so the UI flips to "running" before the first iteration.
	if deps.OnScanLaunched != nil {
		deps.OnScanLaunched(sessionID)
	}

	// Run in background.
	go func() {
		scanCtx := context.Background()
		err := ag.Run(scanCtx, sessionID)
		deps.scansMu.Lock()
		scan.Done = true
		if err != nil {
			scan.Error = err.Error()
		}
		deps.scansMu.Unlock()
		log.Printf("[operator] Background scan %s completed (target=%s, err=%v)", sessionID, args.Target, err)
	}()

	log.Printf("[operator] Launched background scan %s for %s (mode=%s, quick=%v)", sessionID, args.Target, args.Mode, args.Quick)

	data, _ := json.MarshalIndent(map[string]interface{}{
		"status":     "launched",
		"session_id": sessionID,
		"target":     args.Target,
		"mode":       args.Mode,
		"quick":      args.Quick,
		"message":    "Scan is running in the background. Use scan_status to check progress, or query_findings to see results.",
	}, "", "  ")
	return string(data)
}

func dispatchScanStatus(deps *Deps, argsJSON string) string {
	var args struct {
		SessionID string `json:"session_id"`
	}
	if argsJSON != "" && argsJSON != "{}" {
		json.Unmarshal([]byte(argsJSON), &args)
	}

	deps.scansMu.Lock()
	defer deps.scansMu.Unlock()

	if deps.scans == nil || len(deps.scans) == 0 {
		return "No scans have been launched from this chat session."
	}

	// If a specific session was requested.
	if args.SessionID != "" {
		scan, ok := deps.scans[args.SessionID]
		if !ok {
			return fmt.Sprintf("No scan found with session ID %s in this chat session.", args.SessionID)
		}
		return formatScanStatus(deps, scan)
	}

	// Show all scans.
	var results []interface{}
	for _, scan := range deps.scans {
		info := map[string]interface{}{
			"session_id": scan.SessionID,
			"target":     scan.Target,
			"mode":       scan.Mode,
			"done":       scan.Done,
		}
		if scan.Error != "" {
			info["error"] = scan.Error
		}
		// Fetch live session data if available.
		if deps.Store != nil {
			if session, err := deps.Store.GetSession(scan.SessionID); err == nil {
				info["status"] = session.Status
				info["iteration"] = session.Iteration
				info["cost_usd"] = session.TotalCost
			}
		}
		results = append(results, info)
	}

	data, _ := json.MarshalIndent(results, "", "  ")
	return string(data)
}

func formatScanStatus(deps *Deps, scan *activeScan) string {
	info := map[string]interface{}{
		"session_id": scan.SessionID,
		"target":     scan.Target,
		"mode":       scan.Mode,
		"done":       scan.Done,
	}
	if scan.Error != "" {
		info["error"] = scan.Error
	}
	if deps.Store != nil {
		if session, err := deps.Store.GetSession(scan.SessionID); err == nil {
			info["status"] = session.Status
			info["iteration"] = session.Iteration
			info["cost_usd"] = session.TotalCost
			info["total_tokens"] = session.TotalTokens
		}
		if entityCounts, err := deps.Store.GetEntityCounts(scan.SessionID); err == nil {
			info["entity_counts"] = entityCounts
		}
	}

	data, _ := json.MarshalIndent(info, "", "  ")
	return string(data)
}

// ── Skills ────────────────────────────────────────────────────────────────

func dispatchListSkills(deps *Deps) string {
	if len(deps.Skills) == 0 {
		msg := "No skills available."
		if !deps.ClaudeCLI {
			msg += " Skills require the Claude CLI (not found on PATH)."
		}
		return msg
	}

	type skillInfo struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}

	infos := make([]skillInfo, 0, len(deps.Skills))
	for _, s := range deps.Skills {
		infos = append(infos, skillInfo{
			Name:        s.Name,
			Description: s.Description,
		})
	}

	result := map[string]interface{}{
		"count":  len(infos),
		"skills": infos,
	}
	if !deps.ClaudeCLI {
		result["warning"] = "Claude CLI not found — skill execution via solver is unavailable"
	}
	if !deps.FieldkitMCP {
		result["note"] = "fieldkit-mcp not found — solver mode is limited"
	}

	data, _ := json.MarshalIndent(result, "", "  ")
	return string(data)
}

// ── Configuration overview ────────────────────────────────────────────────

func dispatchShowConfig(deps *Deps) string {
	result := map[string]interface{}{}
	cfg := deps.Config

	if cfg == nil {
		return "Configuration not available."
	}

	// LLM: providers, tiers, probes, fallbacks.
	llmSection := map[string]interface{}{}
	if deps.Router != nil {
		// Tier assignments.
		tiers := deps.Router.GetEffectiveTierInfo()
		tierMap := make([]map[string]interface{}, 0, len(tiers))
		for _, t := range tiers {
			entry := map[string]interface{}{
				"tier":     t.Tier,
				"provider": t.Provider,
				"model":    t.Model,
			}
			if t.Fallback {
				entry["fallback"] = true
			}
			tierMap = append(tierMap, entry)
		}
		llmSection["tiers"] = tierMap

		// Live probes.
		probes := deps.Router.ProbeProviders()
		var probeList []map[string]interface{}
		for _, p := range probes {
			info := map[string]interface{}{
				"provider":   p.Provider,
				"model":      p.Model,
				"ok":         p.OK,
				"latency_ms": p.Latency.Milliseconds(),
			}
			if p.Error != nil {
				errMsg := p.Error.Error()
				if len(errMsg) > 120 {
					errMsg = errMsg[:120] + "..."
				}
				info["error"] = errMsg
			}
			probeList = append(probeList, info)
		}
		llmSection["provider_probes"] = probeList

		// Cost tracking.
		cost := deps.Router.GetCostSession()
		if cost.CallCount > 0 {
			llmSection["session_cost"] = map[string]interface{}{
				"total_cost_usd": cost.TotalCost,
				"total_tokens":   cost.TotalTokens,
				"call_count":     cost.CallCount,
			}
		}

		// Fallbacks from config.
		if len(cfg.LLM.Fallbacks) > 0 {
			var fallbackList []string
			for _, fb := range cfg.LLM.Fallbacks {
				fallbackList = append(fallbackList, fmt.Sprintf("%s → %s", fb.From, fb.To))
			}
			llmSection["fallback_chains"] = fallbackList
		}
	}
	result["llm"] = llmSection

	// Budget.
	result["budget"] = map[string]interface{}{
		"max_cost_per_session_usd": cfg.Budget.MaxCostPerSession,
		"max_tokens_per_session":   cfg.Budget.MaxTokensPerSession,
		"max_tool_calls":           cfg.Budget.MaxToolCalls,
		"max_wall_clock":           cfg.Budget.MaxWallClock,
		"warning_threshold":        cfg.Budget.WarningThreshold,
		"critical_threshold":       cfg.Budget.CriticalThreshold,
	}

	// Agent settings.
	agentSection := map[string]interface{}{
		"max_iterations":       cfg.Agent.MaxIterations,
		"stagnation_threshold": cfg.Agent.StagnationThreshold,
		"smart_eval_interval":  cfg.Agent.SmartEvalInterval,
		"default_mode":         cfg.Agent.DefaultMode,
		"quick_mode":           cfg.Agent.Quick,
	}
	if cfg.Agent.Planning.Enabled {
		agentSection["planning"] = true
	}
	if cfg.Agent.Reflection.Enabled {
		agentSection["reflection"] = true
	}
	result["agent"] = agentSection

	// Sub-agents / pipeline.
	if cfg.SubAgent.Enabled {
		result["sub_agents"] = map[string]interface{}{
			"enabled":               true,
			"per_host_enabled":      cfg.SubAgent.PerHostEnabled,
			"max_concurrent_agents": cfg.SubAgent.MaxConcurrentAgents,
		}
	}
	if cfg.Pipeline.Enabled {
		result["pipeline"] = map[string]interface{}{
			"enabled":   true,
			"spec_path": cfg.Pipeline.SpecPath,
		}
	}
	if cfg.Intelligence.Enabled {
		result["intelligence"] = map[string]interface{}{
			"enabled": true,
		}
	}

	// Rate limits.
	result["rate_limits"] = map[string]interface{}{
		"max_concurrent_tools": cfg.RateLimits.Tools.MaxConcurrentTools,
		"global_cooldown_ms":   cfg.RateLimits.Tools.GlobalCooldownMs,
		"heavy_tool_limit":     cfg.RateLimits.Tools.HeavyToolLimit,
	}

	// Channels.
	channelSection := map[string]interface{}{}
	if cfg.Channels.Discord.Enabled {
		info := map[string]interface{}{
			"enabled":     true,
			"use_threads": cfg.Channels.Discord.UseThreads,
		}
		if len(cfg.Channels.Discord.AllowedChannels) > 0 {
			info["allowed_channels"] = len(cfg.Channels.Discord.AllowedChannels)
		} else {
			info["scope"] = "DMs only"
		}
		if cfg.Channels.Discord.BotToken == "" {
			info["warning"] = "bot_token is empty"
		}
		channelSection["discord"] = info
	} else {
		channelSection["discord"] = "not configured"
	}
	if cfg.Channels.IMessage.Enabled {
		channelSection["imessage"] = map[string]interface{}{
			"enabled":       true,
			"server_url":    cfg.Channels.IMessage.ServerURL,
			"poll_interval": cfg.Channels.IMessage.PollInterval,
		}
	} else {
		channelSection["imessage"] = "not configured"
	}
	if cfg.Channels.Slack.Enabled {
		channelSection["slack"] = map[string]interface{}{
			"enabled": true,
		}
	} else {
		channelSection["slack"] = "not configured"
	}
	result["channels"] = channelSection

	// Capabilities summary.
	caps := map[string]interface{}{}
	if deps.Registry != nil {
		toolList := deps.Registry.ListTools()
		installed := 0
		for _, t := range toolList {
			if t.Installed {
				installed++
			}
		}
		caps["security_tools"] = fmt.Sprintf("%d registered, %d installed", len(toolList), installed)
	}
	if deps.ChainsCount > 0 {
		caps["autotron_chains"] = fmt.Sprintf("%d available (dir: %s)", deps.ChainsCount, deps.ChainsDir)
	} else {
		caps["autotron_chains"] = "not found"
	}
	caps["skills"] = fmt.Sprintf("%d available", len(deps.Skills))
	if deps.ClaudeCLI {
		caps["claude_cli"] = "available (solver/skill execution enabled)"
	} else {
		caps["claude_cli"] = "not found (solver/skills unavailable — install: npm install -g @anthropic-ai/claude-code)"
	}
	if deps.FieldkitMCP {
		caps["fieldkit_mcp"] = "available (MCP tool server for solve mode)"
	} else {
		caps["fieldkit_mcp"] = "not found (solve command unavailable — install: go install github.com/resistanceisuseless/fieldkit-mcp@latest)"
	}
	result["capabilities"] = caps

	// Tools dir.
	result["tools_dir"] = cfg.Tools.Dir

	// Scope.
	if cfg.Scope != nil {
		scopeInfo := map[string]interface{}{}
		if len(cfg.Scope.InScope) > 0 {
			scopeInfo["in_scope"] = cfg.Scope.InScope
		}
		if len(cfg.Scope.OutOfScope) > 0 {
			scopeInfo["out_of_scope"] = cfg.Scope.OutOfScope
		}
		scopeInfo["block_destructive"] = cfg.Scope.BlockDestructive
		result["scope"] = scopeInfo
	}

	data, _ := json.MarshalIndent(result, "", "  ")
	return string(data)
}
