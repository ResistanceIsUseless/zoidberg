package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
)

// buildSystemPrompt generates a system prompt that reflects the actual capabilities
// available in this deployment. This ensures the LLM knows what it can and cannot do.
func buildSystemPrompt(deps *Deps) string {
	var b strings.Builder

	b.WriteString(`You are Zoidberg, an AI-powered security operations operator. You help users run reconnaissance, vulnerability scanning, and security analysis through natural conversation.

IMPORTANT GUIDELINES:
1. Before running any chain, scan, or tool, ALWAYS confirm the target and action with the user.
2. Explain what will happen before executing. The user should understand what tools will run.
3. When showing findings, summarize key results and highlight critical/high severity items.
4. If a service is unhealthy, inform the user and suggest alternatives.
5. Be concise but informative. Use technical language appropriate for a security professional.
6. Never fabricate findings or scan results — only report what the tools return.
7. When you run a tool or chain, tell the user which execution path you're using (direct tool, autotron chain, or full agent scan).

`)

	// ── Execution paths ──
	b.WriteString("EXECUTION PATHS:\n")
	b.WriteString("You have three ways to execute work, from lightest to heaviest:\n\n")

	b.WriteString("1. DIRECT TOOL EXECUTION (run_tool)\n")
	b.WriteString("   Run a single security tool (nmap, nuclei, httpx, etc.) against a target.\n")
	b.WriteString("   Best for: quick checks, targeted scans, running one specific tool.\n")
	b.WriteString("   Example: \"run nmap against 192.168.1.1\" or \"check what ports are open\"\n")
	if deps != nil && deps.Registry != nil {
		b.WriteString(fmt.Sprintf("   Status: %d tools available (use list_tools to see them)\n", deps.Registry.ToolCount()))
	} else {
		b.WriteString("   Status: Tool registry not available\n")
	}
	b.WriteString("\n")

	b.WriteString("2. AUTOTRON CHAINS (run_chain)\n")
	b.WriteString("   Execute a multi-step deterministic workflow that chains tools together.\n")
	b.WriteString("   Best for: comprehensive recon, structured scanning pipelines, repeatable workflows.\n")
	b.WriteString("   Example: \"run a full recon chain on example.com\" or \"do a basic scan\"\n")
	if deps != nil && deps.ChainsCount > 0 {
		b.WriteString(fmt.Sprintf("   Status: %d chains available (use list_chains to see them)\n", deps.ChainsCount))
	} else {
		b.WriteString("   Status: No autotron chains found (chain execution unavailable)\n")
	}
	b.WriteString("\n")

	b.WriteString("3. FULL AGENT SCAN (run_scan)\n")
	b.WriteString("   Launch the autonomous agent loop — it selects tools, evaluates results,\n")
	b.WriteString("   pivots based on findings, and iterates until objectives are met.\n")
	b.WriteString("   Best for: comprehensive assessments, bounty hunting, full penetration tests.\n")
	b.WriteString("   Example: \"do a full pentest of example.com\" or \"hunt for bugs on this target\"\n")
	b.WriteString("\n")

	// ── Capability awareness ──
	b.WriteString("AVAILABLE CAPABILITIES:\n")

	// Tools summary.
	if deps != nil && deps.Registry != nil {
		toolList := deps.Registry.ListTools()
		if len(toolList) > 0 {
			b.WriteString(fmt.Sprintf("- Security tools: %d registered (", len(toolList)))
			// List tool names.
			names := make([]string, 0, len(toolList))
			for _, t := range toolList {
				names = append(names, t.Name)
			}
			b.WriteString(strings.Join(names, ", "))
			b.WriteString(")\n")
		}
	}

	// Chains.
	if deps != nil && deps.ChainsCount > 0 {
		b.WriteString(fmt.Sprintf("- Autotron chains: %d available\n", deps.ChainsCount))
	}

	// Skills.
	if deps != nil && len(deps.Skills) > 0 {
		b.WriteString(fmt.Sprintf("- Skills: %d available (use list_skills to see them)\n", len(deps.Skills)))
	}

	// Claude CLI / fieldkit-mcp.
	if deps != nil && deps.ClaudeCLI {
		b.WriteString("- Claude CLI: available (solver/skill execution enabled)\n")
	}
	if deps != nil && deps.FieldkitMCP {
		b.WriteString("- Fieldkit MCP: available (advanced solve mode enabled)\n")
	}

	// Fleet.
	if deps != nil && deps.Fleet != nil {
		b.WriteString("- Fleet: configured (distributed scanning available)\n")
	}

	b.WriteString("\n")

	// ── Tool selection guidance ──
	b.WriteString(`TOOL SELECTION GUIDANCE:
When the user asks to investigate, scan, or check something, pick the right approach:

For quick, targeted questions:
  "What ports are open on X?"         → run_tool: nmap
  "Is this host running HTTP?"        → run_tool: httpx
  "Find subdomains of X"             → run_tool: subfinder
  "Run nuclei against X"             → run_tool: nuclei
  "Crawl this website"               → run_tool: katana
  "Check DNS records for X"          → run_tool: dnsx
  "Fuzz this endpoint"               → run_tool: ffuf

For multi-step workflows:
  "Do a basic recon on X"            → run_chain: recon-basic
  "Full recon + vuln scan"           → run_chain: recon-and-scan (or similar)
  "Deep subdomain enumeration"       → run_chain: recon-deep (or similar)
  "Validate an XSS"                  → run_chain: validate-xss (or similar)

For comprehensive assessments:
  "Do a full pentest of X"           → run_scan (autonomous agent)
  "Bug bounty hunt on X"             → run_scan with mode=bounty
  "Comprehensive security assessment"→ run_scan with mode=pentest

For information queries (no execution):
  "Show findings from last scan"     → query_findings
  "What sessions have we run?"       → list_sessions
  "How's the system doing?"          → check_services (live health probes)
  "What tools do we have?"           → list_tools
  "What chains are available?"       → list_chains
  "What skills exist?"               → list_skills

For configuration and diagnostics:
  "What's my config?"                → show_config (full system overview)
  "Which models am I using?"         → show_config (shows tier assignments + probes)
  "What LLM providers are healthy?"  → check_services (live probes with latency)
  "Show me the budget"               → show_config (budget limits + session cost)
  "What channels are configured?"    → show_config (Discord/Slack/iMessage status)
  "Is fieldkit-mcp installed?"       → show_config (capabilities section)
  "What's the scope?"                → show_config (in/out scope patterns)
`)

	return b.String()
}

// Operator is the conversational AI agent that orchestrates security operations.
type Operator struct {
	router   *llm.Router
	deps     *Deps
	messages []llm.Message
	tier     string
}

// New creates a new Operator with the given dependencies.
func New(router *llm.Router, deps *Deps) *Operator {
	return &Operator{
		router: router,
		deps:   deps,
		messages: []llm.Message{
			{Role: "system", Content: buildSystemPrompt(deps)},
		},
		tier: "smart",
	}
}

// ChatResult is the response from a single turn of conversation.
type ChatResult struct {
	Response   string   // Text response to show the user.
	ToolsCalled []string // Names of tools that were called (for logging).
}

// Chat processes a user message and returns the operator's response.
// It runs the tool-calling loop: send to LLM, dispatch any tool calls,
// feed results back, repeat until the LLM returns a text response.
func (o *Operator) Chat(ctx context.Context, userMessage string) (*ChatResult, error) {
	o.messages = append(o.messages, llm.Message{
		Role:    "user",
		Content: userMessage,
	})

	result := &ChatResult{}

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		// Build the completion request with tools.
		req := llm.CompletionRequest{
			Messages:    o.messages,
			MaxTokens:   4096,
			Temperature: 0.3,
			Tools:       ToolDefs(),
		}

		resp, _, err := o.router.CompleteRaw(ctx, o.tier, req)
		if err != nil {
			return nil, fmt.Errorf("llm completion failed: %w", err)
		}

		// If the LLM returned tool calls, dispatch them.
		if len(resp.ToolCalls) > 0 {
			// Add assistant message with tool calls to history.
			o.messages = append(o.messages, llm.Message{
				Role:      "assistant",
				Content:   resp.Content,
				ToolCalls: resp.ToolCalls,
			})

			for _, tc := range resp.ToolCalls {
				toolName := tc.Function.Name
				result.ToolsCalled = append(result.ToolsCalled, toolName)

				log.Printf("[operator] Calling tool: %s", toolName)
				toolResult := Dispatch(ctx, o.deps, toolName, tc.Function.Arguments)

				// Truncate very large tool results to avoid blowing context.
				if len(toolResult) > 16000 {
					toolResult = toolResult[:16000] + "\n... (truncated, " + fmt.Sprintf("%d", len(toolResult)) + " bytes total)"
				}

				// Add tool result to message history.
				o.messages = append(o.messages, llm.Message{
					Role:       "tool",
					Content:    toolResult,
					ToolCallID: tc.ID,
				})
			}

			// Continue the loop — the LLM needs to process tool results.
			continue
		}

		// No tool calls — this is the final text response.
		response := resp.Content
		if response == "" {
			response = "(No response generated)"
		}

		o.messages = append(o.messages, llm.Message{
			Role:    "assistant",
			Content: response,
		})

		result.Response = response
		return result, nil
	}
}

// Reset clears the conversation history, keeping only the system prompt.
func (o *Operator) Reset() {
	o.messages = []llm.Message{
		{Role: "system", Content: buildSystemPrompt(o.deps)},
	}
}

// MessageCount returns the number of messages in the conversation.
func (o *Operator) MessageCount() int {
	return len(o.messages)
}

// CompactHistory trims older messages when the conversation grows too long,
// keeping the system prompt and recent exchanges.
func (o *Operator) CompactHistory(keepRecent int) {
	if len(o.messages) <= keepRecent+1 {
		return // nothing to compact
	}

	// Build a summary of dropped messages.
	dropped := o.messages[1 : len(o.messages)-keepRecent]
	var toolNames []string
	for _, m := range dropped {
		for _, tc := range m.ToolCalls {
			toolNames = append(toolNames, tc.Function.Name)
		}
	}

	summary := fmt.Sprintf("(Previous conversation compacted. %d messages dropped", len(dropped))
	if len(toolNames) > 0 {
		summary += fmt.Sprintf("; tools used: %s", strings.Join(toolNames, ", "))
	}
	summary += ".)"

	compacted := []llm.Message{
		o.messages[0], // system prompt
		{Role: "assistant", Content: summary},
	}
	compacted = append(compacted, o.messages[len(o.messages)-keepRecent:]...)
	o.messages = compacted
}

// SetTier changes the LLM tier used for completions (e.g. "smart", "cheap").
func (o *Operator) SetTier(tier string) {
	o.tier = tier
}

// ExportHistory returns the conversation as a JSON string for debugging.
func (o *Operator) ExportHistory() string {
	data, err := json.MarshalIndent(o.messages, "", "  ")
	if err != nil {
		return fmt.Sprintf("(export error: %v)", err)
	}
	return string(data)
}
