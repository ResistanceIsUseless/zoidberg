package operator

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

var (
	bannerStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#FF6B6B"))

	promptStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#4ECDC4"))

	responseStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#F8F8F2"))

	toolStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#BD93F9")).
			Italic(true)

	errorStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FF5555")).
			Bold(true)

	dimStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#6272A4"))
)

const banner = `
 ____      _     _ _
|_  / ___ (_) __| | |__   ___ _ __ __ _
 / / / _ \| |/ _' | '_ \ / _ \ '__/ _' |
/___|\___/|_|\__,_|_.__/ \___/_|  \__, |
                                  |___/
  Conversational Security Operator
`

// REPL runs an interactive read-eval-print loop for the operator.
func REPL(ctx context.Context, op *Operator, deps *Deps, version string) error {
	return REPLWithIO(ctx, op, deps, version, os.Stdin, os.Stdout)
}

// REPLWithIO runs the REPL with custom IO (for testing).
func REPLWithIO(ctx context.Context, op *Operator, deps *Deps, version string, in io.Reader, out io.Writer) error {
	fmt.Fprint(out, bannerStyle.Render(banner))
	fmt.Fprintf(out, "  %s\n", dimStyle.Render(fmt.Sprintf("v%s — type 'help' for commands, 'quit' to exit", version)))
	fmt.Fprintln(out)

	// Show service status on startup.
	printServiceStatus(out, deps)
	fmt.Fprintln(out)

	scanner := bufio.NewScanner(in)
	// Increase scanner buffer for potential large pastes.
	scanner.Buffer(make([]byte, 0, 64*1024), 64*1024)

	for {
		fmt.Fprint(out, promptStyle.Render("zoidberg> "))

		if !scanner.Scan() {
			// EOF or error.
			fmt.Fprintln(out)
			return scanner.Err()
		}

		input := strings.TrimSpace(scanner.Text())
		if input == "" {
			continue
		}

		// Handle built-in commands.
		switch strings.ToLower(input) {
		case "quit", "exit", "q":
			fmt.Fprintln(out, dimStyle.Render("Goodbye."))
			return nil
		case "help", "?":
			printHelp(out)
			continue
		case "clear", "reset":
			op.Reset()
			fmt.Fprintln(out, dimStyle.Render("Conversation cleared."))
			continue
		case "status":
			printServiceStatus(out, deps)
			continue
		case "history":
			fmt.Fprintln(out, dimStyle.Render(fmt.Sprintf("Messages: %d", op.MessageCount())))
			continue
		case "export":
			fmt.Fprintln(out, op.ExportHistory())
			continue
		case "compact":
			op.CompactHistory(10)
			fmt.Fprintln(out, dimStyle.Render("History compacted."))
			continue
		}

		// Check for slash commands.
		if strings.HasPrefix(input, "/") {
			handleSlashCommand(out, op, input)
			continue
		}

		// Send to the operator.
		fmt.Fprintln(out, dimStyle.Render("Thinking..."))

		result, err := op.Chat(ctx, input)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			fmt.Fprintln(out, errorStyle.Render(fmt.Sprintf("Error: %v", err)))
			continue
		}

		// Show which tools were called.
		if len(result.ToolsCalled) > 0 {
			fmt.Fprintln(out, toolStyle.Render(fmt.Sprintf("  [tools: %s]", strings.Join(result.ToolsCalled, ", "))))
		}

		fmt.Fprintln(out)
		fmt.Fprintln(out, responseStyle.Render(result.Response))
		fmt.Fprintln(out)

		// Auto-compact if history is getting large.
		if op.MessageCount() > 60 {
			op.CompactHistory(20)
			log.Printf("[operator] Auto-compacted history to prevent context overflow")
		}
	}
}

func printHelp(out io.Writer) {
	help := `
Commands:
  help, ?       Show this help message
  status        Show service health status
  clear, reset  Clear conversation history
  history       Show message count
  compact       Compact conversation history
  export        Export conversation as JSON
  quit, exit    Exit the operator

Slash commands:
  /chains       List available autotron chains
  /sessions     List recent scan sessions
  /services     Check upstream service health
  /tier <name>  Switch LLM tier (smart, cheap)

Examples:
  "List all available chains"
  "Run a basic recon scan on example.com"
  "Show me findings from the latest session"
  "What's the status of autotron and jsrecon?"
  "Run the nuclei scan against example.com"
`
	fmt.Fprintln(out, dimStyle.Render(help))
}

func printServiceStatus(out io.Writer, deps *Deps) {
	fmt.Fprintln(out, dimStyle.Render("Service Status:"))

	// LLM tiers.
	tiers := deps.Router.GetEffectiveTierInfo()
	for _, t := range tiers {
		status := "OK"
		style := dimStyle
		if t.Fallback {
			status = "fallback"
			style = lipgloss.NewStyle().Foreground(lipgloss.Color("#FFB86C"))
		}
		fmt.Fprintf(out, "  LLM %-8s %s/%s (%s)\n",
			t.Tier+":", style.Render(t.Provider), t.Model, status)
	}

	// Upstream services.
	if deps.Upstream != nil {
		statuses := deps.Upstream.StatusAll()
		for name, st := range statuses {
			if st.Healthy {
				fmt.Fprintf(out, "  %-12s %s\n", name+":",
					lipgloss.NewStyle().Foreground(lipgloss.Color("#50FA7B")).Render("healthy"))
			} else {
				msg := "unhealthy"
				if st.Error != "" {
					msg = st.Error
				}
				fmt.Fprintf(out, "  %-12s %s\n", name+":",
					errorStyle.Render(msg))
			}
		}
	}

	// Fleet.
	if deps.Fleet != nil {
		statuses := deps.Fleet.Status()
		healthy := 0
		for _, ws := range statuses {
			if ws.Healthy {
				healthy++
			}
		}
		fmt.Fprintf(out, "  %-12s %s\n", "fleet:",
			dimStyle.Render(fmt.Sprintf("%d/%d workers healthy", healthy, len(statuses))))
	}

	// Capabilities (chains, claude, fieldkit-mcp).
	fmt.Fprintln(out, dimStyle.Render("Capabilities:"))

	if deps.ChainsDir != "" && deps.ChainsCount > 0 {
		fmt.Fprintf(out, "  %-12s %s\n", "chains:",
			dimStyle.Render(fmt.Sprintf("%d autotron chains available", deps.ChainsCount)))
	} else {
		fmt.Fprintf(out, "  %-12s %s\n", "chains:",
			lipgloss.NewStyle().Foreground(lipgloss.Color("#FFB86C")).Render("not found (chain execution unavailable)"))
	}

	if deps.ClaudeCLI {
		fmt.Fprintf(out, "  %-12s %s\n", "claude CLI:",
			dimStyle.Render("available"))
	} else {
		fmt.Fprintf(out, "  %-12s %s\n", "claude CLI:",
			lipgloss.NewStyle().Foreground(lipgloss.Color("#FFB86C")).Render("not found (skills/solver unavailable)"))
	}

	if deps.FieldkitMCP {
		fmt.Fprintf(out, "  %-12s %s\n", "fieldkit-mcp:",
			dimStyle.Render("available"))
	} else {
		fmt.Fprintf(out, "  %-12s %s\n", "fieldkit-mcp:",
			lipgloss.NewStyle().Foreground(lipgloss.Color("#FFB86C")).Render("not found (solve command unavailable)"))
	}
}

func handleSlashCommand(out io.Writer, op *Operator, input string) {
	parts := strings.Fields(input)
	cmd := strings.ToLower(parts[0])

	switch cmd {
	case "/chains":
		fmt.Fprintln(out, dimStyle.Render("Fetching chains..."))
		// Shortcut — directly call the tool instead of going through LLM.
		result := dispatchListChains(op.deps)
		fmt.Fprintln(out, result)
	case "/sessions":
		result := dispatchListSessions(op.deps, `{"limit":10}`)
		fmt.Fprintln(out, result)
	case "/services":
		result := dispatchCheckServices(op.deps)
		fmt.Fprintln(out, result)
	case "/tier":
		if len(parts) < 2 {
			fmt.Fprintln(out, dimStyle.Render("Usage: /tier <smart|cheap>"))
			return
		}
		tier := parts[1]
		op.SetTier(tier)
		fmt.Fprintln(out, dimStyle.Render(fmt.Sprintf("Switched to %s tier.", tier)))
	default:
		fmt.Fprintln(out, dimStyle.Render(fmt.Sprintf("Unknown command: %s (type 'help' for commands)", cmd)))
	}
}
