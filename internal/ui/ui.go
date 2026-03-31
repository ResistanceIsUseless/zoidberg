// Package ui provides styled terminal output for Zoidberg using charmbracelet/lipgloss.
//
// All terminal styling is centralized here so that main.go, eval.go, and
// other entry points only call high-level functions instead of mixing
// fmt.Printf with ANSI escape codes.
package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/lipgloss"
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

const lobsterArt = `
    (\/)
   (o.o)    
  _/   \_
 / |   | \
(_/|   |\_)
   |_ _|
   (___)`

// Banner prints the Zoidberg startup banner with ASCII lobster.
func Banner(version string) string {
	art := BannerStyle.Render(lobsterArt)
	title := BannerStyle.Render("ZOIDBERG") + " " + VersionStyle.Render("v"+version)
	tagline := VersionStyle.Render("  Why not Zoidberg?")
	return art + "\n" + title + "\n" + tagline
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
	lobster := LobsterFrame()
	t := ToolStyle.Render(tool)
	r := ReasonStyle.Render(reason)
	return fmt.Sprintf("  %s %s %s %s", lobster, LabelStyle.Render("Tool:"), t, r)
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
func ToolTimeout(tool string, args map[string]string, timeoutSec int) string {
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

	// Advice
	b.WriteString(fmt.Sprintf("  %s The agent will try a different approach. If this keeps happening:\n",
		HeaderStyle.Render("Tip:")))
	b.WriteString(fmt.Sprintf("  %s Reduce scope     %s\n",
		IterStyle.Render("1."),
		ReasonStyle.Render("e.g. scan a single host instead of a /24 subnet")))
	b.WriteString(fmt.Sprintf("  %s Use a faster mode %s\n",
		IterStyle.Render("2."),
		ReasonStyle.Render("e.g. --flags '-T4 --top-ports 100' instead of full pentest preset")))
	b.WriteString(fmt.Sprintf("  %s Increase timeout  %s\n",
		IterStyle.Render("3."),
		ReasonStyle.Render(fmt.Sprintf("edit tools/%s.yaml → timeout: %d (currently %d)",
			tool, timeoutSec+300, timeoutSec))))

	return b.String()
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
func SessionSummary(iterations int, status string, cost float64, tokens int, findings map[string]int) string {
	var b strings.Builder

	b.WriteString(HeaderStyle.Render("Session Complete") + "\n")
	b.WriteString(KV("Iterations", fmt.Sprintf("%d", iterations)) + "\n")

	statusStr := status
	switch status {
	case "completed", "done":
		statusStr = SuccessStyle.Render(status)
	case "failed":
		statusStr = ErrorStyle.Render(status)
	default:
		statusStr = WarnStyle.Render(status)
	}
	b.WriteString(LabelStyle.Render("Status:") + " " + statusStr + "\n")
	b.WriteString(KV("Cost", fmt.Sprintf("$%.4f", cost)) + "\n")
	b.WriteString(KV("Tokens", fmt.Sprintf("%d", tokens)) + "\n")

	if len(findings) > 0 {
		b.WriteString("\n" + HeaderStyle.Render("Findings") + "\n")
		for entityType, count := range findings {
			b.WriteString(fmt.Sprintf("  %s %s\n",
				FindingStyle.Render(fmt.Sprintf("%4d", count)),
				ValueStyle.Render(entityType)))
		}
	}

	return SummaryBoxStyle.Render(b.String())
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
func StartupInfo(version, target, targetType, mode, objective, sessionID, dbPath, toolsDir string, toolCount, maxIter, evalInterval, stagnation int) string {
	var b strings.Builder

	b.WriteString(Banner(version))
	b.WriteString("\n")
	b.WriteString(KV("Target", target+" ("+targetType+")") + "\n")
	b.WriteString(KV("Mode", mode) + "\n")
	b.WriteString(KV("Objective", objective) + "\n")
	b.WriteString(KV("Session", sessionID) + "\n")
	b.WriteString(KV("Database", dbPath) + "\n")
	b.WriteString(KV("Tools", fmt.Sprintf("%d manifests from %s", toolCount, toolsDir)) + "\n")
	b.WriteString(KV("Max iter", fmt.Sprintf("%d", maxIter)) + "\n")
	b.WriteString(KV("Eval every", fmt.Sprintf("%d iterations", evalInterval)) + "\n")
	b.WriteString(KV("Stagnation", fmt.Sprintf("%d runs", stagnation)) + "\n")

	return b.String()
}

// ResumeInfo prints the styled resume block.
func ResumeInfo(version, sessionID, target, targetType, mode, objective, dbPath, toolsDir string, iteration int, priorCost float64, priorTokens, toolCount int) string {
	var b strings.Builder

	b.WriteString(Banner(version))
	b.WriteString("\n")
	b.WriteString(WarnStyle.Render("  RESUMING SESSION") + "\n")
	b.WriteString(KV("Session", sessionID) + "\n")
	b.WriteString(KV("Target", target+" ("+targetType+")") + "\n")
	b.WriteString(KV("Mode", mode) + "\n")
	b.WriteString(KV("Objective", objective) + "\n")
	b.WriteString(KV("Iteration", fmt.Sprintf("%d (resuming from here)", iteration)) + "\n")
	b.WriteString(KV("Prior cost", fmt.Sprintf("$%.4f (%d tokens)", priorCost, priorTokens)) + "\n")
	b.WriteString(KV("Database", dbPath) + "\n")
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
