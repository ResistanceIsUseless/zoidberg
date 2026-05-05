// doctor_cmd.go — TTY renderer for the system health check.
//
// All check logic lives in internal/health so it can be reused by the
// chat-mode capabilities handler. This file only handles lipgloss-styled
// output for terminal users.
package main

import (
	"fmt"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/health"
	"github.com/ResistanceIsUseless/zoidberg/internal/ui"
)

// runDoctor checks system health and prints a diagnostic report to TTY.
func runDoctor(configPath, dbPath string) error {
	fmt.Printf("%s %s\n\n",
		ui.BannerStyle.Render("Zoidberg Doctor"),
		ui.VersionStyle.Render("v"+version))

	// Load config (failure here is non-fatal — health.Check handles nil).
	cfg, _ := config.Load(configPath)

	// Run all checks. CLI doctor probes LLM providers (network calls);
	// the chat-mode equivalent skips those for latency reasons.
	report := health.Check(cfg, dbPath, version, health.CheckOptions{
		SkipLLMProbe: false,
		// CLI doctor is the deepest check the user runs by hand. Smoke
		// probe each tool with --version/--help so a corrupted binary
		// (e.g. macOS quarantine, broken dylib, partial install) is
		// caught here instead of mid-scan.
		SmokeProbe: true,
	})

	// Render each section to TTY using existing lipgloss styles.
	for _, section := range report.Sections {
		printSection(sectionStatusBadge(section.Status), section.Title)
		for _, item := range section.Items {
			printItem(item.Status, item.Label, item.Value)
			if item.Hint != "" {
				printHint(item.Hint)
			}
		}
		fmt.Println()
	}

	if report.AllOK() {
		fmt.Println(ui.SuccessStyle.Render("All core systems OK."))
	} else {
		fmt.Println(ui.WarnStyle.Render("Some components are missing or misconfigured. See details above."))
	}

	return nil
}

// sectionStatusBadge maps a health status string to the badge label
// expected by printSection (which uses uppercase legacy badges).
func sectionStatusBadge(status string) string {
	switch status {
	case health.StatusOK:
		return "OK"
	case health.StatusWarn:
		return "WARN"
	case health.StatusFail:
		return "FAIL"
	default:
		return "--"
	}
}

// ── Rendering helpers (unchanged from previous doctor_cmd.go) ─────────────

func printSection(status, title string) {
	var badge string
	switch status {
	case "OK":
		badge = ui.SuccessStyle.Render("[OK]")
	case "WARN":
		badge = ui.WarnStyle.Render("[WARN]")
	case "FAIL":
		badge = ui.ErrorStyle.Render("[FAIL]")
	default:
		badge = ui.VersionStyle.Render("[--]")
	}
	fmt.Printf("%s %s\n", badge, ui.HeaderStyle.Render(title))
}

func printItem(status, label, value string) {
	var icon string
	switch status {
	case health.StatusOK:
		icon = ui.SuccessStyle.Render("✓")
	case health.StatusFail:
		icon = ui.ErrorStyle.Render("✗")
	case health.StatusWarn:
		icon = ui.WarnStyle.Render("!")
	default:
		icon = " "
	}
	fmt.Printf("    %s %-16s %s\n", icon, label, value)
}

func printHint(hint string) {
	fmt.Printf("      %s %s\n", ui.VersionStyle.Render("→"), hint)
}
