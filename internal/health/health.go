// Package health provides system health checks shared by the CLI `doctor`
// command and the chat-mode capabilities handler.
//
// The package is intentionally rendering-agnostic: Check() returns a
// structured Report that callers format for their own surface (TTY with
// lipgloss for the CLI, markdown for chat). This avoids the previous
// duplication where chat-mode users had no way to ask "are you healthy?"
// because all the check logic lived in package main.
package health

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// ── Report types ───────────────────────────────────────────────────────────

// Status values used by both Section and Item. Ordered by severity so
// callers can pick the worst status across a Report cheaply.
const (
	StatusOK   = "ok"
	StatusInfo = "info"
	StatusWarn = "warn"
	StatusFail = "fail"
)

// Item is a single check result inside a Section.
type Item struct {
	Status string // ok | info | warn | fail
	Label  string // short identifier (e.g. "anthropic", "nuclei")
	Value  string // human-readable result (e.g. "claude-sonnet-4-6 (240ms)")
	Hint   string // optional remediation hint, empty if none
}

// Section groups related items (one section per subsystem).
type Section struct {
	Title  string // e.g. "LLM Providers"
	Status string // worst status across Items, or "info" if empty
	Items  []Item
}

// Report is the full output of Check(). It can be rendered to TTY,
// markdown, JSON, or any other surface.
type Report struct {
	Version  string
	Sections []Section
}

// AllOK reports whether every required section passed. Sections with
// Status == "info" or "warn" do not fail the overall check; only "fail"
// does. This matches the previous CLI behavior where missing optional
// security tools printed warnings without making the whole run fail.
func (r Report) AllOK() bool {
	for _, s := range r.Sections {
		if s.Status == StatusFail {
			return false
		}
	}
	return true
}

// ── Check entry point ─────────────────────────────────────────────────────

// CheckOptions controls which subsystems are probed. Zero value runs
// everything. Used by the chat-mode handler to skip slow checks (LLM
// probes hit the network) when the user just wants a quick status.
type CheckOptions struct {
	SkipLLMProbe bool   // skip live LLM provider probes (network calls)
	ChainsDir    string // explicit autotron chains dir; "" = auto-detect
	FleetPath    string // explicit fleet config path; "" = ~/.zoidberg/fleet.yaml
	SmokeProbe   bool   // exec each tool with --help to verify it actually runs
}

// Check runs every health probe against the given config and database
// path and returns a structured Report.
func Check(cfg *config.Config, dbPath, version string, opts CheckOptions) Report {
	report := Report{Version: version}

	report.Sections = append(report.Sections,
		checkLLM(cfg, opts.SkipLLMProbe),
		checkChains(opts.ChainsDir),
		checkTools(opts.SmokeProbe),
		checkChannels(cfg),
		checkFleet(opts.FleetPath),
		checkDatabase(dbPath),
	)

	return report
}

// ── Individual checks ─────────────────────────────────────────────────────

// checkLLM probes every configured LLM provider. SkipProbe avoids the
// network calls (used by chat-mode quick-doctor where latency matters).
func checkLLM(cfg *config.Config, skipProbe bool) Section {
	sec := Section{Title: "LLM Providers"}

	if cfg == nil {
		sec.Status = StatusFail
		sec.Items = []Item{{Status: StatusFail, Label: "config", Value: "no config loaded"}}
		return sec
	}

	router, err := llm.NewRouter(cfg)
	if err != nil {
		sec.Status = StatusFail
		sec.Items = []Item{{Status: StatusFail, Label: "router", Value: fmt.Sprintf("init failed: %v", err)}}
		return sec
	}

	if skipProbe {
		// Just report which tiers are configured without hitting the
		// network. Useful for chat where we want a fast response.
		tiers := router.GetEffectiveTierInfo()
		for _, t := range tiers {
			sec.Items = append(sec.Items, Item{
				Status: StatusInfo,
				Label:  t.Tier,
				Value:  fmt.Sprintf("%s/%s (not probed)", t.Provider, t.Model),
			})
		}
		sec.Status = StatusOK
		return sec
	}

	probes := router.ProbeProviders()
	anyFail := false
	for _, r := range probes {
		if r.OK {
			sec.Items = append(sec.Items, Item{
				Status: StatusOK,
				Label:  r.Provider,
				Value:  fmt.Sprintf("%s (%dms)", r.Model, r.Latency.Milliseconds()),
			})
			continue
		}
		errMsg := "unknown error"
		if r.Error != nil {
			errMsg = r.Error.Error()
			if len(errMsg) > 60 {
				errMsg = errMsg[:60] + "..."
			}
		}
		sec.Items = append(sec.Items, Item{
			Status: StatusFail,
			Label:  r.Provider,
			Value:  errMsg,
		})
		anyFail = true
	}

	// Append tier mapping so users see which provider serves which tier.
	tiers := router.GetEffectiveTierInfo()
	if len(tiers) > 0 {
		var parts []string
		for _, t := range tiers {
			parts = append(parts, fmt.Sprintf("%s=%s/%s", t.Tier, t.Provider, t.Model))
		}
		sec.Items = append(sec.Items, Item{
			Status: StatusInfo,
			Label:  "tiers",
			Value:  strings.Join(parts, "  "),
		})
	}

	if anyFail {
		sec.Status = StatusFail
	} else {
		sec.Status = StatusOK
	}
	return sec
}

// checkChains looks for the autotron chains directory next to the
// zoidberg checkout (sibling repo layout). Missing chains is a warning,
// not a failure — chains are optional.
func checkChains(override string) Section {
	sec := Section{Title: "Autotron Chains"}

	dir, found := resolveChainsDir(override)
	if !found {
		sec.Status = StatusWarn
		sec.Items = []Item{{
			Status: StatusWarn,
			Label:  "chains",
			Value:  "not found (chain execution unavailable)",
			Hint:   "Build autotron as a sibling directory, or pass --chains-dir",
		}}
		return sec
	}

	count := countChainFiles(dir)
	sec.Status = StatusOK
	sec.Items = []Item{{
		Status: StatusOK,
		Label:  "found",
		Value:  fmt.Sprintf("%s (%d chains)", dir, count),
	}}
	return sec
}

// checkTools verifies external CLI tools are on PATH. Core tools missing
// fails the check; security tools missing only warns (zoidberg gracefully
// skips unavailable tools at runtime).
//
// When smokeProbe is true, also exec each found tool with its help/version
// flag to detect "binary on PATH but actually broken" cases (corrupt
// install, dynamic-link failure, sandboxed exec). Each probe is bounded
// at 3s so a hung tool can't stall the doctor command.
func checkTools(smokeProbe bool) Section {
	sec := Section{Title: "External Tools"}

	type spec struct {
		name      string
		install   string   // remediation hint shown when missing
		core      bool     // true if missing this tool fails the section
		probeArgs []string // args for the smoke probe (e.g. ["--version"])
	}

	tools := []spec{
		// Core integration — required for solver / skill commands.
		{"claude", "npm install -g @anthropic-ai/claude-code", true, []string{"--version"}},
		{"fieldkit-mcp", "go install github.com/resistanceisuseless/fieldkit-mcp@latest", true, []string{"--help"}},
		// Security tools — optional; scans skip missing ones.
		{"nmap", "brew install nmap (or apt install nmap)", false, []string{"--version"}},
		{"nuclei", "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", false, []string{"-version"}},
		{"subfinder", "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", false, []string{"-version"}},
		{"httpx", "go install github.com/projectdiscovery/httpx/cmd/httpx@latest", false, []string{"-version"}},
		{"dnsx", "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest", false, []string{"-version"}},
		{"katana", "go install github.com/projectdiscovery/katana/cmd/katana@latest", false, []string{"-version"}},
		{"ffuf", "go install github.com/ffuf/ffuf/v2@latest", false, []string{"-V"}},
		{"naabu", "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest", false, []string{"-version"}},
	}

	anyCoreMissing := false
	for _, t := range tools {
		path, err := exec.LookPath(t.name)
		if err != nil {
			if t.core {
				sec.Items = append(sec.Items, Item{
					Status: StatusFail, Label: t.name, Value: "NOT FOUND", Hint: t.install,
				})
				anyCoreMissing = true
			} else {
				sec.Items = append(sec.Items, Item{
					Status: StatusWarn, Label: t.name, Value: "not found", Hint: t.install,
				})
			}
			continue
		}

		// Found on PATH.
		if !smokeProbe {
			sec.Items = append(sec.Items, Item{Status: StatusOK, Label: t.name, Value: path})
			continue
		}

		// Smoke-probe: exec with help/version flag and a 3s deadline.
		// A non-zero exit is OK — many tools exit 1 on --help. We only
		// care that the process actually ran and produced output.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		cmd := exec.CommandContext(ctx, path, t.probeArgs...)
		out, probeErr := cmd.CombinedOutput()
		cancel()

		switch {
		case ctx.Err() == context.DeadlineExceeded:
			label := t.name
			status := StatusWarn
			if t.core {
				status = StatusFail
				anyCoreMissing = true
			}
			sec.Items = append(sec.Items, Item{
				Status: status, Label: label,
				Value: fmt.Sprintf("hung on %s (>3s)", strings.Join(t.probeArgs, " ")),
				Hint:  "Tool is on PATH but unresponsive — check for stuck processes or broken install",
			})
		case probeErr != nil && len(out) == 0:
			// Non-zero exit AND no output — likely a real failure
			// (dyld error, missing shared library, etc).
			status := StatusWarn
			if t.core {
				status = StatusFail
				anyCoreMissing = true
			}
			sec.Items = append(sec.Items, Item{
				Status: status, Label: t.name,
				Value: fmt.Sprintf("smoke probe failed: %v", probeErr),
				Hint:  "Reinstall: " + t.install,
			})
		default:
			sec.Items = append(sec.Items, Item{
				Status: StatusOK, Label: t.name,
				Value: fmt.Sprintf("%s (probe ok)", path),
			})
		}
	}

	if anyCoreMissing {
		sec.Status = StatusFail
	} else {
		sec.Status = StatusOK
	}
	return sec
}

// checkChannels reports which messaging platforms are configured. None
// of these are required for zoidberg to function, so this section never
// returns StatusFail — only ok / info.
func checkChannels(cfg *config.Config) Section {
	sec := Section{Title: "Channels", Status: StatusOK}

	if cfg == nil {
		sec.Status = StatusInfo
		sec.Items = []Item{{Status: StatusInfo, Label: "config", Value: "no config loaded"}}
		return sec
	}

	// Discord.
	if cfg.Channels.Discord.Enabled {
		if cfg.Channels.Discord.BotToken == "" {
			sec.Items = append(sec.Items, Item{
				Status: StatusFail,
				Label:  "discord",
				Value:  "enabled but bot_token is empty",
				Hint:   "Set DISCORD_BOT_TOKEN in .env or channels.discord.bot_token",
			})
			sec.Status = StatusFail
		} else {
			chans := "DMs only"
			if len(cfg.Channels.Discord.AllowedChannels) > 0 {
				chans = fmt.Sprintf("%d channels", len(cfg.Channels.Discord.AllowedChannels))
			}
			sec.Items = append(sec.Items, Item{
				Status: StatusOK,
				Label:  "discord",
				Value:  fmt.Sprintf("enabled (%s, threads=%v)", chans, cfg.Channels.Discord.UseThreads),
			})
		}
	} else {
		sec.Items = append(sec.Items, Item{
			Status: StatusInfo,
			Label:  "discord",
			Value:  "not configured",
		})
	}

	// iMessage.
	if cfg.Channels.IMessage.Enabled {
		sec.Items = append(sec.Items, Item{
			Status: StatusOK,
			Label:  "imessage",
			Value:  fmt.Sprintf("enabled (BlueBubbles at %s)", cfg.Channels.IMessage.ServerURL),
		})
	} else {
		sec.Items = append(sec.Items, Item{
			Status: StatusInfo,
			Label:  "imessage",
			Value:  "not configured",
		})
	}

	// Slack.
	if cfg.Channels.Slack.Enabled {
		sec.Items = append(sec.Items, Item{
			Status: StatusOK,
			Label:  "slack",
			Value:  "enabled",
		})
	} else {
		sec.Items = append(sec.Items, Item{
			Status: StatusInfo,
			Label:  "slack",
			Value:  "not configured",
		})
	}

	return sec
}

// checkFleet reports whether a fleet config exists at the expected
// location. Fleet is optional; this never fails.
func checkFleet(override string) Section {
	sec := Section{Title: "Fleet", Status: StatusInfo}

	path := override
	if path == "" {
		home, _ := os.UserHomeDir()
		path = filepath.Join(home, ".zoidberg", "fleet.yaml")
	}

	if _, err := os.Stat(path); err != nil {
		sec.Items = []Item{{
			Status: StatusInfo,
			Label:  "fleet",
			Value:  fmt.Sprintf("not configured (%s not found)", path),
		}}
		return sec
	}

	sec.Status = StatusOK
	sec.Items = []Item{{
		Status: StatusOK,
		Label:  "fleet",
		Value:  fmt.Sprintf("config found: %s", path),
	}}
	return sec
}

// checkDatabase opens the database read-only and reports session count.
// Missing DB is informational — it'll be created on first scan.
func checkDatabase(dbPath string) Section {
	sec := Section{Title: "Database", Status: StatusInfo}

	if dbPath == "" {
		dbPath = "zoidberg.db"
	}

	if _, err := os.Stat(dbPath); err != nil {
		sec.Items = []Item{{
			Status: StatusInfo,
			Label:  "database",
			Value:  fmt.Sprintf("%s not found (will be created on first scan)", dbPath),
		}}
		return sec
	}

	db, err := store.New(dbPath, nil)
	if err != nil {
		sec.Status = StatusFail
		sec.Items = []Item{{
			Status: StatusFail,
			Label:  "database",
			Value:  fmt.Sprintf("cannot open %s: %v", dbPath, err),
		}}
		return sec
	}
	defer db.Close()

	sessions, _ := db.ListSessions("", 100)
	sec.Status = StatusOK
	sec.Items = []Item{{
		Status: StatusOK,
		Label:  "database",
		Value:  fmt.Sprintf("%s (%d sessions)", dbPath, len(sessions)),
	}}

	// Free-space check on the volume hosting the DB. We refuse to run
	// scans with <100MB free because SQLite can corrupt under ENOSPC.
	if free, total, ok := diskFreeBytes(dbPath); ok {
		const minFreeBytes = 100 * 1024 * 1024
		status := StatusOK
		hint := ""
		if free < minFreeBytes {
			status = StatusFail
			sec.Status = StatusFail
			hint = fmt.Sprintf("Free up at least %s on the volume hosting %s", humanBytes(minFreeBytes), dbPath)
		}
		sec.Items = append(sec.Items, Item{
			Status: status,
			Label:  "disk",
			Value:  fmt.Sprintf("%s free of %s", humanBytes(free), humanBytes(total)),
			Hint:   hint,
		})
	}

	return sec
}

// diskFreeBytes returns free and total bytes on the filesystem hosting
// path. Returns ok=false if the syscall fails (non-Unix, perms, etc).
func diskFreeBytes(path string) (free, total uint64, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, false
	}
	// Bavail is blocks available to non-root user; safer than Bfree.
	free = uint64(st.Bavail) * uint64(st.Bsize)
	total = uint64(st.Blocks) * uint64(st.Bsize)
	return free, total, true
}

// humanBytes formats bytes in a short human-readable form.
func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// ── Markdown renderer (used by chat-mode handler) ─────────────────────────

// Markdown renders the Report as Discord/Slack-friendly markdown. Uses
// emoji status badges that render in both platforms without code blocks.
func (r Report) Markdown() string {
	var b strings.Builder

	overall := "✅ All core systems OK"
	if !r.AllOK() {
		overall = "⚠️  Some components are missing or misconfigured"
	}
	fmt.Fprintf(&b, "**Zoidberg Doctor v%s** — %s\n\n", r.Version, overall)

	for _, s := range r.Sections {
		fmt.Fprintf(&b, "**%s** %s\n", s.Title, statusBadge(s.Status))
		for _, item := range s.Items {
			fmt.Fprintf(&b, "  %s `%s` — %s\n",
				itemBadge(item.Status), item.Label, item.Value)
			if item.Hint != "" {
				fmt.Fprintf(&b, "      → %s\n", item.Hint)
			}
		}
		b.WriteString("\n")
	}

	return strings.TrimSpace(b.String())
}

// statusBadge returns an emoji+text badge for a section header.
func statusBadge(s string) string {
	switch s {
	case StatusOK:
		return "✅"
	case StatusWarn:
		return "⚠️"
	case StatusFail:
		return "❌"
	default:
		return ""
	}
}

// itemBadge returns a single character badge for an item line.
func itemBadge(s string) string {
	switch s {
	case StatusOK:
		return "✓"
	case StatusFail:
		return "✗"
	case StatusWarn:
		return "!"
	default:
		return "·"
	}
}

// ── Chains directory resolver ─────────────────────────────────────────────

// resolveChainsDir locates the autotron chains directory. Mirrors the
// CLI's resolveAutotronChainsDir but lives here so the chat-mode handler
// doesn't need to import package main.
//
// Search order: explicit override → $AUTOTRON_CHAINS → ../autotron/chains
// → /opt/zoidberg/chains. First existing directory wins.
func resolveChainsDir(override string) (string, bool) {
	candidates := []string{}
	if override != "" {
		candidates = append(candidates, override)
	}
	if env := os.Getenv("AUTOTRON_CHAINS"); env != "" {
		candidates = append(candidates, env)
	}
	candidates = append(candidates, "../autotron/chains", "/opt/zoidberg/chains")

	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && info.IsDir() {
			return c, true
		}
	}
	return "", false
}

// countChainFiles returns the number of .yaml files in a directory.
// Returns 0 on any error — this is a display value, not a control flow.
func countChainFiles(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".yaml") {
			n++
		}
	}
	return n
}

