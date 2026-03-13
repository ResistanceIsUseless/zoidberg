// Zoidberg — Autonomous tool-chaining agent with multimodel routing
// and context compression.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
	"github.com/ResistanceIsUseless/zoidberg/internal/webui"
)

const version = "0.3.0"

func main() {
	var (
		target     string
		mode       string
		objective  string
		configPath string
		dbPath     string
		toolsDir   string
		webuiAddr  string
		cheapModel string
		smartModel string
		resumeID   string
		showVer    bool
		dryRun     bool
	)

	flag.StringVar(&target, "target", "", "Target to scan (domain, IP/CIDR, URL, or repo)")
	flag.StringVar(&mode, "mode", "", "Scan mode: bounty, ctf, pentest, recon, code_review")
	flag.StringVar(&objective, "objective", "", "Objective description")
	flag.StringVar(&configPath, "config", "config.yaml", "Path to config.yaml")
	flag.StringVar(&dbPath, "db", "", "SQLite database path (default: zoidberg.db)")
	flag.StringVar(&toolsDir, "tools-dir", "", "Override tool manifests directory")
	flag.StringVar(&webuiAddr, "webui", "", "Enable web UI on this address (e.g. :8080)")
	flag.StringVar(&cheapModel, "cheap-model", "", "Override cheap tier model")
	flag.StringVar(&smartModel, "smart-model", "", "Override smart tier model")
	flag.StringVar(&resumeID, "resume", "", "Resume a previous session (session ID, or 'latest')")
	flag.BoolVar(&showVer, "version", false, "Show version and exit")
	flag.BoolVar(&dryRun, "dry-run", false, "Show config and exit without running")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Zoidberg v%s — Autonomous tool-chaining agent\n\n", version)
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --target <target> [options]\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --resume <session-id|latest> [options]\n\n")
		fmt.Fprintf(os.Stderr, "Examples:\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --target example.com\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --target https://example.com --mode ctf --objective \"progress through levels\"\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --target 192.168.0.0/24 --mode pentest --webui :8080\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --resume latest\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --resume abc123-def456 --webui :8080\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
	}

	flag.Parse()

	if showVer {
		fmt.Printf("zoidberg v%s\n", version)
		os.Exit(0)
	}

	if target == "" && resumeID == "" {
		fmt.Fprintf(os.Stderr, "Error: --target or --resume is required\n\n")
		flag.Usage()
		os.Exit(1)
	}

	// Load config.
	cfg, err := config.Load(configPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// Apply CLI overrides.
	if mode != "" {
		cfg.Agent.DefaultMode = mode
	}
	if toolsDir != "" {
		cfg.Tools.Dir = toolsDir
	}
	if cheapModel != "" {
		if tc, ok := cfg.LLM.Tiers["cheap"]; ok {
			tc.Model = cheapModel
			cfg.LLM.Tiers["cheap"] = tc
		}
	}
	if smartModel != "" {
		if tc, ok := cfg.LLM.Tiers["smart"]; ok {
			tc.Model = smartModel
			cfg.LLM.Tiers["smart"] = tc
		}
	}
	if webuiAddr != "" {
		cfg.WebUI.Enabled = true
		cfg.WebUI.Listen = webuiAddr
	}

	// Initialize LLM router.
	router, err := llm.NewRouter(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize LLM router: %v", err)
	}

	// Initialize store.
	if dbPath == "" {
		dbPath = "zoidberg.db"
	}
	db, err := store.New(dbPath)
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	defer db.Close()

	// Initialize tool registry.
	registry, err := tools.NewRegistry(cfg.Tools.Dir)
	if err != nil {
		log.Fatalf("Failed to initialize tool registry: %v", err)
	}

	// Initialize runner and parser.
	runner := tools.NewRunner(cfg.Tools.AutoInstall)
	parser := tools.NewParserEngine()

	// ── Session: create new or resume existing ────────────────────────
	var sessionID string
	var resuming bool

	if resumeID != "" {
		// Resume an existing session.
		resuming = true

		if resumeID == "latest" {
			// Find most recent resumable session (paused or failed).
			sessions, err := db.ListSessions("", 10)
			if err != nil {
				log.Fatalf("Failed to list sessions: %v", err)
			}
			found := false
			for _, s := range sessions {
				if s.Status == "paused" || s.Status == "running" || s.Status == "failed" {
					resumeID = s.ID
					found = true
					break
				}
			}
			if !found {
				log.Fatalf("No resumable session found (paused, running, or failed)")
			}
		}

		session, err := db.GetSession(resumeID)
		if err != nil {
			log.Fatalf("Failed to load session %s: %v", resumeID, err)
		}

		sessionID = session.ID
		target = session.Target
		objective = session.Objective
		if mode == "" {
			mode = session.Mode
			cfg.Agent.DefaultMode = mode
		}

		// Mark as running again.
		if err := db.UpdateSessionStatus(sessionID, "running"); err != nil {
			log.Fatalf("Failed to update session status: %v", err)
		}

		fmt.Printf("Zoidberg v%s (RESUMING)\n", version)
		fmt.Printf("Session:     %s\n", sessionID)
		fmt.Printf("Target:      %s (%s)\n", target, agent.DetectTargetType(target))
		fmt.Printf("Mode:        %s\n", cfg.Agent.DefaultMode)
		fmt.Printf("Objective:   %s\n", objective)
		fmt.Printf("Iteration:   %d (resuming from here)\n", session.Iteration)
		fmt.Printf("Prior cost:  $%.4f (%d tokens)\n", session.TotalCost, session.TotalTokens)
		fmt.Printf("Database:    %s\n", dbPath)
		fmt.Printf("Tools:       %d manifests from %s\n", registry.ToolCount(), cfg.Tools.Dir)
		fmt.Println()
	} else {
		// New session.
		if objective == "" {
			objective = fmt.Sprintf("comprehensive %s analysis of %s", cfg.Agent.DefaultMode, target)
		}

		targetType := agent.DetectTargetType(target)

		var err error
		sessionID, err = db.CreateSession(target, cfg.Agent.DefaultMode, objective)
		if err != nil {
			log.Fatalf("Failed to create session: %v", err)
		}

		fmt.Printf("Zoidberg v%s\n", version)
		fmt.Printf("Target:      %s (%s)\n", target, targetType)
		fmt.Printf("Mode:        %s\n", cfg.Agent.DefaultMode)
		fmt.Printf("Objective:   %s\n", objective)
		fmt.Printf("Session:     %s\n", sessionID)
		fmt.Printf("Database:    %s\n", dbPath)
		fmt.Printf("Tools:       %d manifests from %s\n", registry.ToolCount(), cfg.Tools.Dir)
		fmt.Printf("Max iter:    %d\n", cfg.Agent.MaxIterations)
		fmt.Printf("Eval every:  %d iterations\n", cfg.Agent.SmartEvalInterval)
		fmt.Printf("Stagnation:  %d runs\n", cfg.Agent.StagnationThreshold)
		fmt.Println()
	}

	_ = resuming // reserved for future use (e.g. skip initial gap on resume)

	if dryRun {
		fmt.Println("Dry run — exiting.")
		os.Exit(0)
	}

	// Create agent.
	ag := agent.NewAgent(router, registry, runner, parser, db, cfg)

	// Handle graceful shutdown.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		fmt.Printf("\nReceived %s — stopping agent gracefully...\n", sig)
		cancel()
	}()

	// Start web UI server or CLI event logger.
	// Both consume the Events channel, so only one can be active.
	if cfg.WebUI.Enabled {
		uiSrv := webui.NewServer(db, registry, ag, cfg)
		uiSrv.SetSession(sessionID)
		uiSrv.SetCancelFunc(cancel)
		uiSrv.StartAsync(cfg.WebUI.Listen)
		fmt.Printf("Web UI:      http://%s\n", cfg.WebUI.Listen)
	} else {
		go logEvents(ag.Events)
	}

	// Run the agent loop.
	fmt.Println("Starting agent loop...")
	fmt.Println(strings.Repeat("─", 60))
	if err := ag.Run(ctx, sessionID); err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Println("\nAgent stopped by user.")
		} else {
			log.Fatalf("Agent failed: %v", err)
		}
	}

	// Print summary.
	session, err := db.GetSession(sessionID)
	if err == nil {
		fmt.Println(strings.Repeat("─", 60))
		fmt.Printf("\nSession complete:\n")
		fmt.Printf("  Iterations: %d\n", session.Iteration)
		fmt.Printf("  Status:     %s\n", session.Status)
		fmt.Printf("  Cost:       $%.4f\n", session.TotalCost)
		fmt.Printf("  Tokens:     %d\n", session.TotalTokens)

		counts, _ := db.GetEntityCounts(sessionID)
		if len(counts) > 0 {
			fmt.Printf("\nFindings:\n")
			for _, c := range counts {
				fmt.Printf("  %s: %d\n", c.EntityType, c.Count)
			}
		}
	}
}

// logEvents drains the agent event channel and prints to stdout.
func logEvents(events chan agent.Event) {
	for ev := range events {
		switch ev.Type {
		case "iteration_start":
			if d, ok := ev.Data.(agent.EventIterationStart); ok {
				fmt.Printf("\n[iter %d] Gap: %s\n", d.Iteration, d.Gap)
			}
		case "tool_selected":
			if d, ok := ev.Data.(agent.EventToolSelected); ok {
				fmt.Printf("  Tool: %s — %s\n", d.Tool, d.Reason)
			}
		case "tool_complete":
			if d, ok := ev.Data.(agent.EventToolComplete); ok {
				fmt.Printf("  Completed in %dms (exit %d)\n", d.DurationMs, d.ExitCode)
			}
		case "findings_new":
			if d, ok := ev.Data.(agent.EventFindingsNew); ok {
				fmt.Printf("  New findings: %d", d.Count)
				if len(d.Types) > 0 {
					parts := make([]string, 0, len(d.Types))
					for t, c := range d.Types {
						parts = append(parts, fmt.Sprintf("%s=%d", t, c))
					}
					fmt.Printf(" (%s)", strings.Join(parts, ", "))
				}
				fmt.Println()
			}
		case "analysis":
			if d, ok := ev.Data.(agent.EventAnalysis); ok {
				if d.Done {
					fmt.Printf("  Analysis: DONE — %s\n", d.Reason)
				} else {
					fmt.Printf("  Analysis: continue — %s\n", d.Reason)
				}
			}
		case "cost_update":
			if d, ok := ev.Data.(agent.EventCostUpdate); ok {
				fmt.Printf("  Cost: $%.4f (%d tokens)\n", d.SessionTotal, d.Tokens)
			}
		case "done":
			if d, ok := ev.Data.(agent.EventDone); ok {
				fmt.Printf("\nDone: %s (after %d iterations)\n", d.Reason, d.Iterations)
			}
		case "error":
			if d, ok := ev.Data.(agent.EventError); ok {
				if d.Tool != "" {
					fmt.Printf("  ERROR [%s]: %s\n", d.Tool, d.Message)
				} else {
					fmt.Printf("  ERROR: %s\n", d.Message)
				}
			}
		}
	}
}
