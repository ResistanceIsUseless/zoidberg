// Zoidberg — Autonomous tool-chaining agent with multimodel routing
// and context compression.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
	"github.com/ResistanceIsUseless/zoidberg/internal/channel"
	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/pipeline"
	"github.com/ResistanceIsUseless/zoidberg/internal/ratelimit"
	"github.com/ResistanceIsUseless/zoidberg/internal/reporting"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/store/assetgraph"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
	"github.com/ResistanceIsUseless/zoidberg/internal/ui"
	"github.com/ResistanceIsUseless/zoidberg/internal/webui"
	"github.com/ResistanceIsUseless/zoidberg/internal/wizard"
)

const version = "0.4.0"

// PromptExtraction is the structured output the LLM returns when parsing
// a natural language prompt into target/mode/objective fields.
type PromptExtraction struct {
	Target    string `json:"target"    description:"The primary target: domain, URL, IP/CIDR, or repo URL"`
	Mode      string `json:"mode"      description:"One of: bounty, ctf, pentest, recon, code_review"`
	Objective string `json:"objective" description:"A concise objective description summarizing the user's intent"`
}

// channelFlags is a multi-value string flag for --channel discord --channel slack.
type channelFlags []string

func (cf *channelFlags) String() string { return strings.Join(*cf, ",") }
func (cf *channelFlags) Set(v string) error {
	*cf = append(*cf, v)
	return nil
}

func main() {
	// ── Subcommand handling (before flag parsing) ────────────────
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "setup", "wizard":
			configPath := "config.yaml"
			if len(os.Args) > 2 {
				configPath = os.Args[2]
			}
			if err := wizard.Run(configPath); err != nil {
				log.Fatalf("Setup failed: %v", err)
			}
			os.Exit(0)
		case "report":
			reportFlags := flag.NewFlagSet("report", flag.ExitOnError)
			reportDB := reportFlags.String("db", "", "SQLite database path (default: zoidberg.db)")
			reportDir := reportFlags.String("out", ".", "Output directory for the report")
			reportFlags.Parse(os.Args[2:])
			sessionID := "latest"
			if reportFlags.NArg() > 0 {
				sessionID = reportFlags.Arg(0)
			}
			if err := runReportGenerator(sessionID, *reportDir, *reportDB); err != nil {
				log.Fatalf("Report generation failed: %v", err)
			}
			os.Exit(0)
		case "eval":
			// Parse eval-specific flags.
			evalFlags := flag.NewFlagSet("eval", flag.ExitOnError)
			evalProvider := evalFlags.String("provider", "", "Only test this provider")
			evalQuick := evalFlags.Bool("quick", false, "1 probe per category (fast smoke test)")
			evalSetBest := evalFlags.Bool("set-best", false, "Print best model recommendation")
			evalConfig := evalFlags.String("config", "config.yaml", "Path to config.yaml")
			evalFlags.Parse(os.Args[2:])
			if err := runEval(*evalConfig, *evalProvider, *evalQuick, *evalSetBest); err != nil {
				log.Fatalf("Eval failed: %v", err)
			}
			os.Exit(0)
		case "status":
			// Parse status-specific flags.
			statusFlags := flag.NewFlagSet("status", flag.ExitOnError)
			statusDB := statusFlags.String("db", "", "SQLite database path (default: zoidberg.db)")
			statusFlags.Parse(os.Args[2:])
			sessionID := "latest"
			if statusFlags.NArg() > 0 {
				sessionID = statusFlags.Arg(0)
			}
			if err := runStatus(sessionID, *statusDB); err != nil {
				log.Fatalf("Status failed: %v", err)
			}
			os.Exit(0)
		case "coverage":
			covFlags := flag.NewFlagSet("coverage", flag.ExitOnError)
			covDB := covFlags.String("db", "", "SQLite database path (default: zoidberg.db)")
			covConfig := covFlags.String("config", "config.yaml", "Path to config.yaml")
			covFlags.Parse(os.Args[2:])
			sessionID := "latest"
			if covFlags.NArg() > 0 {
				sessionID = covFlags.Arg(0)
			}
			if err := runCoverage(sessionID, *covDB, *covConfig); err != nil {
				log.Fatalf("Coverage failed: %v", err)
			}
			os.Exit(0)
		case "validate":
			valFlags := flag.NewFlagSet("validate", flag.ExitOnError)
			valConfig := valFlags.String("config", "config.yaml", "Path to config.yaml")
			valFlags.Parse(os.Args[2:])
			if err := runValidate(*valConfig); err != nil {
				log.Fatalf("Validate failed: %v", err)
			}
			os.Exit(0)
		case "graph":
			graphFlags := flag.NewFlagSet("graph", flag.ExitOnError)
			graphConfig := graphFlags.String("config", "config.yaml", "Path to config.yaml")
			graphCypher := graphFlags.String("cypher", "", "Cypher query to execute")
			graphFormat := graphFlags.String("format", "table", "Output format: table or json")
			graphFlags.Parse(os.Args[2:])
			// Allow query as positional arg if --cypher not used.
			if *graphCypher == "" && graphFlags.NArg() > 0 {
				*graphCypher = graphFlags.Arg(0)
			}
			if err := runGraph(*graphConfig, *graphCypher, *graphFormat); err != nil {
				log.Fatalf("Graph query failed: %v", err)
			}
			os.Exit(0)
		case "stage":
			stageFlags := flag.NewFlagSet("stage", flag.ExitOnError)
			stageConfig := stageFlags.String("config", "config.yaml", "Path to config.yaml")
			stageRun := stageFlags.String("run", "", "Stage ID to inspect (e.g. subdomain, ip_host)")
			stageTarget := stageFlags.String("target", "", "Target for the stage (informational)")
			stageFlags.Parse(os.Args[2:])
			// Allow stage ID as positional arg.
			if *stageRun == "" && stageFlags.NArg() > 0 {
				*stageRun = stageFlags.Arg(0)
			}
			if err := runStage(*stageConfig, *stageRun, *stageTarget); err != nil {
				log.Fatalf("Stage failed: %v", err)
			}
			os.Exit(0)
		case "objective":
			objFlags := flag.NewFlagSet("objective", flag.ExitOnError)
			objConfig := objFlags.String("config", "config.yaml", "Path to config.yaml")
			objShow := objFlags.String("show", "", "Objective name or ID to display")
			objFile := objFlags.String("file", "", "Path to objective YAML file")
			objFlags.Parse(os.Args[2:])
			// Allow name as positional arg.
			if *objShow == "" && *objFile == "" && objFlags.NArg() > 0 {
				*objShow = objFlags.Arg(0)
			}
			if err := runObjective(*objConfig, *objFile, *objShow); err != nil {
				log.Fatalf("Objective failed: %v", err)
			}
			os.Exit(0)
		case "session":
			if len(os.Args) < 3 {
				fmt.Fprintln(os.Stderr, "Usage: zoidberg session <start|list|resume>")
				os.Exit(1)
			}
			switch os.Args[2] {
			case "start":
				sessFlags := flag.NewFlagSet("session start", flag.ExitOnError)
				sessScope := sessFlags.String("scope", "", "Path to engagement scope YAML")
				sessDB := sessFlags.String("db", "", "SQLite database path")
				sessFlags.Parse(os.Args[3:])
				name := ""
				if sessFlags.NArg() > 0 {
					name = sessFlags.Arg(0)
				}
				if err := runSessionStart(name, *sessScope, *sessDB); err != nil {
					log.Fatalf("Session start failed: %v", err)
				}
			case "list":
				sessFlags := flag.NewFlagSet("session list", flag.ExitOnError)
				sessDB := sessFlags.String("db", "", "SQLite database path")
				sessFlags.Parse(os.Args[3:])
				if err := runSessionList(*sessDB); err != nil {
					log.Fatalf("Session list failed: %v", err)
				}
			case "resume":
				sessFlags := flag.NewFlagSet("session resume", flag.ExitOnError)
				sessDB := sessFlags.String("db", "", "SQLite database path")
				sessFlags.Parse(os.Args[3:])
				nameOrID := ""
				if sessFlags.NArg() > 0 {
					nameOrID = sessFlags.Arg(0)
				}
				if err := runSessionResume(nameOrID, *sessDB); err != nil {
					log.Fatalf("Session resume failed: %v", err)
				}
			default:
				fmt.Fprintf(os.Stderr, "Unknown session subcommand: %s\n", os.Args[2])
				os.Exit(1)
			}
			os.Exit(0)
		case "scope":
			scopeFlags := flag.NewFlagSet("scope", flag.ExitOnError)
			scopeFile := scopeFlags.String("scope", "", "Path to scope YAML")
			scopeFlags.Parse(os.Args[2:])
			if len(os.Args) > 2 && os.Args[2] == "check" {
				checkFlags := flag.NewFlagSet("scope check", flag.ExitOnError)
				checkScope := checkFlags.String("scope", "", "Path to scope YAML")
				checkFlags.Parse(os.Args[3:])
				target := ""
				if checkFlags.NArg() > 0 {
					target = checkFlags.Arg(0)
				}
				sf := *checkScope
				if sf == "" {
					sf = *scopeFile
				}
				if err := runScopeCheck(sf, target); err != nil {
					log.Fatalf("Scope check failed: %v", err)
				}
				os.Exit(0)
			}
			fmt.Fprintln(os.Stderr, "Usage: zoidberg scope check <target> --scope <path>")
			os.Exit(1)
		case "audit":
			if len(os.Args) < 3 {
				fmt.Fprintln(os.Stderr, "Usage: zoidberg audit <verify|export>")
				os.Exit(1)
			}
			switch os.Args[2] {
			case "verify":
				verifyFlags := flag.NewFlagSet("audit verify", flag.ExitOnError)
				verifyFlags.Parse(os.Args[3:])
				path := ""
				if verifyFlags.NArg() > 0 {
					path = verifyFlags.Arg(0)
				}
				if err := runAuditVerify(path); err != nil {
					log.Fatalf("Audit verify failed: %v", err)
				}
			case "export":
				exportFlags := flag.NewFlagSet("audit export", flag.ExitOnError)
				exportFormat := exportFlags.String("format", "markdown", "Output format (markdown)")
				exportFlags.Parse(os.Args[3:])
				path := ""
				if exportFlags.NArg() > 0 {
					path = exportFlags.Arg(0)
				}
				if err := runAuditExport(path, *exportFormat); err != nil {
					log.Fatalf("Audit export failed: %v", err)
				}
			default:
				fmt.Fprintf(os.Stderr, "Unknown audit subcommand: %s\n", os.Args[2])
				os.Exit(1)
			}
			os.Exit(0)
		case "solve":
			solveFlags := flag.NewFlagSet("solve", flag.ExitOnError)
			solveTarget := solveFlags.String("target", "", "Target domain, IP, or URL")
			solveScope := solveFlags.String("scope", "", "Path to engagement scope YAML")
			solveGoal := solveFlags.String("goal", "", "Goal for the solver session")
			solveBudgetUSD := solveFlags.Float64("budget-usd", 5.0, "Max USD budget")
			solveBudgetTokens := solveFlags.Int("budget-tokens", 500000, "Max token budget")
			solveBudgetCalls := solveFlags.Int("budget-tool-calls", 200, "Max tool calls")
			solveBudgetWall := solveFlags.String("budget-wall-clock", "30m", "Max wall clock duration")
			solveFlags.Parse(os.Args[2:])
			// Allow goal as positional arg.
			goal := *solveGoal
			if goal == "" && solveFlags.NArg() > 0 {
				goal = solveFlags.Arg(0)
			}
			if goal == "" || *solveTarget == "" {
				fmt.Fprintln(os.Stderr, "Usage: zoidberg solve --goal <goal> --target <target> [--scope <path>] [--budget-usd N]")
				os.Exit(1)
			}
			if err := runSolve(goal, *solveTarget, *solveScope, *solveBudgetUSD, *solveBudgetTokens, *solveBudgetCalls, *solveBudgetWall); err != nil {
				log.Fatalf("Solve failed: %v", err)
			}
			os.Exit(0)
		case "fleet":
			if len(os.Args) < 3 || os.Args[2] == "status" {
				if err := runFleetStatus(); err != nil {
					log.Fatalf("Fleet status failed: %v", err)
				}
				os.Exit(0)
			}
			fmt.Fprintln(os.Stderr, "Usage: zoidberg fleet status")
			os.Exit(1)
		case "run":
			runFlags := flag.NewFlagSet("run", flag.ExitOnError)
			runTarget := runFlags.String("target", "", "Target domain, IP, or URL")
			runScope := runFlags.String("scope", "", "Path to engagement scope YAML")
			runProfile := runFlags.String("profile", "", "Task profile for model routing")
			runFlags.Parse(os.Args[2:])
			nameOrPath := ""
			if runFlags.NArg() > 0 {
				nameOrPath = runFlags.Arg(0)
			}
			if nameOrPath == "" {
				fmt.Fprintln(os.Stderr, "Usage: zoidberg run <skill-or-chain> [--target <target>] [--scope <path>]")
				os.Exit(1)
			}
			if err := runRun(nameOrPath, *runTarget, *runScope, *runProfile); err != nil {
				log.Fatalf("Run failed: %v", err)
			}
			os.Exit(0)
		}
	}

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
		quick      bool
		agentMode  bool
		channels   channelFlags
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
	flag.BoolVar(&quick, "quick", false, "Quick mode: signal-driven triage instead of exhaustive enumeration")
	flag.BoolVar(&agentMode, "agent", false, "Start in agent mode: listen on configured channels for scan commands")
	flag.Var(&channels, "channel", "Enable a messaging channel (discord, slack); may be repeated")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Zoidberg v%s — Autonomous tool-chaining agent\n\n", version)
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "  zoidberg \"<natural language prompt>\"       Describe what you want (auto-extracts target/mode)\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --target <target> [options]       Start a new scan with explicit flags\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --quick --target <target>         Quick triage: fast sweep + drill into interesting findings\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --resume <session-id|latest>      Resume a session\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --agent [--channel discord|slack|imessage]  Listen for chat commands (agent mode)\n")
		fmt.Fprintf(os.Stderr, "  zoidberg setup [config.yaml]               Run the setup wizard\n")
		fmt.Fprintf(os.Stderr, "  zoidberg report [session-id] [--db path] [--out dir]  Generate a report\n")
		fmt.Fprintf(os.Stderr, "  zoidberg eval [--provider X] [--quick]     Benchmark models and pick the best\n")
		fmt.Fprintf(os.Stderr, "  zoidberg status [session-id|latest]        Show session status, LLM stats, errors\n")
		fmt.Fprintf(os.Stderr, "  zoidberg coverage [session-id] [--config path]  Show pipeline stage coverage\n")
		fmt.Fprintf(os.Stderr, "  zoidberg validate [--config path]          Validate pipeline spec vs tool manifests\n")
		fmt.Fprintf(os.Stderr, "  zoidberg graph --cypher 'MATCH ...'        Run a Cypher query against the asset graph\n")
		fmt.Fprintf(os.Stderr, "  zoidberg stage --run <stage-id>            Inspect a pipeline stage (tools, assets)\n")
		fmt.Fprintf(os.Stderr, "  zoidberg objective [name|--file path]      Display an objective's configuration\n")
		fmt.Fprintf(os.Stderr, "  zoidberg session start <name> --scope <path>  Create a new engagement\n")
		fmt.Fprintf(os.Stderr, "  zoidberg session list                     List all sessions\n")
		fmt.Fprintf(os.Stderr, "  zoidberg session resume <name|id>         Resume a session\n")
		fmt.Fprintf(os.Stderr, "  zoidberg scope check <target> --scope <path>  Check target against scope\n")
		fmt.Fprintf(os.Stderr, "  zoidberg audit verify <file>              Verify audit chain integrity\n")
		fmt.Fprintf(os.Stderr, "  zoidberg audit export <file> [--format md]  Export audit log as markdown\n")
		fmt.Fprintf(os.Stderr, "  zoidberg run <skill-or-chain> [--target <t>]  Run a skill or chain\n")
		fmt.Fprintf(os.Stderr, "  zoidberg solve --goal <goal> --target <t>    Goal-directed solver with budget\n")
		fmt.Fprintf(os.Stderr, "  zoidberg fleet status                       Show fleet worker health\n\n")
		fmt.Fprintf(os.Stderr, "Examples:\n")
		fmt.Fprintf(os.Stderr, "  zoidberg \"do recon on example.com and find vulnerabilities on related endpoints\"\n")
		fmt.Fprintf(os.Stderr, "  zoidberg \"See how far you can get on the Natas CTF at https://overthewire.org/wargames/natas/\"\n")
		fmt.Fprintf(os.Stderr, "  zoidberg \"do a network penetration test of 192.168.0.0/24\"\n")
		fmt.Fprintf(os.Stderr, "  zoidberg \"review the source code at https://github.com/org/repo for p0/p1 bugs\"\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --quick --target example.com\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --quick --target 192.168.0.1 --mode pentest\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --target example.com --mode recon\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --target 192.168.0.0/24 --mode pentest --webui :8080\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --resume latest\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --agent --channel discord\n")
		fmt.Fprintf(os.Stderr, "  zoidberg --agent --channel discord --channel slack\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
	}

	flag.Parse()

	if showVer {
		fmt.Printf("zoidberg v%s\n", version)
		os.Exit(0)
	}

	// ── Natural language prompt mode ─────────────────────────────
	// Remaining positional args (after flags) are joined as the prompt.
	prompt := strings.TrimSpace(strings.Join(flag.Args(), " "))

	if target == "" && resumeID == "" && prompt == "" && !agentMode {
		fmt.Fprintf(os.Stderr, "Error: provide a prompt, --target, --resume, or --agent\n\n")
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

	// Apply quick mode overrides — must come after all other config overrides
	// since it sets specific values that shouldn't be further changed.
	if quick {
		cfg.Agent.Quick = true
		cfg.ApplyQuickOverrides()
	}

	// Initialize LLM router.
	router, err := llm.NewRouter(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize LLM router: %v", err)
	}

	// ── Extract target/mode/objective from natural language prompt ──
	if prompt != "" && target == "" {
		fmt.Print(ui.PromptInfo(version, prompt, "", ""))

		extracted, err := extractFromPrompt(context.Background(), router, prompt)
		if err != nil {
			log.Fatalf("Failed to parse prompt: %v", err)
		}

		target = extracted.Target
		if mode == "" {
			mode = extracted.Mode
			cfg.Agent.DefaultMode = mode
		}
		// Use the full original prompt as the objective — it preserves
		// nuance that a summary might lose.
		objective = prompt

		fmt.Print(ui.PromptExtracted(target, mode))
		fmt.Println()

		// Natural language quick mode detection — if the user says "quick scan",
		// "quick check", "fast recon", or "triage", auto-enable quick mode.
		if !quick {
			lowerPrompt := strings.ToLower(prompt)
			quickPatterns := []string{"quick scan", "quick check", "fast recon", "fast scan", "triage"}
			for _, p := range quickPatterns {
				if strings.Contains(lowerPrompt, p) {
					quick = true
					cfg.Agent.Quick = true
					cfg.ApplyQuickOverrides()
					break
				}
			}
		}
	}

	// Initialize store.
	if dbPath == "" {
		dbPath = "zoidberg.db"
	}
	db, err := store.New(dbPath, &cfg.GraphStore)
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	defer db.Close()

	// Initialize tool registry.
	registry, err := tools.NewRegistry(cfg.Tools.Dir)
	if err != nil {
		log.Fatalf("Failed to initialize tool registry: %v", err)
	}

	// Initialize runner with rate limiting and parser.
	runner := tools.NewRunner(cfg.Tools.AutoInstall)

	// Wire up tool rate limiting to prevent parallel runs from killing the network.
	toolRLCfg := &ratelimit.ToolRateLimitConfig{
		MaxConcurrentTools: cfg.RateLimits.Tools.MaxConcurrentTools,
		GlobalCooldownMs:   cfg.RateLimits.Tools.GlobalCooldownMs,
		PerToolCooldownMs:  cfg.RateLimits.Tools.PerToolCooldownMs,
		HeavyToolLimit:     cfg.RateLimits.Tools.HeavyToolLimit,
	}
	runner.SetLimiter(ratelimit.NewToolLimiter(toolRLCfg))

	// Wire wordlist config for path resolution (category names → absolute paths).
	runner.SetWordlistConfig(&cfg.Tools.Wordlists)

	parser := tools.NewParserEngine()

	// Initialize asset graph store (Neo4j) if configured.
	// This is separate from the EntityStore — it serves the domain-specific
	// ASM model for reports and pipeline coverage tracking.
	var graphStore *assetgraph.Store
	var pipeSpec *pipeline.Spec
	if cfg.GraphStore.Backend == "neo4j" && cfg.GraphStore.Neo4j.URI != "" {
		gs, err := assetgraph.New(cfg.GraphStore.Neo4j)
		if err != nil {
			log.Printf("[startup] Asset graph store (Neo4j) unavailable: %v", err)
			log.Printf("[startup] Continuing with SQLite only — graph features disabled")
		} else {
			graphStore = gs
			defer graphStore.Close()
			log.Printf("[startup] Asset graph store connected: %s", cfg.GraphStore.Neo4j.URI)
		}
	}

	// Create dual-write fan-out layer: routes findings to SQLite + Neo4j.
	writer := store.NewWriter(db, graphStore)
	defer writer.Close()

	// Wire per-tool graph emitters so raw tool output gets richer Neo4j writes.
	writer.SetEmitterRegistry(assetgraph.DefaultRegistry())

	// Handle graceful shutdown (shared by all modes).
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// cancelDecision carries the user's choice from the interactive cancel
	// prompt back to the main goroutine. Sent exactly once when the agent
	// is cancelled via SIGINT. Values: "y", "n", "force", or "" (SIGTERM).
	cancelDecision := make(chan string, 1)

	// statusBar is declared here (before the signal handler goroutine) so
	// the handler can stop/restart it for the interactive cancel prompt.
	// It is initialized later, after the agent is created.
	var statusBar *ui.StatusBar

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// Signal handler goroutine: first SIGINT triggers interactive prompt,
	// second SIGINT during prompt forces immediate exit.
	go func() {
		sig := <-sigCh // First signal.

		// SIGTERM always does immediate graceful shutdown.
		if sig == syscall.SIGTERM {
			fmt.Printf("\nReceived %s — stopping gracefully...\n", sig)
			cancelDecision <- ""
			cancel()
			return
		}

		// SIGINT — interactive prompt (only if status bar is active = CLI mode).
		if statusBar == nil {
			// WebUI mode or pre-statusBar: no interactive prompt, just cancel.
			fmt.Printf("\nReceived %s — stopping gracefully...\n", sig)
			cancelDecision <- "n"
			cancel()
			return
		}

		// Stop the status bar so we can read stdin cleanly.
		statusBar.Stop()
		log.SetOutput(os.Stderr)

		fmt.Print(ui.CancelPrompt())
		fmt.Print(" ")

		// Set up a second-SIGINT handler that forces exit during prompt.
		go func() {
			<-sigCh // Second signal while prompt is showing.
			fmt.Println("\nForce exit.")
			cancelDecision <- "force"
			cancel()
		}()

		// Read one line from stdin.
		reader := bufio.NewReader(os.Stdin)
		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(strings.ToLower(input))

		switch input {
		case "y", "yes":
			fmt.Println()
			cancelDecision <- "y"
			cancel()
		case "c", "continue":
			// Resume — restart the status bar and keep listening.
			fmt.Println(ui.HeaderStyle.Render("\nResuming..."))
			statusBar.Start()
			log.SetOutput(statusBar.LogWriter())

			// Re-enter the signal handler loop for the next Ctrl+C.
			// On the next interrupt, just do a simple cancel (no nested prompt).
			go func() {
				<-sigCh
				statusBar.Stop()
				log.SetOutput(os.Stderr)
				fmt.Println("\nStopping...")
				cancelDecision <- "n"
				cancel()
			}()
		default:
			// "n" or anything else: exit without summary.
			fmt.Println()
			cancelDecision <- "n"
			cancel()
		}
	}()
	// ── Agent mode: listen on configured channels ──────────────────────
	if agentMode || len(channels) > 0 {
		runAgentMode(ctx, cfg, db, writer, registry, runner, parser, router, channels)
		return
	}

	// ── Session: create new or resume existing ────────────────────────
	var sessionID string
	var resuming bool

	// Build graph DB display string for startup info.
	graphDB := "sqlite (embedded)"
	if cfg.GraphStore.Backend == "neo4j" {
		graphDB = fmt.Sprintf("neo4j (%s)", cfg.GraphStore.Neo4j.URI)
	}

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

		fmt.Print(ui.ResumeInfo(version, sessionID, target,
			string(agent.DetectTargetType(target)),
			cfg.Agent.DefaultMode, objective, dbPath, graphDB, cfg.Tools.Dir,
			session.Iteration, session.TotalCost, session.TotalTokens,
			registry.ToolCount(), cfg.Agent.Quick))
		fmt.Print(tierModelInfo(router))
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

		// Only print the header if we didn't already print it during prompt extraction.
		if prompt == "" {
			fmt.Print(ui.StartupInfo(version, target, string(targetType), cfg.Agent.DefaultMode,
				objective, sessionID, dbPath, graphDB, cfg.Tools.Dir, registry.ToolCount(),
				cfg.Agent.MaxIterations, cfg.Agent.SmartEvalInterval, cfg.Agent.StagnationThreshold,
				cfg.Agent.Quick))
		} else {
			// Prompt already printed the banner; just print remaining fields.
			if cfg.Agent.Quick {
				fmt.Print(ui.WarnStyle.Render("  QUICK MODE — TRIAGE APPROACH") + "\n")
			}
			fmt.Print(ui.KV("Target", fmt.Sprintf("%s (%s)", target, targetType)) + "\n")
			fmt.Print(ui.KV("Mode", cfg.Agent.DefaultMode) + "\n")
			fmt.Print(ui.KV("Objective", objective) + "\n")
			fmt.Print(ui.KV("Session", sessionID) + "\n")
			fmt.Print(ui.KV("Database", dbPath) + "\n")
			fmt.Print(ui.KV("Graph DB", graphDB) + "\n")
			fmt.Print(ui.KV("Tools", fmt.Sprintf("%d manifests from %s", registry.ToolCount(), cfg.Tools.Dir)) + "\n")
			fmt.Print(ui.KV("Max iter", fmt.Sprintf("%d", cfg.Agent.MaxIterations)) + "\n")
			fmt.Print(ui.KV("Eval every", fmt.Sprintf("%d iterations", cfg.Agent.SmartEvalInterval)) + "\n")
			fmt.Print(ui.KV("Stagnation", fmt.Sprintf("%d runs", cfg.Agent.StagnationThreshold)) + "\n")
		}

		// Show model assignments.
		fmt.Print(tierModelInfo(router))
		fmt.Println()
	}

	_ = resuming // reserved for future use (e.g. skip initial gap on resume)

	if dryRun {
		fmt.Println("Dry run — exiting.")
		os.Exit(0)
	}

	// Create agent (or coordinator if subagents are enabled).
	ag := agent.NewRunner(router, registry, runner, parser, db, writer, cfg)

	// Initialize pipeline engine (Phase 2) if configured and graph store is available.
	if cfg.Pipeline.Enabled && graphStore != nil {
		specPath := cfg.Pipeline.SpecPath
		if specPath == "" {
			specPath = "docs/pipeline.yaml"
		}

		var pipeErr error
		pipeSpec, pipeErr = pipeline.LoadSpec(specPath, cfg.Tools.Dir)
		if pipeErr != nil {
			log.Printf("[startup] Pipeline spec load failed: %v (falling back to gap heuristic)", pipeErr)
		} else {
			// Load objective if configured, otherwise use default.
			var obj *pipeline.Objective
			if cfg.Pipeline.ObjectivePath != "" {
				obj, pipeErr = pipeline.LoadObjective(cfg.Pipeline.ObjectivePath)
				if pipeErr != nil {
					log.Printf("[startup] Objective load failed: %v (using default)", pipeErr)
				}
			}

			engine, engineErr := pipeline.NewEngine(pipeline.EngineConfig{
				Spec:        pipeSpec,
				Objective:   obj,
				Graph:       graphStore,
				ScanID:      sessionID,
				ManifestDir: cfg.Tools.Dir,
			})
			if engineErr != nil {
				log.Printf("[startup] Pipeline engine creation failed: %v (falling back to gap heuristic)", engineErr)
			} else {
				// Attach the pipeline engine to the agent.
				if agentImpl, ok := ag.(*agent.Agent); ok {
					agentImpl.SetPipelineEngine(engine)
					log.Printf("[startup] Pipeline engine active: %d stages, spec=%s", len(pipeSpec.StageOrder()), specPath)

					// Wire cyclical callback: emitters signal back-edges → pipeline resets pass.
					pipeEngine := engine // capture for closure
					writer.SetCyclicalCallback(func(triggers []assetgraph.CyclicalTrigger) {
						for _, t := range triggers {
							log.Printf("[pipeline] Cyclical trigger: %s → %s (%s, %d assets)",
								t.FromStage, t.ToStage, t.Trigger, len(t.Assets))
						}
						pipeEngine.ResetPass()
					})
				} else {
					log.Printf("[startup] Pipeline engine not compatible with coordinator mode (using gap heuristic)")
				}
			}

			// Always create GapHeuristic when we have a valid spec + graph,
			// even if the pipeline engine failed. This gives the fallback
			// path (section 2 of Run loop) coverage-first gap detection.
			if agentImpl, ok := ag.(*agent.Agent); ok {
				gh := agent.NewGapHeuristic(pipeSpec, graphStore, sessionID)
				if gh != nil {
					agentImpl.SetGapHeuristic(gh)
					log.Printf("[startup] Gap heuristic (coverage-first) active: %d stages", len(pipeSpec.StageOrder()))
				}
			}
		}
	} else if cfg.Pipeline.Enabled && graphStore == nil {
		log.Printf("[startup] Pipeline engine requires Neo4j graph store — falling back to gap heuristic")
	}

	// Start web UI server or CLI event logger.
	// Both consume the Events channel, so only one can be active.
	if cfg.WebUI.Enabled {
		uiSrv := webui.NewServer(db, registry, ag, cfg)
		uiSrv.SetSession(sessionID)
		uiSrv.SetCancelFunc(cancel)
		uiSrv.SetGraphStore(graphStore)
		uiSrv.SetPipelineSpec(pipeSpec)
		uiSrv.StartAsync(cfg.WebUI.Listen)
		fmt.Println(ui.KV("Web UI", fmt.Sprintf("http://%s", cfg.WebUI.Listen)))
	} else {
		statusBar = ui.NewStatusBar(os.Stderr)
		statusBar.Start()
		// Route all log.Printf output through the status bar so log lines
		// don't clobber the \r-based rendering.
		log.SetOutput(statusBar.LogWriter())
		go logEvents(ag.EventsChan(), statusBar)
	}

	// Run the agent loop.
	if statusBar != nil {
		statusBar.Println(ui.StartingLoop(60))
	} else {
		fmt.Println(ui.StartingLoop(60))
	}

	agentErr := ag.Run(ctx, sessionID)
	wasCancelled := errors.Is(agentErr, context.Canceled)

	// If the agent was cancelled, wait for the signal handler to send
	// the user's decision. This ensures the interactive prompt completes
	// before we proceed with post-run output.
	var decision string
	if wasCancelled {
		decision = <-cancelDecision
	}

	// Ensure status bar is stopped before any post-run output.
	// (The signal handler may have already stopped it, but Stop() is idempotent.)
	if statusBar != nil {
		statusBar.Stop()
		log.SetOutput(os.Stderr)
	}

	if agentErr != nil && !wasCancelled {
		log.Fatalf("Agent failed: %v", agentErr)
	}

	if wasCancelled {
		fmt.Println("\nAgent stopped by user.")
	}

	// Print session summary (recon tree or flat findings).
	session, err := db.GetSession(sessionID)
	if err == nil {
		fmt.Println("\n" + ui.Divider(60))

		// Prefer recon tree for a compact, hierarchical summary.
		reconTree, treeErr := db.GetReconTree(sessionID)
		if treeErr == nil && len(reconTree) > 0 {
			uiNodes := convertReconTreeNodes(reconTree)
			fmt.Println(ui.SessionSummaryWithTree(session.Iteration, session.Status,
				session.TotalCost, session.TotalTokens, uiNodes))
		} else {
			// Fallback to flat findings summary when no recon tree exists.
			allFindings, _ := db.GetAllFindings(sessionID)
			items := make([]ui.FindingItem, 0, len(allFindings))
			for _, f := range allFindings {
				items = append(items, ui.FindingItem{
					EntityType: f.EntityType,
					Value:      f.Value,
					SourceTool: f.SourceTool,
					Severity:   f.Severity,
				})
			}
			fmt.Println(ui.SessionSummaryInventory(session.Iteration, session.Status,
				session.TotalCost, session.TotalTokens, items))
		}
	}

	// ── Post-run AI features ───────────────────────────────────────────
	// On cancel with "y": generate a quick AI summary of findings.
	// On normal completion: generate a full AI-powered report.

	if wasCancelled && decision == "y" {
		fmt.Println(ui.GeneratingSummary())

		summaryCtx, summaryCancel := context.WithCancel(context.Background())
		defer summaryCancel()

		spinner := ui.NewSpinner(os.Stderr)
		spinner.Start("Analyzing findings...")

		summary, err := reporting.GenerateQuickSummary(summaryCtx, db, router, sessionID)
		spinner.Stop()

		if err != nil {
			fmt.Println(ui.Error("", fmt.Sprintf("Summary generation failed: %v", err)))
		} else {
			fmt.Println(ui.SummaryHeader())
			fmt.Println(ui.SummaryBody(summary))
		}
	} else if !wasCancelled {
		// Normal completion — auto-generate full AI report.
		fmt.Println(ui.GeneratingReport())

		reportCtx, reportCancel := context.WithCancel(context.Background())
		defer reportCancel()

		spinner := ui.NewSpinner(os.Stderr)
		spinner.Start("Building report...")

		opts := reporting.ReportOptions{
			OutputDir:    ".",
			Format:       "markdown",
			IncludeStats: true,
			IncludeRaw:   false,
		}

		reportPath, err := reporting.GenerateReportWithRouter(reportCtx, db, router, sessionID, opts)
		spinner.Stop()

		if err != nil {
			fmt.Println(ui.Error("", fmt.Sprintf("Report generation failed: %v", err)))
		} else {
			fmt.Println(ui.ReportGenerated(reportPath))
		}
	}
}

// extractFromPrompt uses the cheap LLM tier to parse a natural language
// prompt into structured target/mode/objective fields.
func extractFromPrompt(ctx context.Context, router *llm.Router, prompt string) (*PromptExtraction, error) {
	messages := []llm.Message{
		{
			Role: "system",
			Content: `You are a prompt parser for a security/analysis tool. Extract structured fields from the user's natural language request.

Rules:
- target: The primary target (domain, URL, IP/CIDR, or git repo URL). Extract the most specific target mentioned.
- mode: Classify as one of: bounty, ctf, pentest, recon, code_review
  - "recon" = reconnaissance, enumeration, finding endpoints/subdomains
  - "pentest" = network penetration testing, port scanning, vulnerability exploitation
  - "ctf" = capture the flag challenges, wargames
  - "bounty" = bug bounty hunting, finding vulnerabilities for reward
  - "code_review" = source code analysis, finding bugs in code
- objective: A concise summary of what the user wants to accomplish`,
		},
		{
			Role:    "user",
			Content: prompt,
		},
	}

	result, err := llm.CompleteStructured[PromptExtraction](ctx, router, "cheap", messages)
	if err != nil {
		return nil, fmt.Errorf("extract prompt: %w", err)
	}

	// Validate extracted fields.
	if result.Target == "" {
		return nil, fmt.Errorf("could not extract a target from prompt: %q", prompt)
	}

	// Validate mode — default to recon if the model returned something weird.
	validModes := map[string]bool{
		"bounty": true, "ctf": true, "pentest": true,
		"recon": true, "code_review": true,
	}
	if !validModes[result.Mode] {
		result.Mode = "recon"
	}

	return &result, nil
}

// runAgentMode starts the channel adapters and the session router, then blocks
// until ctx is cancelled. No scan target is required — users provide targets
// via chat messages.
func runAgentMode(
	ctx context.Context,
	cfg *config.Config,
	db *store.Store,
	writer *store.Writer,
	registry *tools.Registry,
	runner *tools.Runner,
	parser *tools.ParserEngine,
	router *llm.Router,
	enabledChannels channelFlags,
) {
	fmt.Print(ui.AgentModeInfo(version))

	sr := channel.NewSessionRouter(db, writer, registry, runner, parser, router, cfg)

	// Determine which channels to activate: --channel flags override config.
	var activeChs []channel.Channel

	// Build the set of explicitly enabled channels from --channel flags.
	explicit := make(map[string]bool)
	for _, name := range enabledChannels {
		explicit[name] = true
	}

	// If no explicit flags, fall back to channels enabled in config.
	if len(explicit) == 0 {
		if cfg.Channels.Discord.Enabled {
			explicit["discord"] = true
		}
		if cfg.Channels.Slack.Enabled {
			explicit["slack"] = true
		}
		if cfg.Channels.IMessage.Enabled {
			explicit["imessage"] = true
		}
	}

	if explicit["discord"] {
		adapter, err := channel.NewDiscordAdapter(&cfg.Channels.Discord)
		if err != nil {
			log.Fatalf("Discord adapter: %v", err)
		}
		activeChs = append(activeChs, adapter)
		fmt.Println(ui.KV("Channel", "discord"))
	}

	if explicit["imessage"] {
		adapter, err := channel.NewIMessageAdapter(&cfg.Channels.IMessage)
		if err != nil {
			log.Fatalf("iMessage adapter: %v", err)
		}
		activeChs = append(activeChs, adapter)
		fmt.Println(ui.KV("Channel", fmt.Sprintf("imessage (BlueBubbles at %s, poll every %ds)",
			cfg.Channels.IMessage.ServerURL, cfg.Channels.IMessage.PollInterval)))
	}

	if len(activeChs) == 0 {
		log.Fatalf("No channels configured. Use --channel discord, --channel imessage, or enable channels in config.yaml")
	}

	fmt.Println(ui.HeaderStyle.Render("Waiting for messages..."))
	fmt.Println(ui.Divider(60))

	var wg sync.WaitGroup
	for _, ch := range activeChs {
		ch := ch
		wg.Add(1)
		go func() {
			defer wg.Done()
			handler := func(hCtx context.Context, msg channel.InboundMessage) {
				go sr.Route(hCtx, ch, msg)
			}
			if err := ch.Connect(ctx, handler); err != nil {
				if ctx.Err() == nil {
					log.Printf("[%s] Connection error: %v", ch.Name(), err)
				}
			}
		}()
	}

	wg.Wait()
}

// tierModelInfo probes all LLM providers, then displays effective tier
// assignments (post-probe, accounting for health and fallbacks).
func tierModelInfo(router *llm.Router) string {
	// Probe all providers in parallel — marks failures in health system.
	probeResults := router.ProbeProviders()

	// Show probe results.
	var probes []ui.ProbeResultInfo
	for _, r := range probeResults {
		pr := ui.ProbeResultInfo{
			Provider: r.Provider,
			Model:    r.Model,
			OK:       r.OK,
			Latency:  r.Latency,
		}
		if r.Error != nil {
			pr.Error = r.Error.Error()
		}
		probes = append(probes, pr)
	}

	// Get effective tier assignments (post-probe).
	tiers := router.GetEffectiveTierInfo()
	var models []ui.TierModel
	for _, t := range tiers {
		models = append(models, ui.TierModel{
			Tier:     t.Tier,
			Provider: t.Provider,
			Model:    t.Model,
			Fallback: t.Fallback,
		})
	}

	return ui.ProbeInfo(probes) + ui.ModelInfo(models)
}

// logEvents drains the agent event channel and prints styled output to stdout.
// It uses the StatusBar for output so that log lines don't interleave with the
// persistent status bar at the bottom of the terminal.
func logEvents(events chan agent.Event, sb *ui.StatusBar) {
	var subAgentsActive, subAgentsTotal int
	for ev := range events {
		switch ev.Type {
		case "iteration_start":
			if d, ok := ev.Data.(agent.EventIterationStart); ok {
				sb.SetIteration(d.Iteration)
				sb.Println(ui.IterationStart(d.Iteration, d.Gap))
			}
		case "tool_selected":
			if d, ok := ev.Data.(agent.EventToolSelected); ok {
				sb.SetTool(d.Tool, d.TimeoutSec)
				sb.Println(ui.ToolSelected(d.Tool, d.Reason))
			}
		case "tool_complete":
			if d, ok := ev.Data.(agent.EventToolComplete); ok {
				sb.SetIdle()
				sb.ClearShards()
				sb.Println(ui.ToolComplete(d.DurationMs, d.ExitCode))
			}
		case "tool_timeout":
			if d, ok := ev.Data.(agent.EventToolTimeout); ok {
				sb.SetIdle()
				sb.ClearShards()
				sb.Println(ui.ToolTimeout(d.Tool, d.Args, d.TimeoutSec, d.TimeoutTips))
			}
		case "tool_split":
			if d, ok := ev.Data.(agent.EventToolSplit); ok {
				sb.SetShards(0, d.ShardCount)
				sb.Println(ui.ToolSplit(d.Tool, d.Target, d.Strategy, d.ShardCount, d.MaxParallel))
			}
		case "shard_progress":
			if d, ok := ev.Data.(agent.EventShardProgress); ok {
				sb.SetShards(d.Complete, d.Total)
			}
		case "findings_new":
			if d, ok := ev.Data.(agent.EventFindingsNew); ok {
				sb.SetFindings(sb.GetFindings() + d.Count)
				sb.Println(ui.FindingsNew(d.Count, d.Types))
			}
		case "signals_detected":
			if d, ok := ev.Data.(agent.EventSignalsDetected); ok {
				sb.Println(ui.SignalsDetected(d.Tool, d.Count))
			}
		case "discovery_actions":
			if d, ok := ev.Data.(agent.EventDiscoveryActions); ok {
				sb.Println(ui.DiscoveryActions(d.Count))
			}
		case "analysis":
			if d, ok := ev.Data.(agent.EventAnalysis); ok {
				sb.Println(ui.Analysis(d.Done, d.Reason))
			}
		case "cost_update":
			if d, ok := ev.Data.(agent.EventCostUpdate); ok {
				sb.SetCost(d.SessionTotal)
				sb.Println(ui.CostUpdate(d.SessionTotal, d.Tokens))
			}
		case "done":
			if d, ok := ev.Data.(agent.EventDone); ok {
				sb.SetIdle()
				sb.Println(ui.Done(d.Reason, d.Iterations))
			}
		case "error":
			if d, ok := ev.Data.(agent.EventError); ok {
				sb.SetIdle()
				sb.Println(ui.Error(d.Tool, d.Message))
			}
		case "warning":
			if d, ok := ev.Data.(agent.EventWarning); ok {
				sb.Println(ui.Warning(d.Tool, d.Message))
			}
		case "subagent_spawn":
			if d, ok := ev.Data.(agent.EventSubAgentSpawn); ok {
				subAgentsActive++
				subAgentsTotal++
				sb.SetSubAgents(subAgentsActive, subAgentsTotal)
				sb.Println(ui.SubAgentSpawn(d.AgentID, d.GapType, d.Tools))
			}
		case "subagent_complete":
			if d, ok := ev.Data.(agent.EventSubAgentComplete); ok {
				subAgentsActive--
				if subAgentsActive < 0 {
					subAgentsActive = 0
				}
				sb.SetSubAgents(subAgentsActive, subAgentsTotal)
				sb.Println(ui.SubAgentComplete(d.AgentID, d.GapType, d.StopReason, d.Turns))
			}
		case "coordinator_status":
			if d, ok := ev.Data.(agent.EventCoordinatorStatus); ok {
				subAgentsActive = d.ActiveAgents
				sb.SetSubAgents(subAgentsActive, subAgentsTotal)
				_ = d // authoritative count from coordinator
			}
		}
	}
}

// convertReconTreeNodes converts store.ReconTreeNode to ui.TreeNode for display.
func convertReconTreeNodes(nodes []*store.ReconTreeNode) []*ui.TreeNode {
	result := make([]*ui.TreeNode, 0, len(nodes))
	for _, n := range nodes {
		result = append(result, convertOneTreeNode(n))
	}
	return result
}

func convertOneTreeNode(n *store.ReconTreeNode) *ui.TreeNode {
	uiNode := &ui.TreeNode{
		NodeType:   n.NodeType,
		Value:      n.Value,
		Expanded:   n.Expanded,
		ExpandedBy: n.ExpandedBy,
		SourceTool: n.SourceTool,
	}
	for _, child := range n.Children {
		uiNode.Children = append(uiNode.Children, convertOneTreeNode(child))
	}
	return uiNode
}
