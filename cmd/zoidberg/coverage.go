package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/pipeline"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/store/assetgraph"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// runCoverage displays per-stage pipeline coverage for a given scan session.
// Connects to Neo4j + SQLite, loads the pipeline spec, and uses StageTracker
// to compute coverage fractions.
func runCoverage(sessionID, dbPath, configPath string) error {
	// Load config.
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	// Open SQLite to resolve session.
	if dbPath == "" {
		dbPath = "zoidberg.db"
	}
	db, err := store.New(dbPath, nil)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	// Resolve session ID.
	if sessionID == "latest" || sessionID == "" {
		sessions, err := db.ListSessions("", 1)
		if err != nil {
			return fmt.Errorf("list sessions: %w", err)
		}
		if len(sessions) == 0 {
			return fmt.Errorf("no sessions found in database")
		}
		sessionID = sessions[0].ID
	}

	session, err := db.GetSession(sessionID)
	if err != nil {
		return fmt.Errorf("get session: %w", err)
	}

	// Connect to Neo4j.
	if cfg.GraphStore.Backend != "neo4j" || cfg.GraphStore.Neo4j.URI == "" {
		return fmt.Errorf("coverage requires Neo4j — configure graph_store.neo4j in config.yaml")
	}
	graph, err := assetgraph.New(cfg.GraphStore.Neo4j)
	if err != nil {
		return fmt.Errorf("connect to Neo4j: %w", err)
	}
	defer graph.Close()

	// Load pipeline spec.
	specPath := cfg.Pipeline.SpecPath
	if specPath == "" {
		specPath = "docs/pipeline.yaml"
	}
	spec, err := pipeline.LoadSpec(specPath, cfg.Tools.Dir)
	if err != nil {
		return fmt.Errorf("load pipeline spec: %w", err)
	}

	// Compute coverage.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tracker := pipeline.NewStageTracker(graph, spec, sessionID)
	coverage, err := tracker.StageCoverage(ctx)
	if err != nil {
		return fmt.Errorf("compute coverage: %w", err)
	}

	// Print header.
	elapsed := time.Since(session.CreatedAt).Truncate(time.Second)
	if session.Status != "running" {
		elapsed = session.UpdatedAt.Sub(session.CreatedAt).Truncate(time.Second)
	}

	fmt.Printf("Pipeline Coverage — %s (%s, %s)\n", session.Target, session.ID[:8], elapsed)
	fmt.Printf("Status: %s | Iteration: %d\n\n", session.Status, session.Iteration)

	// Print per-stage coverage.
	stageOrder := spec.StageOrder()
	maxNameLen := 0
	for _, id := range stageOrder {
		s := spec.StageByID(id)
		if s != nil && len(s.Name) > maxNameLen {
			maxNameLen = len(s.Name)
		}
	}

	totalStages := len(stageOrder)
	completedStages := 0
	barWidth := 30

	for _, id := range stageOrder {
		s := spec.StageByID(id)
		if s == nil {
			continue
		}

		cov := coverage[id]
		pct := int(cov * 100)

		// Status indicator.
		indicator := "  "
		if cov >= 1.0 {
			indicator = "OK"
			completedStages++
		} else if cov > 0 {
			indicator = ".."
		} else {
			indicator = "--"
		}

		// Progress bar.
		filled := int(float64(barWidth) * cov)
		if filled > barWidth {
			filled = barWidth
		}
		bar := strings.Repeat("#", filled) + strings.Repeat("-", barWidth-filled)

		// Tools for this stage.
		tools := strings.Join(s.Tools, ", ")
		if len(tools) > 40 {
			tools = tools[:37] + "..."
		}

		fmt.Printf("[%s] %-*s [%s] %3d%%  %s\n",
			indicator, maxNameLen, s.Name, bar, pct, tools)
	}

	fmt.Printf("\nOverall: %d/%d stages complete\n", completedStages, totalStages)

	// Show pending assets for incomplete stages.
	hasIncomplete := false
	for _, id := range stageOrder {
		cov := coverage[id]
		if cov >= 1.0 {
			continue
		}
		pending, err := tracker.PendingAssets(ctx, id)
		if err != nil || len(pending) == 0 {
			continue
		}
		if !hasIncomplete {
			fmt.Printf("\nPending Assets:\n")
			hasIncomplete = true
		}
		s := spec.StageByID(id)
		name := id
		if s != nil {
			name = s.Name
		}
		fmt.Printf("  %s (%d pending):\n", name, len(pending))
		for i, a := range pending {
			if i >= 10 {
				fmt.Printf("    ... and %d more\n", len(pending)-10)
				break
			}
			fmt.Printf("    - %s:%s = %s\n", a.Label, a.Key, a.Value)
		}
	}

	return nil
}

// runValidate checks the pipeline spec against tool manifests and reports
// any mismatches: missing manifests, stages with no valid tools, etc.
func runValidate(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	specPath := cfg.Pipeline.SpecPath
	if specPath == "" {
		specPath = "docs/pipeline.yaml"
	}

	toolsDir := cfg.Tools.Dir
	if toolsDir == "" {
		toolsDir = "tools"
	}

	// Load pipeline spec (without manifest validation — we do it ourselves).
	spec, err := pipeline.LoadSpec(specPath, "")
	if err != nil {
		return fmt.Errorf("load pipeline spec: %w", err)
	}

	// Scan available manifests.
	manifests := make(map[string]bool)
	reg, regErr := tools.NewRegistry(toolsDir)
	if regErr != nil {
		fmt.Printf("WARNING: Could not load tool registry from %s: %v\n\n", toolsDir, regErr)
	} else {
		for _, ts := range reg.ListTools() {
			manifests[ts.Name] = true
		}
	}

	// Track results.
	type issue struct {
		level   string // "ERROR", "WARN"
		message string
	}
	var issues []issue

	// Validate each stage.
	stageOrder := spec.StageOrder()
	fmt.Printf("Pipeline Validation — %s (%d stages)\n", specPath, len(stageOrder))
	fmt.Printf("Tool manifests: %s (%d found)\n\n", toolsDir, len(manifests))

	for _, id := range stageOrder {
		s := spec.StageByID(id)
		if s == nil {
			continue
		}

		var available, missing []string
		for _, tool := range s.Tools {
			if manifests[tool] {
				available = append(available, tool)
			} else {
				missing = append(missing, tool)
			}
		}

		status := "OK"
		if len(missing) > 0 && len(available) > 0 {
			status = "PARTIAL"
		} else if len(missing) > 0 && len(available) == 0 {
			status = "NO TOOLS"
		}

		fmt.Printf("[%s] %s (%s)\n", status, s.Name, id)
		if len(available) > 0 {
			fmt.Printf("  Available: %s\n", strings.Join(available, ", "))
		}
		if len(missing) > 0 {
			fmt.Printf("  Missing:   %s\n", strings.Join(missing, ", "))
			if len(available) == 0 {
				issues = append(issues, issue{
					level:   "ERROR",
					message: fmt.Sprintf("stage %q has no available tools (missing: %s)", id, strings.Join(missing, ", ")),
				})
			} else {
				issues = append(issues, issue{
					level:   "WARN",
					message: fmt.Sprintf("stage %q missing manifests: %s", id, strings.Join(missing, ", ")),
				})
			}
		}
	}

	// Check for orphan manifests (tools with manifests but not in any stage).
	referencedTools := make(map[string]bool)
	for _, id := range stageOrder {
		s := spec.StageByID(id)
		if s == nil {
			continue
		}
		for _, tool := range s.Tools {
			referencedTools[tool] = true
		}
	}
	var orphans []string
	for tool := range manifests {
		if !referencedTools[tool] {
			orphans = append(orphans, tool)
		}
	}
	sort.Strings(orphans)
	if len(orphans) > 0 {
		fmt.Printf("\nOrphan manifests (not referenced by any pipeline stage):\n")
		for _, tool := range orphans {
			fmt.Printf("  - %s\n", tool)
		}
		issues = append(issues, issue{
			level:   "WARN",
			message: fmt.Sprintf("%d tool manifest(s) not referenced by any pipeline stage", len(orphans)),
		})
	}

	// Summary.
	fmt.Println()
	errors := 0
	warnings := 0
	for _, iss := range issues {
		if iss.level == "ERROR" {
			errors++
		} else {
			warnings++
		}
	}

	if len(issues) == 0 {
		fmt.Printf("Validation passed: all %d stages have available tools.\n", len(stageOrder))
	} else {
		if errors > 0 {
			fmt.Printf("%d error(s), %d warning(s):\n", errors, warnings)
		} else {
			fmt.Printf("%d warning(s):\n", warnings)
		}
		for _, iss := range issues {
			fmt.Printf("  [%s] %s\n", iss.level, iss.message)
		}
	}

	if errors > 0 {
		return fmt.Errorf("validation failed with %d error(s)", errors)
	}
	return nil
}
