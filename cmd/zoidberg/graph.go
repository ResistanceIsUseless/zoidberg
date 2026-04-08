package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/pipeline"
	"github.com/ResistanceIsUseless/zoidberg/internal/store/assetgraph"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// runGraph executes a raw Cypher query against the Neo4j asset graph and prints results.
// Supports both tabular (default) and JSON output.
func runGraph(configPath, cypherQuery, format string) error {
	if cypherQuery == "" {
		return fmt.Errorf("--cypher is required (e.g. --cypher 'MATCH (n:Host) RETURN n.ip LIMIT 10')")
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	if cfg.GraphStore.Backend != "neo4j" || cfg.GraphStore.Neo4j.URI == "" {
		return fmt.Errorf("graph requires Neo4j — configure graph_store.neo4j in config.yaml")
	}

	graph, err := assetgraph.New(cfg.GraphStore.Neo4j)
	if err != nil {
		return fmt.Errorf("connect to Neo4j: %w", err)
	}
	defer graph.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	records, columns, err := graph.RawQuery(ctx, cypherQuery)
	if err != nil {
		return fmt.Errorf("cypher query failed: %w", err)
	}

	if format == "json" {
		return graphOutputJSON(records, columns)
	}
	return graphOutputTable(records, columns)
}

// graphOutputTable prints query results as an aligned table.
func graphOutputTable(records []map[string]interface{}, columns []string) error {
	if len(records) == 0 {
		fmt.Println("(no results)")
		return nil
	}

	// Calculate column widths.
	widths := make([]int, len(columns))
	for i, col := range columns {
		widths[i] = len(col)
	}
	formatted := make([][]string, len(records))
	for i, rec := range records {
		formatted[i] = make([]string, len(columns))
		for j, col := range columns {
			s := formatValue(rec[col])
			formatted[i][j] = s
			if len(s) > widths[j] {
				widths[j] = len(s)
			}
		}
	}

	// Cap column widths at 60 chars.
	for i := range widths {
		if widths[i] > 60 {
			widths[i] = 60
		}
	}

	// Print header.
	for i, col := range columns {
		if i > 0 {
			fmt.Print(" | ")
		}
		fmt.Printf("%-*s", widths[i], col)
	}
	fmt.Println()

	// Print separator.
	for i, w := range widths {
		if i > 0 {
			fmt.Print("-+-")
		}
		fmt.Print(strings.Repeat("-", w))
	}
	fmt.Println()

	// Print rows.
	for _, row := range formatted {
		for i, val := range row {
			if i > 0 {
				fmt.Print(" | ")
			}
			display := val
			if len(display) > widths[i] {
				display = display[:widths[i]-3] + "..."
			}
			fmt.Printf("%-*s", widths[i], display)
		}
		fmt.Println()
	}

	fmt.Printf("\n(%d row(s))\n", len(records))
	return nil
}

// graphOutputJSON prints query results as a JSON array.
func graphOutputJSON(records []map[string]interface{}, columns []string) error {
	// Build ordered output to keep column order.
	output := make([]map[string]interface{}, len(records))
	for i, rec := range records {
		row := make(map[string]interface{}, len(columns))
		for _, col := range columns {
			row[col] = rec[col]
		}
		output[i] = row
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(output)
}

// formatValue converts an interface{} to a display string for table output.
func formatValue(v interface{}) string {
	if v == nil {
		return "<null>"
	}
	switch val := v.(type) {
	case string:
		return val
	case int64:
		return fmt.Sprintf("%d", val)
	case float64:
		return fmt.Sprintf("%g", val)
	case bool:
		if val {
			return "true"
		}
		return "false"
	case []interface{}:
		parts := make([]string, len(val))
		for i, item := range val {
			parts[i] = formatValue(item)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case map[string]interface{}:
		b, _ := json.Marshal(val)
		return string(b)
	default:
		return fmt.Sprintf("%v", val)
	}
}

// runStage forces execution of a specific pipeline stage against a target.
// This is a dry-run planner: it shows what tools would be selected and what
// assets are pending, without actually running tools.
func runStage(configPath, stageID, target string) error {
	if stageID == "" {
		return fmt.Errorf("--run is required (e.g. --run subdomain)")
	}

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

	spec, err := pipeline.LoadSpec(specPath, toolsDir)
	if err != nil {
		return fmt.Errorf("load pipeline spec: %w", err)
	}

	stage := spec.StageByID(stageID)
	if stage == nil {
		// List valid stage IDs for the user.
		validIDs := spec.StageOrder()
		return fmt.Errorf("unknown stage %q — valid stages: %s", stageID, strings.Join(validIDs, ", "))
	}

	// Scan installed tools.
	manifests := make(map[string]bool)
	reg, regErr := tools.NewRegistry(toolsDir)
	if regErr == nil {
		for _, ts := range reg.ListTools() {
			manifests[ts.Name] = true
		}
	}

	// Determine available tools for this stage.
	var available, missing []string
	for _, tool := range stage.Tools {
		if manifests[tool] {
			available = append(available, tool)
		} else {
			missing = append(missing, tool)
		}
	}

	// Print stage details.
	fmt.Printf("Stage: %s (%s)\n", stage.Name, stage.ID)
	fmt.Println()

	if target != "" {
		fmt.Printf("Target: %s\n", target)
	}

	fmt.Printf("Inputs:    %s\n", strings.Join(stage.Inputs, ", "))
	fmt.Printf("Outputs:   %s\n", strings.Join(stage.Outputs, ", "))
	if len(stage.FeedsInto) > 0 {
		fmt.Printf("Feeds Into: %s\n", strings.Join(stage.FeedsInto, ", "))
	}
	if stage.IsTerminal() {
		fmt.Printf("Terminal:  yes (no downstream stages)\n")
	}

	// Back-edges feeding into this stage.
	backEdges := spec.BackEdgesTo(stageID)
	if len(backEdges) > 0 {
		fmt.Printf("Back-edges from: %s\n", strings.Join(backEdges, ", "))
	}

	fmt.Println()
	fmt.Printf("Tools (%d total, %d available, %d missing):\n", len(stage.Tools), len(available), len(missing))
	for _, tool := range available {
		fmt.Printf("  [OK] %s\n", tool)
	}
	for _, tool := range missing {
		fmt.Printf("  [--] %s (no manifest)\n", tool)
	}

	if len(stage.Findings) > 0 {
		fmt.Printf("\nFinding types: %s\n", strings.Join(stage.Findings, ", "))
	}

	if len(stage.Actions) > 0 {
		fmt.Printf("\nActions:\n")
		for _, action := range stage.Actions {
			fmt.Printf("  - %s\n", action)
		}
	}

	// If Neo4j is available, show pending assets for this stage.
	if cfg.GraphStore.Backend == "neo4j" && cfg.GraphStore.Neo4j.URI != "" {
		graph, err := assetgraph.New(cfg.GraphStore.Neo4j)
		if err == nil {
			defer graph.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			// Need a session ID for the tracker — try to show pending for all scans.
			tracker := pipeline.NewStageTracker(graph, spec, "")
			pending, err := tracker.PendingAssets(ctx, stageID)
			if err == nil && len(pending) > 0 {
				fmt.Printf("\nPending assets (%d):\n", len(pending))
				for i, a := range pending {
					if i >= 20 {
						fmt.Printf("  ... and %d more\n", len(pending)-20)
						break
					}
					fmt.Printf("  - %s:%s = %s\n", a.Label, a.Key, a.Value)
				}
			} else if err == nil {
				fmt.Printf("\nPending assets: none (stage fully covered)\n")
			}

			covMap, err := tracker.StageCoverage(ctx)
			if err == nil {
				cov := covMap[stageID]
				fmt.Printf("Coverage: %.0f%%\n", cov*100)
			}
		}
	}

	return nil
}

// runObjective loads and displays an objective file, showing what stages,
// tools, scope, and stopping conditions it expands to.
func runObjective(configPath, objectivePath, showName string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	toolsDir := cfg.Tools.Dir
	if toolsDir == "" {
		toolsDir = "tools"
	}

	// Find the objective file.
	if objectivePath == "" && showName != "" {
		// Try objectives/<name>.yaml
		candidates := []string{
			filepath.Join("objectives", showName+".yaml"),
			filepath.Join("objectives", showName+".yml"),
			showName, // raw path
		}
		for _, c := range candidates {
			if _, err := os.Stat(c); err == nil {
				objectivePath = c
				break
			}
		}
		if objectivePath == "" {
			// List available objectives.
			available := listObjectives("objectives")
			if len(available) > 0 {
				return fmt.Errorf("objective %q not found — available: %s", showName, strings.Join(available, ", "))
			}
			return fmt.Errorf("objective %q not found and no objectives directory", showName)
		}
	} else if objectivePath == "" {
		// Use config default or built-in.
		objectivePath = cfg.Pipeline.ObjectivePath
	}

	var obj *pipeline.Objective
	if objectivePath == "" {
		obj = pipeline.DefaultObjective()
		fmt.Printf("Objective: (built-in default)\n")
	} else {
		obj, err = pipeline.LoadObjective(objectivePath)
		if err != nil {
			return fmt.Errorf("load objective: %w", err)
		}
		fmt.Printf("Objective: %s\n", objectivePath)
	}

	fmt.Printf("ID:   %s\n", obj.ID)
	fmt.Printf("Name: %s\n", obj.Name)
	fmt.Println()

	// Stages.
	fmt.Printf("Pipeline Stages (%d):\n", len(obj.PipelineStages))
	for i, s := range obj.PipelineStages {
		fmt.Printf("  %d. %s\n", i+1, s)
	}
	fmt.Println()

	// Allowed tools.
	fmt.Printf("Allowed Tools:\n")
	if obj.AllowedTools != nil && obj.AllowedTools.Wildcard {
		fmt.Printf("  Wildcard: * (all installed tools)\n")
		if len(obj.AllowedTools.Exclude) > 0 {
			fmt.Printf("  Excluded: %s\n", strings.Join(obj.AllowedTools.Exclude, ", "))
		}
	} else if obj.AllowedTools != nil && len(obj.AllowedTools.Include) > 0 {
		for _, t := range obj.AllowedTools.Include {
			fmt.Printf("  - %s\n", t)
		}
	} else {
		fmt.Printf("  (none specified — defaults to all)\n")
	}

	// Resolve against manifests.
	resolved, resolveErr := obj.AllowedTools.Resolve(toolsDir)
	if resolveErr == nil && len(resolved) > 0 {
		sort.Strings(resolved)
		fmt.Printf("\n  Resolved (%d tools):\n", len(resolved))
		for _, t := range resolved {
			fmt.Printf("    - %s\n", t)
		}
	}
	fmt.Println()

	// Scope.
	fmt.Printf("Scope:\n")
	if obj.Scope != nil {
		if len(obj.Scope.InScopeDomains) > 0 {
			fmt.Printf("  In-scope domains: %s\n", strings.Join(obj.Scope.InScopeDomains, ", "))
		} else {
			fmt.Printf("  In-scope domains: (none — populate per engagement)\n")
		}
		if len(obj.Scope.InScopeASN) > 0 {
			fmt.Printf("  In-scope ASNs:    %s\n", strings.Join(obj.Scope.InScopeASN, ", "))
		}
		if len(obj.Scope.OutOfScopePatterns) > 0 {
			fmt.Printf("  Out-of-scope:     %s\n", strings.Join(obj.Scope.OutOfScopePatterns, ", "))
		}
	} else {
		fmt.Printf("  (no scope constraints)\n")
	}
	fmt.Println()

	// Safety.
	fmt.Printf("Safety:\n")
	fmt.Printf("  Intrusive:           %v\n", obj.Intrusive)
	fmt.Printf("  LLM Freeform:        %v\n", obj.LLMFreeformCommands)
	fmt.Println()

	// Stopping conditions.
	fmt.Printf("Stopping Conditions:\n")
	sc := obj.StoppingConditions
	if sc.MaxIterations > 0 {
		fmt.Printf("  Max iterations:      %d\n", sc.MaxIterations)
	}
	if sc.MaxCostUSD > 0 {
		fmt.Printf("  Max cost:            $%.2f\n", sc.MaxCostUSD)
	}
	if sc.StagnationThreshold > 0 {
		fmt.Printf("  Stagnation threshold: %d zero-finding iterations\n", sc.StagnationThreshold)
	}
	fmt.Println()

	// Finding sink.
	if obj.FindingSink.Type != "" {
		fmt.Printf("Finding Sink:\n")
		fmt.Printf("  Type:         %s\n", obj.FindingSink.Type)
		if obj.FindingSink.MinSeverity != "" {
			fmt.Printf("  Min severity: %s\n", obj.FindingSink.MinSeverity)
		}
	}

	return nil
}

// listObjectives returns available objective names from a directory.
func listObjectives(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		ext := filepath.Ext(name)
		if ext == ".yaml" || ext == ".yml" {
			names = append(names, name[:len(name)-len(ext)])
		}
	}
	return names
}
