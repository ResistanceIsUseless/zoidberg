package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/budget"
	"github.com/ResistanceIsUseless/zoidberg/internal/fleet"
	"github.com/ResistanceIsUseless/zoidberg/internal/skills"
	"github.com/ResistanceIsUseless/zoidberg/internal/solver"
	"github.com/ResistanceIsUseless/zoidberg/pkg/audit"
)

// runSolve executes a goal-directed solver session with budget enforcement.
func runSolve(goal, target, scopePath string, budgetUSD float64, budgetTokens, budgetCalls int, budgetWall string) error {
	wallDur, err := time.ParseDuration(budgetWall)
	if err != nil {
		return fmt.Errorf("invalid --budget-wall-clock %q: %w", budgetWall, err)
	}

	// Load skills.
	home, _ := os.UserHomeDir()
	builtinDir := findSkillsDir()
	userDir := filepath.Join(home, ".zoidberg", "skills")
	allSkills, err := skills.LoadSkills(builtinDir, userDir)
	if err != nil {
		return fmt.Errorf("load skills: %w", err)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	// Load fleet config if present — start health checker for status display.
	fleetConfigPath := filepath.Join(home, ".zoidberg", "fleet.yaml")
	if _, statErr := os.Stat(fleetConfigPath); statErr == nil {
		auditDir := filepath.Join(home, ".zoidberg", "audit")
		al, _ := audit.NewLogger(auditDir)
		fl, flErr := fleet.New(fleet.Config{
			PolicyPath: fleetConfigPath,
			AuditLog:   al,
			Logger:     logger,
		})
		if flErr != nil {
			fmt.Fprintf(os.Stderr, "Warning: fleet config invalid: %v\n", flErr)
		} else {
			fl.Start()
			defer fl.Stop()
			if al != nil {
				defer al.Close()
			}
			fmt.Printf("  Fleet:   %d workers configured\n", len(fl.Status()))
		}
	}

	cfg := solver.Config{
		Goal:      goal,
		Target:    target,
		ScopePath: scopePath,
		BudgetLimit: budget.Limit{
			MaxTokens:    budgetTokens,
			MaxUSD:       budgetUSD,
			MaxToolCalls: budgetCalls,
			MaxWallClock: wallDur,
			WarningFrac:  0.8,
			CriticalFrac: 0.95,
		},
		Skills:   allSkills,
		AuditDir: filepath.Join(home, ".zoidberg", "audit"),
		Logger:   logger,
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	fmt.Printf("Solver session starting\n")
	fmt.Printf("  Goal:    %s\n", goal)
	fmt.Printf("  Target:  %s\n", target)
	fmt.Printf("  Budget:  $%.2f / %d tokens / %d calls / %s\n", budgetUSD, budgetTokens, budgetCalls, wallDur)
	fmt.Println()

	result, err := solver.Run(ctx, cfg)
	if err != nil {
		return err
	}

	// Print result summary.
	fmt.Println()
	fmt.Printf("Solver session complete\n")
	fmt.Printf("  Completed:    %v\n", result.Completed)
	fmt.Printf("  Budget:       %s\n", result.BudgetStatus.String())
	fmt.Printf("  Tokens used:  %d\n", result.TokensUsed)
	fmt.Printf("  Cost:         $%.4f\n", result.CostUSD)
	fmt.Printf("  Tool calls:   %d\n", result.ToolCalls)
	fmt.Printf("  Elapsed:      %s\n", result.Elapsed.Round(time.Second))
	fmt.Printf("  Summary:      %s\n", result.Summary)

	// Write result file.
	resultDir := filepath.Join(home, ".zoidberg", "solver-results")
	if err := solver.WriteResultMarkdown(resultDir, result); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to write result file: %v\n", err)
	}

	return nil
}
