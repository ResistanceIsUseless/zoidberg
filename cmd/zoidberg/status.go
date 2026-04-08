package main

import (
	"fmt"
	"log"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// runStatus queries the live SQLite database and prints a session status
// summary. Useful for inspecting a running or completed session without
// the WebUI. Supports "latest" as a session-id shortcut.
func runStatus(sessionID, dbPath string) error {
	if dbPath == "" {
		dbPath = "zoidberg.db"
	}
	db, err := store.New(dbPath, nil)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	// Resolve "latest".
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

	// ── Session header ─────────────────────────────────
	elapsed := time.Since(session.CreatedAt).Truncate(time.Second)
	if session.Status != "running" {
		elapsed = session.UpdatedAt.Sub(session.CreatedAt).Truncate(time.Second)
	}

	fmt.Printf("╭─ Session Status ─────────────────────────────────────╮\n")
	fmt.Printf("│ ID:        %s\n", session.ID[:8])
	fmt.Printf("│ Target:    %s\n", session.Target)
	fmt.Printf("│ Mode:      %s\n", session.Mode)
	fmt.Printf("│ Status:    %s\n", session.Status)
	fmt.Printf("│ Iteration: %d\n", session.Iteration)
	fmt.Printf("│ Duration:  %s\n", elapsed)
	fmt.Printf("╰──────────────────────────────────────────────────────╯\n\n")

	// ── Entity counts ──────────────────────────────────
	counts, err := db.GetEntityCounts(sessionID)
	if err != nil {
		log.Printf("Warning: could not get entity counts: %v", err)
	} else if len(counts) > 0 {
		fmt.Printf("── Findings ────────────────────────────\n")
		total := 0
		for _, c := range counts {
			fmt.Printf("  %-20s %d\n", c.EntityType, c.Count)
			total += c.Count
		}
		fmt.Printf("  %-20s %d\n", "TOTAL", total)
		fmt.Println()
	}

	// ── Cost breakdown ─────────────────────────────────
	cost, tokens, err := db.GetSessionCost(sessionID)
	if err != nil {
		log.Printf("Warning: could not get session cost: %v", err)
	} else {
		fmt.Printf("── Cost ────────────────────────────────\n")
		fmt.Printf("  Total cost:    $%.4f\n", cost)
		fmt.Printf("  Total tokens:  %d\n", tokens)
		fmt.Println()
	}

	// ── LLM call stats ────────────────────────────────
	llmStats, err := getLLMCallStats(db, sessionID)
	if err != nil {
		log.Printf("Warning: could not get LLM call stats: %v", err)
	} else {
		fmt.Printf("── LLM Calls ───────────────────────────\n")
		fmt.Printf("  Total calls:     %d\n", llmStats.TotalCalls)
		fmt.Printf("  Successful:      %d\n", llmStats.SuccessCalls)
		fmt.Printf("  Failed/errors:   %d\n", llmStats.ErrorCalls)
		if llmStats.TotalCalls > 0 {
			successRate := float64(llmStats.SuccessCalls) / float64(llmStats.TotalCalls) * 100
			fmt.Printf("  Success rate:    %.1f%%\n", successRate)
		}
		fmt.Printf("  Avg latency:     %dms\n", llmStats.AvgLatencyMs)
		fmt.Println()

		if len(llmStats.ByTier) > 0 {
			fmt.Printf("  By tier:\n")
			for tier, ts := range llmStats.ByTier {
				fmt.Printf("    %-8s  calls=%d  errors=%d  cost=$%.4f\n", tier, ts.Calls, ts.Errors, ts.Cost)
			}
			fmt.Println()
		}

		if len(llmStats.ByPurpose) > 0 {
			fmt.Printf("  By purpose:\n")
			for purpose, count := range llmStats.ByPurpose {
				fmt.Printf("    %-30s %d\n", purpose, count)
			}
			fmt.Println()
		}
	}

	// ── Tool run stats ─────────────────────────────────
	toolStats, err := getToolRunStats(db, sessionID)
	if err != nil {
		log.Printf("Warning: could not get tool run stats: %v", err)
	} else if len(toolStats) > 0 {
		fmt.Printf("── Tool Runs ───────────────────────────\n")
		for _, ts := range toolStats {
			fmt.Printf("  %-20s runs=%d  findings=%d  avg=%dms\n",
				ts.Tool, ts.Runs, ts.Findings, ts.AvgDurationMs)
		}
		fmt.Println()
	}

	// ── Recent errors ──────────────────────────────────
	recentErrors, err := getRecentErrors(db, sessionID, 5)
	if err != nil {
		log.Printf("Warning: could not get recent errors: %v", err)
	} else if len(recentErrors) > 0 {
		fmt.Printf("── Recent Errors (last 5) ──────────────\n")
		for _, e := range recentErrors {
			age := time.Since(e.CreatedAt).Truncate(time.Second)
			errTrunc := e.ErrorText
			if len(errTrunc) > 120 {
				errTrunc = errTrunc[:117] + "..."
			}
			fmt.Printf("  [%s ago] tier=%s purpose=%s\n    %s\n",
				age, e.Tier, e.Purpose, errTrunc)
		}
		fmt.Println()
	}

	// ── Bad decisions ──────────────────────────────────
	badDecs, err := db.RecentBadDecisions(sessionID, 5)
	if err != nil {
		log.Printf("Warning: could not get bad decisions: %v", err)
	} else if len(badDecs) > 0 {
		fmt.Printf("── Recent Bad Decisions (last 5) ───────\n")
		for _, bd := range badDecs {
			age := time.Since(bd.CreatedAt).Truncate(time.Second)
			fmt.Printf("  [%s ago] tool=%s target=%s\n    %s\n",
				age, bd.Tool, bd.Target, bd.Reason)
		}
		fmt.Println()
	}

	return nil
}

// llmCallStats aggregates LLM call statistics.
type llmCallStats struct {
	TotalCalls   int
	SuccessCalls int
	ErrorCalls   int
	AvgLatencyMs int64
	ByTier       map[string]tierStats
	ByPurpose    map[string]int
}

type tierStats struct {
	Calls  int
	Errors int
	Cost   float64
}

func getLLMCallStats(db *store.Store, sessionID string) (*llmCallStats, error) {
	calls, err := db.GetLLMCalls(sessionID)
	if err != nil {
		return nil, err
	}

	stats := &llmCallStats{
		ByTier:    make(map[string]tierStats),
		ByPurpose: make(map[string]int),
	}

	var totalLatency int64
	for _, c := range calls {
		stats.TotalCalls++
		totalLatency += c.LatencyMs

		if c.IsError || c.ErrorText != "" {
			stats.ErrorCalls++
		} else {
			stats.SuccessCalls++
		}

		ts := stats.ByTier[c.Tier]
		ts.Calls++
		if c.IsError || c.ErrorText != "" {
			ts.Errors++
		}
		ts.Cost += c.Cost
		stats.ByTier[c.Tier] = ts

		purpose := c.Purpose
		if purpose == "" {
			purpose = "(unknown)"
		}
		stats.ByPurpose[purpose]++
	}

	if stats.TotalCalls > 0 {
		stats.AvgLatencyMs = totalLatency / int64(stats.TotalCalls)
	}
	return stats, nil
}

type toolRunStat struct {
	Tool          string
	Runs          int
	Findings      int
	AvgDurationMs int64
}

func getToolRunStats(db *store.Store, sessionID string) ([]toolRunStat, error) {
	runs, err := db.GetToolRuns(sessionID)
	if err != nil {
		return nil, err
	}

	byTool := make(map[string]*toolRunStat)
	for _, r := range runs {
		ts, ok := byTool[r.Tool]
		if !ok {
			ts = &toolRunStat{Tool: r.Tool}
			byTool[r.Tool] = ts
		}
		ts.Runs++
		ts.Findings += r.FindingsCount
		ts.AvgDurationMs += r.DurationMs
	}

	var result []toolRunStat
	for _, ts := range byTool {
		if ts.Runs > 0 {
			ts.AvgDurationMs /= int64(ts.Runs)
		}
		result = append(result, *ts)
	}
	return result, nil
}

type errorRecord struct {
	Tier      string
	Purpose   string
	ErrorText string
	CreatedAt time.Time
}

func getRecentErrors(db *store.Store, sessionID string, limit int) ([]errorRecord, error) {
	calls, err := db.GetLLMCalls(sessionID)
	if err != nil {
		return nil, err
	}

	var errors []errorRecord
	// Walk backwards to find recent errors.
	for i := len(calls) - 1; i >= 0 && len(errors) < limit; i-- {
		c := calls[i]
		if c.IsError || c.ErrorText != "" {
			errors = append(errors, errorRecord{
				Tier:      c.Tier,
				Purpose:   c.Purpose,
				ErrorText: c.ErrorText,
				CreatedAt: c.CreatedAt,
			})
		}
	}
	return errors, nil
}
