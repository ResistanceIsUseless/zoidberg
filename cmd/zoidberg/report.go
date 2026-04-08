package main

import (
	"context"
	"fmt"
	"log"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/reporting"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// runReportGenerator creates a report for a session.
// It attempts to initialize the LLM router for AI-powered sections
// (executive summary, attack paths, recommendations). If the router
// cannot be initialized, it falls back to a report without AI sections.
func runReportGenerator(sessionID, outputDir, dbPath string) error {
	// Open the database.
	if dbPath == "" {
		dbPath = "zoidberg.db"
	}
	db, err := store.New(dbPath, nil)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	// Handle the "latest" shortcut.
	if sessionID == "latest" {
		sessions, err := db.ListSessions("", 1)
		if err != nil {
			return fmt.Errorf("list sessions: %w", err)
		}
		if len(sessions) == 0 {
			return fmt.Errorf("no sessions found in database")
		}
		sessionID = sessions[0].ID
	}

	log.Printf("Generating report for session %s", sessionID)

	opts := reporting.ReportOptions{
		OutputDir:    outputDir,
		Format:       "markdown",
		IncludeStats: true,
		IncludeRaw:   false,
	}

	// Try to initialize the LLM router for AI-powered report sections.
	// If config or router setup fails, fall back gracefully to a report
	// without AI sections (executive summary, attack paths, etc. are skipped).
	var reportPath string

	cfg, cfgErr := config.Load("config.yaml")
	if cfgErr == nil {
		router, routerErr := llm.NewRouter(cfg)
		if routerErr == nil {
			log.Printf("LLM router initialized — generating AI-powered report")
			reportPath, err = reporting.GenerateReportWithRouter(
				context.Background(), db, router, sessionID, opts)
		} else {
			log.Printf("LLM router unavailable (%v) — generating report without AI sections", routerErr)
			reportPath, err = reporting.GenerateReport(db, sessionID, opts)
		}
	} else {
		log.Printf("Config not loaded (%v) — generating report without AI sections", cfgErr)
		reportPath, err = reporting.GenerateReport(db, sessionID, opts)
	}

	if err != nil {
		return fmt.Errorf("generate report: %w", err)
	}

	log.Printf("Report written to %s", reportPath)
	return nil
}
