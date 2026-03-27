package main

import (
	"fmt"
	"log"

	"github.com/ResistanceIsUseless/zoidberg/internal/reporting"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// runReportGenerator creates a report for a session.
func runReportGenerator(sessionID, outputDir string) error {
	// Handle the "latest" shortcut.
	if sessionID == "latest" {
		db, err := store.New("zoidberg.db")
		if err != nil {
			return fmt.Errorf("open database: %w", err)
		}
		defer db.Close()

		// Get sessions sorted by created_at DESC and take the first one
		sessions, err := db.ListSessions("", 1) // Get 1 latest session, any status
		if err != nil {
			return fmt.Errorf("list sessions: %w", err)
		}
		if len(sessions) == 0 {
			return fmt.Errorf("no sessions found in database")
		}
		sessionID = sessions[0].ID
	}

	log.Printf("Generating report for session %s", sessionID)

	// Open the database.
	db, err := store.New("zoidberg.db")
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	// Generate the report.
	opts := reporting.ReportOptions{
		OutputDir:    outputDir,
		Format:       "markdown",
		IncludeStats: true,
		IncludeRaw:   false,
	}

	reportPath, err := reporting.GenerateReport(db, sessionID, opts)
	if err != nil {
		return fmt.Errorf("generate report: %w", err)
	}

	log.Printf("Report written to %s", reportPath)
	return nil
}
