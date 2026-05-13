package main

import (
	"context"
	"fmt"
	"log"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/reporting"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/store/assetgraph"
)

// runReportGenerator creates a report for a session.
//
// Strategy:
//  1. If Neo4j is configured and reachable, use GraphReportGenerator
//     (exchange-alpha format from the asset graph).
//  2. Otherwise, fall back to the existing SQLite-based ReportGenerator,
//     optionally with LLM-powered sections if the router is available.
func runReportGenerator(sessionID, outputDir, dbPath, format string) error {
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

	if format == "" {
		format = "markdown"
	}
	opts := reporting.ReportOptions{
		OutputDir:    outputDir,
		Format:       format,
		IncludeStats: true,
		IncludeRaw:   false,
	}

	cfg, cfgErr := config.Load("config.yaml")

	// ── Try graph-backed report (exchange-alpha format) ──────────────
	if cfgErr == nil && cfg.GraphStore.Backend == "neo4j" && cfg.GraphStore.Neo4j.URI != "" {
		graphStore, graphErr := assetgraph.New(cfg.GraphStore.Neo4j)
		if graphErr == nil {
			defer graphStore.Close()
			log.Printf("Neo4j connected — generating exchange-alpha format report")

			gen := reporting.NewGraphReportGenerator(db, graphStore)
			reportPath, err := gen.Generate(context.Background(), sessionID, opts)
			if err != nil {
				log.Printf("Graph report failed (%v) — falling back to SQLite report", err)
			} else {
				log.Printf("Report written to %s", reportPath)
				return nil
			}
		} else {
			log.Printf("Neo4j unavailable (%v) — falling back to SQLite report", graphErr)
		}
	}

	// ── Fallback: SQLite-based report ────────────────────────────────
	var reportPath string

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
