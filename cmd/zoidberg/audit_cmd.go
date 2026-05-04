package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/pkg/audit"
)

// runAuditVerify checks the hash chain integrity of an audit JSONL file.
func runAuditVerify(path string) error {
	if path == "" {
		return fmt.Errorf("audit file path is required")
	}

	if err := audit.Verify(path); err != nil {
		fmt.Printf("FAILED  %s\n", path)
		fmt.Printf("  Error: %v\n", err)
		return nil
	}

	// Count events for summary.
	f, err := os.Open(path)
	if err != nil {
		fmt.Printf("OK  %s (chain intact)\n", path)
		return nil
	}
	defer f.Close()

	count := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024)
	for scanner.Scan() {
		count++
	}

	fmt.Printf("OK  %s\n", path)
	fmt.Printf("  Events: %d\n", count)
	fmt.Printf("  Chain:  intact\n")

	return nil
}

// runAuditExport reads an audit JSONL file and renders a markdown summary.
func runAuditExport(path, format string) error {
	if path == "" {
		return fmt.Errorf("audit file path is required")
	}

	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open audit file: %w", err)
	}
	defer f.Close()

	var events []audit.Event
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024)
	for scanner.Scan() {
		var e audit.Event
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			continue
		}
		events = append(events, e)
	}

	if len(events) == 0 {
		fmt.Println("No events found in audit file.")
		return nil
	}

	switch format {
	case "markdown", "md":
		return exportMarkdown(os.Stdout, events, path)
	default:
		return exportMarkdown(os.Stdout, events, path)
	}
}

func exportMarkdown(w *os.File, events []audit.Event, path string) error {
	fmt.Fprintf(w, "# Audit Export\n\n")
	fmt.Fprintf(w, "**Source:** %s  \n", path)
	fmt.Fprintf(w, "**Events:** %d  \n", len(events))

	if len(events) > 0 {
		fmt.Fprintf(w, "**First:** %s  \n", events[0].Timestamp.Format(time.RFC3339))
		fmt.Fprintf(w, "**Last:** %s  \n", events[len(events)-1].Timestamp.Format(time.RFC3339))
	}

	// Group by actor.
	actors := make(map[string]int)
	toolCounts := make(map[string]int)
	var errors []audit.Event

	for _, e := range events {
		actors[e.Actor]++
		if e.Tool != "" {
			toolCounts[e.Tool]++
		}
		if e.Err != "" {
			errors = append(errors, e)
		}
	}

	fmt.Fprintf(w, "\n## Actors\n\n")
	for actor, count := range actors {
		fmt.Fprintf(w, "- **%s**: %d events\n", actor, count)
	}

	fmt.Fprintf(w, "\n## Tool Usage\n\n")
	fmt.Fprintf(w, "| Tool | Count |\n|------|-------|\n")
	for tool, count := range toolCounts {
		fmt.Fprintf(w, "| %s | %d |\n", tool, count)
	}

	fmt.Fprintf(w, "\n## Timeline\n\n")
	fmt.Fprintf(w, "| Time | Actor | Event | Tool | Target | Duration |\n")
	fmt.Fprintf(w, "|------|-------|-------|------|--------|----------|\n")
	for _, e := range events {
		target := e.Target
		if len(target) > 30 {
			target = target[:27] + "..."
		}
		duration := ""
		if e.DurationMs > 0 {
			duration = fmt.Sprintf("%dms", e.DurationMs)
		}
		tool := e.Tool
		if tool == "" {
			tool = "-"
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s |\n",
			e.Timestamp.Format("15:04:05"),
			e.Actor,
			e.EventType,
			tool,
			target,
			duration,
		)
	}

	if len(errors) > 0 {
		fmt.Fprintf(w, "\n## Errors (%d)\n\n", len(errors))
		for _, e := range errors {
			fmt.Fprintf(w, "- **%s** %s: %s\n", e.Timestamp.Format("15:04:05"), e.Tool, truncateStr(e.Err, 100))
		}
	}

	return nil
}

func truncateStr(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > n {
		return s[:n-3] + "..."
	}
	return s
}
