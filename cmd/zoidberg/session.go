package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// runSessionStart creates a new engagement with a workdir structure.
func runSessionStart(name, scopePath, dbPath string) error {
	if name == "" {
		return fmt.Errorf("engagement name is required")
	}

	if dbPath == "" {
		dbPath = "zoidberg.db"
	}
	db, err := store.New(dbPath, nil)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	// Create engagement workdir.
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("get home dir: %w", err)
	}
	engDir := filepath.Join(home, "engagements", name)

	if _, err := os.Stat(engDir); err == nil {
		return fmt.Errorf("engagement directory already exists: %s", engDir)
	}

	dirs := []string{
		engDir,
		filepath.Join(engDir, "artifacts"),
		filepath.Join(engDir, "findings"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0755); err != nil {
			return fmt.Errorf("create dir %s: %w", d, err)
		}
	}

	// Copy scope file if provided.
	if scopePath != "" {
		dst := filepath.Join(engDir, "scope.yaml")
		if err := copyFile(scopePath, dst); err != nil {
			return fmt.Errorf("copy scope file: %w", err)
		}
	}

	// Create notes template.
	notesPath := filepath.Join(engDir, "notes.md")
	notes := fmt.Sprintf("# %s\n\nEngagement started: %s\n\n## Notes\n\n", name, time.Now().Format("2006-01-02 15:04"))
	if err := os.WriteFile(notesPath, []byte(notes), 0644); err != nil {
		return fmt.Errorf("write notes: %w", err)
	}

	// Create DB session.
	objective := fmt.Sprintf("engagement: %s", name)
	sessionID, err := db.CreateSession(name, "engagement", objective)
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}

	fmt.Printf("Engagement created: %s\n", name)
	fmt.Printf("  Session:  %s\n", sessionID)
	fmt.Printf("  Workdir:  %s\n", engDir)
	if scopePath != "" {
		fmt.Printf("  Scope:    %s/scope.yaml\n", engDir)
	}
	fmt.Printf("  Audit:    %s/audit.jsonl\n", engDir)
	fmt.Printf("  Notes:    %s/notes.md\n", engDir)

	return nil
}

// runSessionList lists all sessions.
func runSessionList(dbPath string) error {
	if dbPath == "" {
		dbPath = "zoidberg.db"
	}
	db, err := store.New(dbPath, nil)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	sessions, err := db.ListSessions("", 50)
	if err != nil {
		return fmt.Errorf("list sessions: %w", err)
	}

	if len(sessions) == 0 {
		fmt.Println("No sessions found.")
		return nil
	}

	fmt.Printf("%-36s  %-10s  %-20s  %-8s  %s\n", "ID", "STATUS", "TARGET", "ITERS", "CREATED")
	fmt.Printf("%-36s  %-10s  %-20s  %-8s  %s\n", "----", "------", "------", "-----", "-------")
	for _, s := range sessions {
		target := s.Target
		if len(target) > 20 {
			target = target[:17] + "..."
		}
		fmt.Printf("%-36s  %-10s  %-20s  %-8d  %s\n",
			s.ID, s.Status, target, s.Iteration, s.CreatedAt.Format("2006-01-02 15:04"))
	}

	return nil
}

// runSessionResume marks a session as running and prints its workdir.
func runSessionResume(nameOrID, dbPath string) error {
	if nameOrID == "" {
		return fmt.Errorf("session name or ID is required")
	}

	if dbPath == "" {
		dbPath = "zoidberg.db"
	}
	db, err := store.New(dbPath, nil)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	// Try direct ID lookup first, then search by target.
	session, err := db.GetSession(nameOrID)
	if err != nil {
		// Try as engagement name (stored as target).
		sessions, listErr := db.ListSessions("", 100)
		if listErr != nil {
			return fmt.Errorf("list sessions: %w", listErr)
		}
		for i := range sessions {
			if sessions[i].Target == nameOrID {
				session = &sessions[i]
				break
			}
		}
		if session == nil {
			return fmt.Errorf("session not found: %s", nameOrID)
		}
	}

	if err := db.UpdateSessionStatus(session.ID, "running"); err != nil {
		return fmt.Errorf("update session status: %w", err)
	}

	home, _ := os.UserHomeDir()
	engDir := filepath.Join(home, "engagements", session.Target)

	fmt.Printf("Resumed session: %s\n", session.ID)
	fmt.Printf("  Target:   %s\n", session.Target)
	fmt.Printf("  Mode:     %s\n", session.Mode)
	fmt.Printf("  Status:   running\n")
	if _, err := os.Stat(engDir); err == nil {
		fmt.Printf("  Workdir:  %s\n", engDir)
	}

	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}
