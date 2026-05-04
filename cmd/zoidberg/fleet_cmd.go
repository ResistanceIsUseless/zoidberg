package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/ResistanceIsUseless/zoidberg/internal/fleet"
)

// runFleetStatus displays fleet worker health and routing configuration.
func runFleetStatus() error {
	home, _ := os.UserHomeDir()
	fleetConfigPath := filepath.Join(home, ".zoidberg", "fleet.yaml")

	if _, err := os.Stat(fleetConfigPath); os.IsNotExist(err) {
		fmt.Println("No fleet configuration found.")
		fmt.Printf("To configure fleet workers, create %s\n", fleetConfigPath)
		return nil
	}

	fl, err := fleet.New(fleet.Config{PolicyPath: fleetConfigPath})
	if err != nil {
		return fmt.Errorf("load fleet config: %w", err)
	}

	// Run a one-shot health check.
	fl.Start()
	defer fl.Stop()

	// Brief pause for initial health check to complete.
	status := fl.Status()

	fmt.Printf("Fleet status (%d workers)\n\n", len(status))
	for name, ws := range status {
		state := "healthy"
		if !ws.Healthy {
			state = "unhealthy"
			if ws.LastErr != nil {
				state += fmt.Sprintf(" (%v)", ws.LastErr)
			}
		}
		fmt.Printf("  %-20s %s\n", name, state)
	}

	return nil
}
