package agent

import (
	"fmt"
	"log"
	"regexp"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// ── CVE-Aware Search Routing ──────────────────────────────────────────────
//
// After findings are parsed, this module scans for CVE identifiers in
// finding values and metadata. For each unique, previously-unseen CVE it:
//   1. Stores it as a vulnerability finding (if not already present).
//   2. Queues targeted follow-up actions: nuclei CVE template scan and
//      NVD/exploit-DB lookup via the discovery action queue.
//
// This ensures CVE references detected by any tool (nmap version detection,
// httpx headers, nuclei, manual notes) automatically trigger verification
// and enrichment without requiring the LLM to notice and decide.

var cvePattern = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,7}`)

// extractCVEsFromFindings scans all findings for CVE identifiers.
// Returns a deduplicated slice of CVE IDs found in values and metadata.
func extractCVEsFromFindings(findings []store.Finding) []string {
	seen := make(map[string]bool)
	var cves []string

	for _, f := range findings {
		for _, match := range cvePattern.FindAllString(f.Value, -1) {
			id := strings.ToUpper(match)
			if !seen[id] {
				seen[id] = true
				cves = append(cves, id)
			}
		}
		for _, match := range cvePattern.FindAllString(f.Metadata, -1) {
			id := strings.ToUpper(match)
			if !seen[id] {
				seen[id] = true
				cves = append(cves, id)
			}
		}
	}
	return cves
}

// routeCVEs processes newly discovered CVE IDs: stores them as vulnerability
// findings (if not already known) and queues targeted follow-up actions.
// Returns the number of new CVEs queued for follow-up.
func (a *Agent) routeCVEs(sessionID string, findings []store.Finding, target string) int {
	cves := extractCVEsFromFindings(findings)
	if len(cves) == 0 {
		return 0
	}

	// Check which CVEs are already known in this session.
	existing, err := a.store.GetFindingValues(sessionID, "vulnerability", 1000)
	if err != nil {
		log.Printf("[cve-routing] Failed to check existing CVEs: %v", err)
		existing = nil
	}
	existingSet := make(map[string]bool, len(existing))
	for _, v := range existing {
		// Normalize: CVE IDs in findings may be embedded in longer strings.
		for _, match := range cvePattern.FindAllString(v, -1) {
			existingSet[strings.ToUpper(match)] = true
		}
	}

	var newCVEs []string
	for _, cve := range cves {
		if !existingSet[cve] {
			newCVEs = append(newCVEs, cve)
		}
	}

	if len(newCVEs) == 0 {
		return 0
	}

	// Store new CVEs as vulnerability findings.
	var cveFindings []store.Finding
	for _, cve := range newCVEs {
		cveFindings = append(cveFindings, store.Finding{
			SessionID:  sessionID,
			EntityType: "vulnerability",
			Value:      cve,
			SourceTool: "cve-routing/auto",
			Confidence: "medium",
			Metadata:   fmt.Sprintf(`{"source":"cve_routing","auto_detected":true}`),
		})
	}

	inserted, saveErr := a.writer.SaveFindings(sessionID, cveFindings)
	if saveErr != nil {
		log.Printf("[cve-routing] Failed to save CVE findings: %v", saveErr)
	} else if inserted > 0 {
		log.Printf("[cve-routing] Stored %d new CVE references", inserted)
	}

	// Queue follow-up actions for each new CVE.
	var actions []ActionSuggestion

	// If there are multiple CVEs, batch them into a single nuclei action
	// with CVE template filter rather than one action per CVE.
	if len(newCVEs) > 0 && a.hasToolAvailable("nuclei") {
		cveList := strings.Join(newCVEs, ",")
		actions = append(actions, ActionSuggestion{
			Objective:    fmt.Sprintf("Verify %d CVE(s) with targeted nuclei templates", len(newCVEs)),
			ToolHint:     "nuclei",
			Args:         map[string]any{"target": target, "flags": fmt.Sprintf("-t cves/ -tags %s", cveList)},
			Reason:       fmt.Sprintf("Auto-detected CVE references: %s — run targeted verification", cveList),
			Priority:     2,
			SignalSource: "cve-routing",
		})
	}

	if len(actions) > 0 {
		a.actionQueue.Push(actions...)
		log.Printf("[cve-routing] Queued %d follow-up actions for %d CVEs", len(actions), len(newCVEs))

		a.emit("cve_routing", EventCVERouting{
			CVEs:    newCVEs,
			Actions: len(actions),
		})
	}

	return len(newCVEs)
}

// hasToolAvailable checks if a tool is available in the registry.
func (a *Agent) hasToolAvailable(toolName string) bool {
	_, err := a.registry.GetTool(toolName)
	return err == nil
}

// EventCVERouting is emitted when CVE-aware routing detects and queues CVE lookups.
type EventCVERouting struct {
	CVEs    []string `json:"cves"`
	Actions int      `json:"actions"`
}
