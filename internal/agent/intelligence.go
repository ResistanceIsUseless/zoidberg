package agent

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ── Layer 1: Output-Type Intelligence Profiles ─────────────────────────────
//
// Every tool produces a certain *type* of output — web crawl data, port scan
// results, HTTP responses, DNS records, etc. Each output type has characteristic
// signals that indicate interesting discoveries. Profiles are tool-agnostic:
// "port_scan" covers nmap, naabu, masscan — whatever is available.
//
// Tools listed in profile comments are suggestions, not requirements. If a tool
// isn't installed, objectives derived from its output type are still valid and
// should be pursued with whatever tools *are* available.

// Signal is a classified finding from intelligence analysis.
// Signals represent what was *discovered*, not what tool should follow up.
type Signal struct {
	SignalType string `json:"signal_type"` // e.g. "source_exposure", "db_exposed"
	Value      string `json:"value"`       // the actual finding (URL, port, etc.)
	Confidence string `json:"confidence"`  // high | medium | low
	Priority   int    `json:"priority"`    // 1=critical, 2=high, 3=medium, 4=low
	Context    string `json:"context"`     // why this matters
}

// outputTypeRules defines how manifest metadata maps to output types.
// Evaluated in order — first match wins. Each rule checks for required
// tags and/or produces fields. This is the only place that ties tool
// metadata to output categories.
var outputTypeRules = []struct {
	outputType string
	// At least one tag must match (if non-empty).
	anyTag []string
	// At least one produces must match (if non-empty).
	anyProduces []string
}{
	// Order matters — more specific rules first.
	{outputType: "fuzz", anyTag: []string{"fuzz"}},
	{outputType: "vuln_scan", anyTag: []string{"vuln"}, anyProduces: []string{"vulnerability"}},
	{outputType: "source_analysis", anyTag: []string{"code"}, anyProduces: []string{"secret"}},
	{outputType: "web_screenshot", anyTag: []string{"visual"}, anyProduces: []string{"screenshot"}},
	{outputType: "port_scan", anyTag: []string{"ports"}, anyProduces: []string{"port", "service"}},
	{outputType: "dns_resolve", anyTag: []string{"dns"}, anyProduces: []string{"domain"}},
	{outputType: "web_crawl", anyTag: []string{"crawl", "historical"}, anyProduces: []string{"endpoint"}},
	{outputType: "http_response", anyTag: []string{"http", "web"}, anyProduces: []string{"technology"}},
}

// getOutputType determines the output category for a tool manifest.
// Returns empty string if no rule matches (unknown output type — skip analysis).
func getOutputType(manifest *tools.ToolManifest) string {
	tags := setFromSlice(manifest.Tags)
	produces := setFromSlice(manifest.Produces)

	for _, rule := range outputTypeRules {
		tagMatch := len(rule.anyTag) == 0
		for _, t := range rule.anyTag {
			if tags[t] {
				tagMatch = true
				break
			}
		}

		produceMatch := len(rule.anyProduces) == 0
		for _, p := range rule.anyProduces {
			if produces[p] {
				produceMatch = true
				break
			}
		}

		// Both conditions must be satisfiable: if a rule has both anyTag
		// and anyProduces, at least one from each must match. If only one
		// is specified, only that one needs to match.
		if tagMatch && produceMatch {
			return rule.outputType
		}
	}
	return ""
}

// getOutputProfile returns the intelligence profile for a tool's output type,
// or nil if intelligence is disabled, the output type is unknown, or no profile
// is configured for that output type.
func (a *Agent) getOutputProfile(manifest *tools.ToolManifest) *config.OutputTypeProfile {
	if !a.config.Intelligence.Enabled || !a.config.Intelligence.OutputProfiles {
		return nil
	}

	outputType := getOutputType(manifest)
	if outputType == "" {
		return nil
	}

	profile, ok := a.config.Intelligence.Profiles[outputType]
	if !ok {
		return nil
	}
	return &profile
}

// analyzeOutputSignals runs Layer 1 intelligence analysis on tool output.
// It uses the cheap LLM tier to detect signals that structural parsers missed.
// Returns nil signals (not an error) if analysis is skipped or finds nothing.
func (a *Agent) analyzeOutputSignals(
	ctx context.Context,
	manifest *tools.ToolManifest,
	result *tools.RunResult,
	parsedFindings []store.Finding,
) ([]Signal, error) {
	profile := a.getOutputProfile(manifest)
	if profile == nil {
		return nil, nil
	}

	// Skip tiny outputs — not enough data to analyze.
	if len(result.Stdout) < a.config.Intelligence.MinOutputBytes {
		return nil, nil
	}

	sample := sampleRawOutput(result.Stdout, "head_tail", 3000)
	parsedSummary := summarizeParsedFindings(parsedFindings)

	prompt := fmt.Sprintf(
		a.config.Intelligence.Prompts.SignalAnalysis,
		getOutputType(manifest), manifest.Name,
		profile.Guidance,
		strings.Join(profile.Examples, "\n"),
		strings.Join(profile.Priorities, "\n"),
		parsedSummary,
		sample,
	)

	messages := []llm.Message{
		{Role: "system", Content: a.config.Intelligence.Prompts.SignalAnalysisSystem},
		{Role: "user", Content: prompt},
	}

	signals, err := llm.CompleteStructured[[]Signal](llm.WithPurpose(ctx, "signal_analysis"), a.router, "cheap", messages)
	if err != nil {
		return nil, fmt.Errorf("signal analysis: %w", err)
	}

	return signals, nil
}

// signalsToFindings converts intelligence signals to store.Finding records.
// Signals are stored as enriched findings in the existing findings table —
// entity_type is freeform TEXT, metadata is freeform JSON. No schema changes.
func signalsToFindings(sessionID string, toolName string, signals []Signal) []store.Finding {
	findings := make([]store.Finding, 0, len(signals))
	for _, sig := range signals {
		findings = append(findings, store.Finding{
			SessionID:  sessionID,
			EntityType: sig.SignalType,
			Value:      sig.Value,
			SourceTool: toolName + "/intelligence",
			Confidence: sig.Confidence,
			Metadata:   fmt.Sprintf(`{"priority":%d,"context":%q,"source":"layer1"}`, sig.Priority, sig.Context),
		})
	}
	return findings
}

// summarizeParsedFindings creates a compact summary of what the structural
// parsers already extracted, so the LLM knows not to duplicate them.
func summarizeParsedFindings(findings []store.Finding) string {
	if len(findings) == 0 {
		return "(no findings extracted by parsers)"
	}

	counts := make(map[string]int)
	samples := make(map[string][]string)
	for _, f := range findings {
		counts[f.EntityType]++
		if len(samples[f.EntityType]) < 3 {
			samples[f.EntityType] = append(samples[f.EntityType], f.Value)
		}
	}

	var sb strings.Builder
	for entityType, count := range counts {
		sb.WriteString(fmt.Sprintf("- %s: %d found", entityType, count))
		if s, ok := samples[entityType]; ok && len(s) > 0 {
			sb.WriteString(fmt.Sprintf(" (e.g. %s)", strings.Join(s, ", ")))
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

// setFromSlice converts a string slice to a set (map[string]bool) for O(1) lookup.
func setFromSlice(items []string) map[string]bool {
	s := make(map[string]bool, len(items))
	for _, item := range items {
		s[strings.ToLower(item)] = true
	}
	return s
}

// ── Logging helper ─────────────────────────────────────────────────────────

// logSignals emits signal detection results for observability.
func logSignals(toolName string, signals []Signal) {
	if len(signals) == 0 {
		log.Printf("[intelligence] %s: no novel signals detected", toolName)
		return
	}
	for _, s := range signals {
		log.Printf("[intelligence] %s: signal %s (p%d, %s) — %s: %s",
			toolName, s.SignalType, s.Priority, s.Confidence, s.Value, s.Context)
	}
}
