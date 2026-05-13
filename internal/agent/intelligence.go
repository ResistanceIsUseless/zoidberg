package agent

import (
	"context"
	"fmt"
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
// SignalType MUST be one of the canonical store.EntityTypes — the LLM is
// constrained via JSON schema enum, and signalsToFindings normalizes any drift.
type Signal struct {
	SignalType string `json:"signal_type" enum:"subdomain,domain,ip,port,service,endpoint,technology,vulnerability,secret,misconfiguration,info_disclosure,infrastructure,config_leak,fingerprint,source_file,dependency,other" description:"Category of this finding. Must be one of the allowed values."`
	Value      string `json:"value"       description:"The specific finding: a URL, IP:port, header name, config path, etc."`
	Confidence string `json:"confidence"  enum:"high,medium,low" description:"Confidence level of this finding."`
	Priority   int    `json:"priority"    description:"1=critical, 2=high, 3=medium, 4=low"`
	Context    string `json:"context"     description:"Brief explanation of why this matters for security."`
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
// Entity types are normalized to the canonical taxonomy before storage.
func signalsToFindings(sessionID string, toolName string, signals []Signal) []store.Finding {
	findings := make([]store.Finding, 0, len(signals))
	for _, sig := range signals {
		findings = append(findings, store.Finding{
			SessionID:  sessionID,
			EntityType: store.NormalizeEntityType(sig.SignalType),
			Value:      sig.Value,
			SourceTool: toolName + "/intelligence",
			Confidence: sig.Confidence,
			Metadata:   fmt.Sprintf(`{"priority":%d,"context":%q,"source":"layer1"}`, sig.Priority, sig.Context),
		})
	}
	return findings
}

// ── Output Compression ───────────────────────────────────────────────────
//
// Summarizes long tool output to a compact bullet-point digest. Used to
// inject a meaningful summary of the last tool run into the next iteration's
// tool_select prompt instead of just "X findings (ok)". This saves tokens
// when the LLM is deciding what to do next — it sees *what* was found, not
// just a count.

const (
	// compressMinBytes is the minimum raw output size to trigger compression.
	// Below this threshold the output is short enough to skip LLM compression.
	compressMinBytes = 500
	// compressSampleBytes is how much of the raw output to send to the LLM.
	compressSampleBytes = 4000
)

// compressToolOutput uses a cheap LLM call to summarize tool output into
// a short bullet-point digest (max ~200 words). Returns empty string if
// the output is too small or the LLM call fails.
func (a *Agent) compressToolOutput(ctx context.Context, toolName string, stdout []byte, findings []store.Finding) string {
	if len(stdout) < compressMinBytes {
		return ""
	}

	sample := sampleRawOutput(stdout, "head_tail", compressSampleBytes)
	parsedSummary := summarizeParsedFindings(findings)

	prompt := fmt.Sprintf(`Tool: %s
Parsed findings: %s

Raw output sample:
%s

Summarize the security-relevant facts from this tool output in maximum 10 bullet points.
Focus on: hosts/IPs discovered, open ports, services, technologies, vulnerabilities, secrets, misconfigurations.
Omit boilerplate, banner text, and non-actionable data. Be terse — each bullet should be one line.
If the output shows nothing interesting, say "No notable findings."`, toolName, parsedSummary, sample)

	messages := []llm.Message{
		{Role: "system", Content: "You are a security analyst summarizing tool output. Be extremely concise."},
		{Role: "user", Content: prompt},
	}

	resp, err := a.router.Complete(llm.WithPurpose(ctx, "output_compress"), "cheap", messages)
	if err != nil {
		return ""
	}

	summary := strings.TrimSpace(resp.Content)
	// Cap at 500 chars to prevent runaway summaries.
	if len(summary) > 500 {
		summary = summary[:500] + "..."
	}
	return summary
}

// ── Layer 2: Context-Rich AI Review (Change 7.5) ──────────────────────────
//
// After an enrichment completes with ai_review = "smart" or "cheap", the
// agent runs an AI review that receives the full entity context — everything
// known from previous enrichments, sibling entities, and the new data.
// This enables cross-correlation that structural parsers can't do.

// AIReviewResult is the structured response from the intelligence review LLM call.
type AIReviewResult struct {
	// Signals are the findings from the AI review, each with severity,
	// evidence, recommended action, and optionally new entities to create.
	Signals []AIReviewSignal `json:"signals"`
	// FocusRecommendation advises whether to go deeper on this entity,
	// move to siblings, or consider this entity fully explored.
	FocusRecommendation string `json:"focus_recommendation"`
	// TokenWorthy is a self-assessment: was this analysis worth the tokens?
	// Used as a feedback signal for future technique→tier adjustments.
	TokenWorthy bool `json:"token_worthy"`
}

// AIReviewSignal is a single finding from the AI review.
type AIReviewSignal struct {
	SignalType  string              `json:"signal_type" enum:"subdomain,domain,ip,port,service,endpoint,technology,vulnerability,secret,misconfiguration,info_disclosure,infrastructure,config_leak,fingerprint,source_file,dependency,other" description:"Category of this finding. Must be one of the allowed values."`
	Finding     string              `json:"finding"     description:"The specific finding description."`
	Severity    string              `json:"severity"    enum:"critical,high,medium,low,info" description:"Severity level."`
	Evidence    string              `json:"evidence"    description:"Evidence supporting this finding."`
	Action      string              `json:"action"      description:"Recommended follow-up action."`
	NewEntities []AIReviewNewEntity `json:"new_entities,omitempty"`
}

// AIReviewNewEntity is a new entity discovered by AI review that should be
// added to the entity graph.
type AIReviewNewEntity struct {
	Type   string `json:"type"`   // entity type: endpoint, subdomain, ip, etc.
	Value  string `json:"value"`  // the entity itself
	Parent string `json:"parent"` // parent value for context
}

// AIReviewContext holds the assembled context for an intelligence review prompt.
type AIReviewContext struct {
	EntityValue                 string
	EntityType                  string
	ParentValue                 string
	ParentType                  string
	CompletedEnrichmentsSummary string
	CurrentTechnique            string
	CurrentTool                 string
	TruncatedOutput             string
	SiblingsSummary             string
	ProfileGuidance             string
}

// performAIReview runs the context-rich AI review after an enrichment completes.
// It assembles entity context, selects the appropriate analysis profiles, and
// calls the LLM. Returns nil result (not error) if review is skipped.
func (a *Agent) performAIReview(
	ctx context.Context,
	entity *store.Entity,
	technique string,
	toolName string,
	toolOutput []byte,
	tier string, // "smart" or "cheap"
) (*AIReviewResult, error) {
	// Look up which analysis profiles apply to this technique.
	profileNames := ProfilesForTechnique(technique)
	if len(profileNames) == 0 {
		return nil, nil // No profiles → no review needed.
	}

	// Build the profile guidance by combining all applicable profiles.
	var guidanceParts []string
	for _, name := range profileNames {
		profile, ok := a.config.Intelligence.AnalysisProfiles[name]
		if !ok {
			continue
		}
		var section strings.Builder
		section.WriteString(fmt.Sprintf("## %s Analysis\n\n", titleCase(name)))
		section.WriteString(profile.Guidance)
		section.WriteString("\n\n**Examples of valuable findings:**\n")
		for _, ex := range profile.Examples {
			section.WriteString(fmt.Sprintf("- %s\n", ex))
		}
		section.WriteString("\n**Priorities:**\n")
		for _, p := range profile.Priorities {
			section.WriteString(fmt.Sprintf("- %s\n", p))
		}
		guidanceParts = append(guidanceParts, section.String())
	}
	if len(guidanceParts) == 0 {
		return nil, nil // No profiles configured.
	}

	// Get entity with enrichments for full context.
	entityWithEnrich, err := a.store.GetEntityWithEnrichments(entity.ID)
	if err != nil {
		return nil, fmt.Errorf("get entity context: %w", err)
	}

	// Build completed enrichments summary.
	var enrichSummary strings.Builder
	for _, en := range entityWithEnrich.Enrichments {
		if en.Status != store.EnrichmentComplete {
			continue
		}
		enrichSummary.WriteString(fmt.Sprintf("**%s** (via %s): %d findings",
			en.Technique, en.Tool, en.FindingsCount))
		if en.Notes != "" {
			enrichSummary.WriteString(fmt.Sprintf(" — %s", en.Notes))
		}
		enrichSummary.WriteByte('\n')
	}
	if enrichSummary.Len() == 0 {
		enrichSummary.WriteString("(first enrichment — no prior context)")
	}

	// Get parent entity info.
	parentValue := "(root target)"
	parentType := ""
	if entity.ParentID != nil {
		parent, pErr := a.store.GetEntity(*entity.ParentID)
		if pErr == nil && parent != nil {
			parentValue = parent.Value
			parentType = parent.EntityType
		}
	}

	// Get sibling entities for cross-correlation context.
	siblings, _ := a.store.GetSiblingEntities(entity.ID, 5)
	var sibSummary strings.Builder
	if len(siblings) == 0 {
		sibSummary.WriteString("(no sibling entities)")
	}
	for _, sib := range siblings {
		sibSummary.WriteString(fmt.Sprintf("- %s (%s): status=%s",
			sib.Value, sib.EntityType, string(sib.Status)))
		if sib.Severity != "" {
			sibSummary.WriteString(fmt.Sprintf(", severity=%s", sib.Severity))
		}
		sibSummary.WriteByte('\n')
	}

	// Truncate output to a reasonable size for the prompt.
	truncatedOutput := sampleRawOutput(toolOutput, "head_tail", 4000)

	// Build the prompt using the template.
	reviewCtx := AIReviewContext{
		EntityValue:                 entity.Value,
		EntityType:                  entity.EntityType,
		ParentValue:                 parentValue,
		ParentType:                  parentType,
		CompletedEnrichmentsSummary: enrichSummary.String(),
		CurrentTechnique:            technique,
		CurrentTool:                 toolName,
		TruncatedOutput:             truncatedOutput,
		SiblingsSummary:             sibSummary.String(),
		ProfileGuidance:             strings.Join(guidanceParts, "\n---\n\n"),
	}

	prompt := buildAIReviewPrompt(reviewCtx)
	systemPrompt := a.loadPrompt("intelligence_review.md", defaultIntelligenceReviewSystem)

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: prompt},
	}

	// Use the appropriate tier for the LLM call.
	result, err := llm.CompleteStructured[AIReviewResult](
		llm.WithPurpose(ctx, "intelligence_review"),
		a.router, tier, messages,
	)
	if err != nil {
		return nil, fmt.Errorf("intelligence review: %w", err)
	}

	return &result, nil
}

// buildAIReviewPrompt assembles the full prompt from the review context.
// This is separate from the template file — the template provides the
// system-level framing, this builds the user-level content.
func buildAIReviewPrompt(rc AIReviewContext) string {
	var sb strings.Builder

	sb.WriteString(fmt.Sprintf("## Entity Under Review\n\n"))
	sb.WriteString(fmt.Sprintf("**Entity**: %s (%s)\n", rc.EntityValue, rc.EntityType))
	sb.WriteString(fmt.Sprintf("**Parent**: %s (%s)\n\n", rc.ParentValue, rc.ParentType))

	sb.WriteString("### What We Know (from previous enrichments)\n")
	sb.WriteString(rc.CompletedEnrichmentsSummary)
	sb.WriteString("\n\n")

	sb.WriteString(fmt.Sprintf("### New Data (from %s via %s)\n", rc.CurrentTechnique, rc.CurrentTool))
	sb.WriteString(rc.TruncatedOutput)
	sb.WriteString("\n\n")

	sb.WriteString("### Related Entities\n")
	sb.WriteString(rc.SiblingsSummary)
	sb.WriteString("\n\n---\n\n")

	sb.WriteString(rc.ProfileGuidance)

	return sb.String()
}

// defaultIntelligenceReviewSystem is the fallback system prompt for AI review.
const defaultIntelligenceReviewSystem = `You are an expert penetration tester reviewing enrichment data.
Analyze ALL context — entity history, new data, and sibling entities — to find
patterns, correlations, and attack chains that structural parsers cannot detect.
Focus on the 3-5 most significant findings that should change what the agent does next.
Respond as JSON with signals, focus_recommendation, and token_worthy fields.

IMPORTANT: Each signal's signal_type MUST be one of these exact values:
subdomain, domain, ip, port, service, endpoint, technology,
vulnerability, secret, misconfiguration, info_disclosure,
infrastructure, config_leak, fingerprint, source_file, dependency, other

Do NOT invent new signal types. Use "misconfiguration" for missing headers, weak cookies, etc.
Use "info_disclosure" for exposed files, data leaks, etc. Use "other" only as a last resort.

Each signal's "finding" field must be specific and concrete — include the actual URL, IP:port,
header name, file path, or config value. Do NOT repeat the same finding with different wording.

CRITICAL: For web-related findings (exposed files, endpoints, admin panels, config leaks, etc.),
the "finding" MUST include the full URL with scheme and host — e.g. "https://target.example.com/.env",
NOT just ".env" or "/.env". The entity under review contains the target host; use it to construct full URLs.`

// aiReviewSignalsToFindings converts AI review signals to store.Finding records.
// Entity types are normalized to the canonical taxonomy before storage.
func aiReviewSignalsToFindings(sessionID, toolName, technique string, signals []AIReviewSignal) []store.Finding {
	findings := make([]store.Finding, 0, len(signals))
	for _, sig := range signals {
		entityType := store.NormalizeEntityType(sig.SignalType)
		findings = append(findings, store.Finding{
			SessionID:  sessionID,
			EntityType: entityType,
			Value:      sig.Finding,
			SourceTool: fmt.Sprintf("%s/llm_review/%s", toolName, technique),
			Confidence: severityToConfidence(sig.Severity),
			Metadata:   fmt.Sprintf(`{"severity":%q,"evidence":%q,"action":%q,"source":"layer2"}`, sig.Severity, sig.Evidence, sig.Action),
		})
	}
	return findings
}

// severityToConfidence maps severity levels to confidence strings.
func severityToConfidence(severity string) string {
	switch severity {
	case "critical", "high":
		return "high"
	case "medium":
		return "medium"
	default:
		return "low"
	}
}

// ── Token Budget Tracking (Change 7.6) ────────────────────────────────────

// canAffordAIReview checks whether the token budget allows an AI review
// call at the given tier. Returns false if the budget is exhausted.
func (a *Agent) canAffordAIReview(tier string) bool {
	budget := a.config.Intelligence.TokenBudget
	switch tier {
	case "smart":
		return a.aiReviewSmartTokens < budget.MaxSmartTokens
	case "cheap":
		return a.aiReviewCheapTokens < budget.MaxCheapTokens
	default:
		return false
	}
}

// recordAIReviewTokens adds estimated token usage for an AI review call.
// The estimate is based on prompt + response size since the router doesn't
// break down usage by purpose.
func (a *Agent) recordAIReviewTokens(tier string, estimatedTokens int) {
	switch tier {
	case "smart":
		a.aiReviewSmartTokens += estimatedTokens
	case "cheap":
		a.aiReviewCheapTokens += estimatedTokens
	}
}

// estimateReviewTokens provides a rough token estimate for an AI review call
// based on the output size. Each ~4 chars ≈ 1 token. The prompt overhead
// (profiles, entity context, siblings) adds ~500-1000 tokens.
func estimateReviewTokens(outputBytes int) int {
	// Input tokens: output + prompt overhead.
	inputTokens := (outputBytes / 4) + 800
	// Output tokens: typically 200-500 for a structured review.
	outputTokens := 400
	return inputTokens + outputTokens
}

// countNewEntities counts the total new entities across all AI review signals.
func countNewEntities(signals []AIReviewSignal) int {
	n := 0
	for _, sig := range signals {
		n += len(sig.NewEntities)
	}
	return n
}

// titleCase capitalises the first letter of a string.
func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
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

// ── Layer 2: Enrichment-Driven Profile Selection (Change 7.4) ─────────────
//
// Maps enrichment techniques (from config.EnrichmentTechnique) to analysis
// profiles (from config.AnalysisProfile). When an enrichment completes and
// has ai_review = "smart" or "cheap", we look up which profiles apply and
// run AI review with those profiles' guidance/examples/priorities.
//
// A technique can trigger MULTIPLE profiles (e.g., web_probe triggers both
// infrastructure and security_posture analysis). Techniques not listed here
// don't trigger AI review — structural parsers handle them.

// profileMapping maps enrichment technique names to the analysis profiles
// that should be used when reviewing that technique's output.
var profileMapping = map[string][]string{
	"web_probe":        {"infrastructure", "security_posture"},
	"crawl":            {"attack_surface"},
	"js_analysis":      {"attack_surface", "secrets"},
	"fuzz":             {"attack_surface"},
	"vuln_scan":        {"vulnerability"},
	"xss_test":         {"vulnerability"},
	"sqli_test":        {"vulnerability"},
	"ssrf_test":        {"vulnerability"},
	"auth_test":        {"vulnerability"},
	"leak_check":       {"secrets"},
	"repo_scan":        {"secrets", "source_analysis"},
	"tech_fingerprint": {"infrastructure"},
	"whois":            {"infrastructure"},
	// These don't trigger AI review — structural parsers handle them:
	// "passive_enum", "dns_brute", "dns_resolve", "port_scan",
	// "cdn_check", "cert_graph", "screenshot", "wayback", "archive_enum",
	// "asn_map", "google_dork", "host_discovery", "reverse_dns",
	// "param_mining", "reflection_check", "ipv6_scan"
}

// ProfilesForTechnique returns the analysis profile names that apply to
// a given enrichment technique. Returns nil if the technique doesn't
// trigger AI review (structural-only techniques).
func ProfilesForTechnique(technique string) []string {
	profiles, ok := profileMapping[technique]
	if !ok {
		return nil
	}
	return profiles
}

// ── Logging helper ─────────────────────────────────────────────────────────

// logSignals is a no-op — signal events are emitted through the event system.
func logSignals(toolName string, signals []Signal) {
	// Intentionally quiet — signals are visible through signals_detected events.
}
