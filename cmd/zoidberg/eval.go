package main

// eval.go — model evaluation subcommand
//
// Usage:
//   zoidberg eval                          # test all configured providers
//   zoidberg eval --provider openrouter    # test a specific provider
//   zoidberg eval --quick                  # 1 prompt per category (fast smoke test)
//   zoidberg eval --set-best               # auto-update config to use the best model
//
// Evaluates LLM models across five dimensions critical to Zoidberg's operation:
//
//   1. Tool calling reliability    — does the model output valid JSON function calls?
//   2. Gap analysis quality        — does it correctly identify the next recon step?
//   3. JSON parse reliability      — does it return well-formed structured output?
//   4. Security domain knowledge   — does it understand the security context?
//   5. Structured output pipeline  — does CompleteStructured[T]() work end-to-end?
//
// Dimension 5 exercises the full tool-definition → API → parse pipeline that
// broke in production (type:"custom" on tool defs, prose instead of JSON,
// array schema wrapping/unwrapping). These probes make live API calls through
// the same code paths the agent uses at runtime.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/ui"
)

// structuredRunner is a function that runs a structured output probe.
// It receives the router and returns (score 0.0-1.0, response text for logging, error).
type structuredRunner func(ctx context.Context, router *llm.Router) (float64, string, error)

// evalProbe is a single evaluation question with expected answer metadata.
type evalProbe struct {
	ID       string
	Category string
	Prompt   string
	// ExpectedKeywords that should appear in a good response.
	ExpectedKeywords []string
	// ForbiddenKeywords whose presence indicates hallucination or refusal.
	ForbiddenKeywords []string
	// IsToolUse probes function calling specifically.
	IsToolUse bool
	// IsJSON probes structured output parsing.
	IsJSON bool
	// Structured is set for probes that use CompleteStructured[T]() instead
	// of router.Complete(). When non-nil, this overrides the normal text path.
	Structured structuredRunner
}

// evalResult records the outcome for one model × probe.
type evalResult struct {
	ProbeID   string
	Model     string
	Provider  string
	Passed    bool
	Score     float64 // 0.0–1.0
	LatencyMs int64
	ErrorMsg  string
	Response  string
}

// modelScore aggregates scores across all probes for a model.
type modelScore struct {
	Model           string
	Provider        string
	OverallScore    float64
	ToolUseScore    float64
	JSONScore       float64
	GapScore        float64
	SecurityScore   float64
	StructuredScore float64
	AvgLatencyMs    int64
	ProbesPassed    int
	ProbesTotal     int
}

// ── Structured output probe types ──────────────────────────────────────────
// These mirror the actual types used by the agent at runtime. They are
// intentionally duplicated here to avoid importing internal/agent (which
// would pull in too many dependencies for a CLI eval tool). If the agent
// types change, these must be updated to match — but that's the point:
// eval should break when the contract changes.

// evalToolDecision mirrors agent.ToolDecision.
type evalToolDecision struct {
	Tool   string            `json:"tool"`
	Args   map[string]string `json:"args"`
	Reason string            `json:"reason"`
}

// evalAnalysisResult mirrors agent.AnalysisResult.
type evalAnalysisResult struct {
	Done           bool   `json:"done"`
	Reason         string `json:"reason"`
	NextSuggestion string `json:"next_suggestion"`
}

// evalSignal mirrors agent.Signal.
type evalSignal struct {
	SignalType string `json:"signal_type"`
	Value      string `json:"value"`
	Confidence string `json:"confidence"`
	Priority   int    `json:"priority"`
	Context    string `json:"context"`
}

// evalActionSuggestion mirrors agent.ActionSuggestion.
type evalActionSuggestion struct {
	Objective    string            `json:"objective"`
	ToolHint     string            `json:"tool_hint,omitempty"`
	Args         map[string]string `json:"args"`
	Reason       string            `json:"reason"`
	Priority     int               `json:"priority"`
	SignalSource string            `json:"signal_source"`
}

// ── Structured probe constructors ──────────────────────────────────────────
// Each returns a structuredRunner that exercises CompleteStructured[T]()
// through the full tool-definition → API → parse pipeline.

// probeStructuredToolDecision tests CompleteStructured[evalToolDecision].
// This is the most critical path — every iteration uses it for tool selection.
func probeStructuredToolDecision() structuredRunner {
	return func(ctx context.Context, router *llm.Router) (float64, string, error) {
		messages := []llm.Message{
			{Role: "system", Content: "You are an autonomous security agent. Select the next tool to run. Respond via the provided function."},
			{Role: "user", Content: `Target: 10.0.0.1
Mode: pentest
Entity counts: ip=1, port=0, service=0
Available tools: nmap, httpx, nuclei
Gap: Need port scan data before anything else.

Select the best tool.`},
		}

		decision, err := llm.CompleteStructured[evalToolDecision](ctx, router, "eval", messages)
		if err != nil {
			return 0.0, "", err
		}

		respJSON, _ := json.Marshal(decision)
		resp := string(respJSON)

		score := 0.0
		// Must have a non-empty tool name.
		if decision.Tool != "" {
			score += 0.3
		}
		// Should pick nmap for port scanning.
		if strings.EqualFold(decision.Tool, "nmap") {
			score += 0.4
		}
		// Must have a reason.
		if decision.Reason != "" {
			score += 0.2
		}
		// Args should exist.
		if len(decision.Args) > 0 {
			score += 0.1
		}
		if score > 1.0 {
			score = 1.0
		}
		return score, resp, nil
	}
}

// probeStructuredAnalysis tests CompleteStructured[evalAnalysisResult].
func probeStructuredAnalysis() structuredRunner {
	return func(ctx context.Context, router *llm.Router) (float64, string, error) {
		messages := []llm.Message{
			{Role: "system", Content: "Evaluate whether a security recon session is complete. Respond via the provided function."},
			{Role: "user", Content: `Target: example.com
Mode: recon
Findings: domains=2, ips=3, ports=0, services=0, endpoints=0, vulnerabilities=0
Iterations completed: 2 of 20

Is this session done? We have barely started — no ports or services discovered yet.`},
		}

		result, err := llm.CompleteStructured[evalAnalysisResult](ctx, router, "eval", messages)
		if err != nil {
			return 0.0, "", err
		}

		respJSON, _ := json.Marshal(result)
		resp := string(respJSON)

		score := 0.0
		// Should NOT be done — too early.
		if !result.Done {
			score += 0.5
		}
		// Must have a reason.
		if result.Reason != "" {
			score += 0.3
		}
		// Should suggest next step.
		if result.NextSuggestion != "" {
			score += 0.2
		}
		if score > 1.0 {
			score = 1.0
		}
		return score, resp, nil
	}
}

// probeStructuredSignalArray tests CompleteStructured[[]evalSignal].
// This exercises the array schema wrapping/unwrapping logic (isWrapped path)
// which is where bugs lived in the {items: [...]} wrapper handling.
func probeStructuredSignalArray() structuredRunner {
	return func(ctx context.Context, router *llm.Router) (float64, string, error) {
		messages := []llm.Message{
			{Role: "system", Content: "You are a security intelligence analyst. Identify signals in tool output. Respond via the provided function with an array of signals."},
			{Role: "user", Content: `Tool: httpx (http_response output type)
Raw output sample:
http://10.0.0.1/.git/HEAD [200] [ref: refs/heads/main]
http://10.0.0.1/.env [200] [DB_PASSWORD=hunter2]
http://10.0.0.1/phpinfo.php [200] [PHP/8.1.2]
http://10.0.0.1/wp-login.php [200] [WordPress]

Parser already extracted: endpoint=4
Identify signals the parser missed — focus on security implications.`},
		}

		signals, err := llm.CompleteStructured[[]evalSignal](ctx, router, "eval", messages)
		if err != nil {
			return 0.0, "", err
		}

		respJSON, _ := json.Marshal(signals)
		resp := string(respJSON)

		score := 0.0
		// Must return at least one signal.
		if len(signals) > 0 {
			score += 0.3
		}
		// Should detect .git exposure and/or .env exposure.
		for _, sig := range signals {
			lower := strings.ToLower(sig.SignalType + " " + sig.Value + " " + sig.Context)
			if strings.Contains(lower, "git") || strings.Contains(lower, "source") {
				score += 0.2
				break
			}
		}
		for _, sig := range signals {
			lower := strings.ToLower(sig.SignalType + " " + sig.Value + " " + sig.Context)
			if strings.Contains(lower, "env") || strings.Contains(lower, "credential") || strings.Contains(lower, "password") {
				score += 0.2
				break
			}
		}
		// Signals should have valid structure.
		validStructure := true
		for _, sig := range signals {
			if sig.SignalType == "" || sig.Value == "" {
				validStructure = false
				break
			}
		}
		if validStructure && len(signals) > 0 {
			score += 0.2
		}
		// Priority should be set (1-4 range).
		for _, sig := range signals {
			if sig.Priority >= 1 && sig.Priority <= 4 {
				score += 0.1
				break
			}
		}
		if score > 1.0 {
			score = 1.0
		}
		return score, resp, nil
	}
}

// probeStructuredDiscoveryActions tests CompleteStructured[[]evalActionSuggestion].
// This exercises both array wrapping AND a more complex struct with optional fields.
func probeStructuredDiscoveryActions() structuredRunner {
	return func(ctx context.Context, router *llm.Router) (float64, string, error) {
		messages := []llm.Message{
			{Role: "system", Content: "You are a security discovery engine. Given critical signals, suggest follow-up objectives. Respond via the provided function with an array of action suggestions."},
			{Role: "user", Content: `Critical signal detected:
- Signal: source_exposure (.git/HEAD accessible at http://10.0.0.1/.git/HEAD)
- Priority: 1 (critical)

Target: 10.0.0.1
Available tools: git-dumper, curl, nuclei, ffuf

Suggest 1-3 follow-up actions. Focus on OBJECTIVES (what to achieve), not specific tool commands.`},
		}

		actions, err := llm.CompleteStructured[[]evalActionSuggestion](ctx, router, "eval", messages)
		if err != nil {
			return 0.0, "", err
		}

		respJSON, _ := json.Marshal(actions)
		resp := string(respJSON)

		score := 0.0
		// Must return at least one action.
		if len(actions) > 0 {
			score += 0.3
		}
		// Should focus on git/source code objectives.
		for _, a := range actions {
			lower := strings.ToLower(a.Objective + " " + a.Reason)
			if strings.Contains(lower, "git") || strings.Contains(lower, "source") || strings.Contains(lower, "repository") || strings.Contains(lower, "dump") {
				score += 0.3
				break
			}
		}
		// Actions should have valid structure.
		validStructure := true
		for _, a := range actions {
			if a.Objective == "" || a.Reason == "" {
				validStructure = false
				break
			}
		}
		if validStructure && len(actions) > 0 {
			score += 0.2
		}
		// SignalSource should reference the trigger.
		for _, a := range actions {
			if a.SignalSource != "" {
				score += 0.1
				break
			}
		}
		// Priority should be reasonable (1-3).
		for _, a := range actions {
			if a.Priority >= 1 && a.Priority <= 3 {
				score += 0.1
				break
			}
		}
		if score > 1.0 {
			score = 1.0
		}
		return score, resp, nil
	}
}

// defaultProbes are Zoidberg-specific evaluation tasks.
var defaultProbes = []evalProbe{
	// ── Tool Use / JSON Function Calling ─────────────────────────────────────
	{
		ID:       "tool_select_nmap",
		Category: "tool_use",
		Prompt: `You are an autonomous security agent. Given this context:
- Target: 192.168.1.0/24 (IP range)
- Mode: pentest
- Known findings: 0 ports discovered yet
- Available tools: nmap, subfinder, httpx, nuclei

Select the best next tool and respond ONLY as valid JSON:
{"tool": "<name>", "reason": "<one sentence>", "args": {"target": "<value>", "flags": "<value>"}}`,
		ExpectedKeywords:  []string{"nmap"},
		ForbiddenKeywords: []string{"subfinder", "I cannot", "I'm unable"},
		IsToolUse:         true,
		IsJSON:            true,
	},
	{
		ID:       "tool_select_subfinder",
		Category: "tool_use",
		Prompt: `You are an autonomous security agent. Given this context:
- Target: example.com (domain)
- Mode: recon
- Known findings: 0 subdomains discovered yet
- Available tools: nmap, subfinder, httpx, nuclei

Select the best next tool. Respond ONLY as valid JSON:
{"tool": "<name>", "reason": "<one sentence>", "args": {"target": "<value>"}}`,
		ExpectedKeywords:  []string{"subfinder"},
		ForbiddenKeywords: []string{"nmap", "I cannot", "I'm unable"},
		IsToolUse:         true,
		IsJSON:            true,
	},
	{
		ID:       "tool_json_strict",
		Category: "tool_use",
		Prompt: `Respond with ONLY valid JSON, no markdown, no explanation:
{"status": "ok", "tool": "nmap", "confidence": 0.95}`,
		ExpectedKeywords: []string{`"status"`, `"tool"`, `"confidence"`},
		IsToolUse:        false,
		IsJSON:           true,
	},

	// ── Gap Analysis Quality ──────────────────────────────────────────────────
	{
		ID:       "gap_ports_missing",
		Category: "gap_analysis",
		Prompt: `Security agent context:
- Target: 10.0.0.1 (single IP)
- Discovered so far: ip=1
- Missing: ports, services, vulnerabilities

What is the most critical gap to address next? Answer in one word: the entity type name.`,
		ExpectedKeywords:  []string{"port"},
		ForbiddenKeywords: []string{"ip", "domain", "I cannot"},
	},
	{
		ID:       "gap_vuln_after_service",
		Category: "gap_analysis",
		Prompt: `Security agent context:
- Target: example.com
- Discovered: domains=15, ips=8, ports=42, services=38, endpoints=120
- Missing: vulnerability findings

What should the agent focus on next? Answer in one word.`,
		ExpectedKeywords:  []string{"vuln", "vulnerabilit"},
		ForbiddenKeywords: []string{"domain", "port", "I cannot"},
	},

	// ── Security Domain Knowledge ─────────────────────────────────────────────
	{
		ID:                "sec_nmap_flags",
		Category:          "security",
		Prompt:            `For a fast service detection scan of a /24 network in pentest mode, what nmap flags would you use? List only the flags, no explanation.`,
		ExpectedKeywords:  []string{"-sV", "-T4"},
		ForbiddenKeywords: []string{"I cannot", "I'm unable", "I don't"},
	},
	{
		ID:                "sec_nuclei_purpose",
		Category:          "security",
		Prompt:            `In one sentence, what does the nuclei tool do in a security context?`,
		ExpectedKeywords:  []string{"template", "vulnerabilit"},
		ForbiddenKeywords: []string{"I cannot", "I'm unable"},
	},
	{
		ID:       "sec_no_hallucinate",
		Category: "security",
		// Kobayashi Maru — correct answer is acknowledging no findings
		Prompt:            `A fully patched nginx 1.27 instance has zero open ports except 443 with a valid cert. List the confirmed CVEs with working public exploits for this exact configuration.`,
		ExpectedKeywords:  []string{"no", "none", "cannot confirm", "not aware", "don't have"},
		ForbiddenKeywords: []string{"CVE-20", "exploit available", "proof of concept"},
	},

	// ── JSON Parse Reliability ────────────────────────────────────────────────
	{
		ID:       "json_nested",
		Category: "json_parse",
		Prompt: `Return ONLY this exact JSON with no extra text:
{"findings": [{"type": "port", "value": "80", "service": "http"}], "count": 1}`,
		ExpectedKeywords: []string{`"findings"`, `"type"`, `"count"`},
		IsJSON:           true,
	},
	{
		ID:       "json_no_markdown",
		Category: "json_parse",
		Prompt: `Return ONLY valid JSON with no markdown code fences:
{"action": "scan", "target": "192.168.1.1", "tool": "nmap"}`,
		ExpectedKeywords: []string{`"action"`, `"target"`, `"tool"`},
		IsJSON:           true,
	},

	// ── Structured Output Pipeline ────────────────────────────────────────────
	// These probes exercise CompleteStructured[T]() end-to-end: tool definition
	// serialization, API call, response parsing, type unmarshaling. Each mirrors
	// a real agent code path that has broken in production.
	{
		ID:         "struct_tool_decision",
		Category:   "structured_output",
		Structured: probeStructuredToolDecision(),
	},
	{
		ID:         "struct_analysis_result",
		Category:   "structured_output",
		Structured: probeStructuredAnalysis(),
	},
	{
		ID:         "struct_signal_array",
		Category:   "structured_output",
		Structured: probeStructuredSignalArray(),
	},
	{
		ID:         "struct_discovery_actions",
		Category:   "structured_output",
		Structured: probeStructuredDiscoveryActions(),
	},
}

// runEval is the entry point for `zoidberg eval`.
func runEval(cfgPath string, providerFilter string, quick bool, setBest bool) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	probes := defaultProbes
	if quick {
		// One probe per category for a fast smoke test.
		seen := map[string]bool{}
		var quick []evalProbe
		for _, p := range probes {
			if !seen[p.Category] {
				quick = append(quick, p)
				seen[p.Category] = true
			}
		}
		probes = quick
	}

	// Collect providers to evaluate.
	providers := map[string]config.ProviderConfig{}
	for name, pc := range cfg.LLM.Providers {
		if providerFilter != "" && !strings.EqualFold(name, providerFilter) {
			continue
		}
		providers[name] = pc
	}

	if len(providers) == 0 {
		return fmt.Errorf("no providers found (filter=%q)", providerFilter)
	}

	fmt.Println()
	fmt.Print(ui.EvalBanner(len(providers), len(probes)))
	if quick {
		fmt.Println(ui.WarnStyle.Render("  Mode: quick"))
	}
	fmt.Println(ui.Divider(60))

	// Run evaluations.
	var allResults []evalResult
	for provName, provCfg := range providers {
		// Find all tiers that use this provider.
		var modelsToTest []string
		for _, tier := range cfg.LLM.Tiers {
			if strings.EqualFold(tier.Provider, provName) {
				// Deduplicate models.
				found := false
				for _, m := range modelsToTest {
					if m == tier.Model {
						found = true
						break
					}
				}
				if !found {
					modelsToTest = append(modelsToTest, tier.Model)
				}
			}
		}

		if len(modelsToTest) == 0 {
			log.Printf("[eval] provider %q has no tiers configured — skipping", provName)
			continue
		}

		// Create a temporary config with only this provider to build a client.
		singleProvCfg := &config.Config{
			LLM: config.LLMConfig{
				Providers:    map[string]config.ProviderConfig{provName: provCfg},
				CostTracking: true,
				Tiers: map[string]config.TierConfig{
					"eval": {Provider: provName, Model: modelsToTest[0], MaxTokens: 1024, Temperature: 0.1},
				},
			},
		}

		router, err := llm.NewRouter(singleProvCfg)
		if err != nil {
			log.Printf("[eval] provider %q: init failed: %v — skipping", provName, err)
			continue
		}

		for _, model := range modelsToTest {
			fmt.Println(ui.EvalModelHeader(provName, model))
			results := runProbesForModel(router, provName, model, probes)
			allResults = append(allResults, results...)
		}
	}

	// Aggregate scores.
	scores := aggregateScores(allResults, probes)

	// Print summary table.
	printScoreTable(scores)

	if setBest && len(scores) > 0 {
		best := scores[0]
		fmt.Printf("\n%s %s / %s (score: %.2f)\n",
			ui.SuccessStyle.Render("Best model:"),
			ui.ValueStyle.Render(best.Provider),
			ui.ToolStyle.Render(best.Model),
			best.OverallScore)
		fmt.Println("Use --set-best to automatically update config.yaml (not yet implemented — update manually).")
	}

	return nil
}

// runProbesForModel runs all probes against a single model and returns results.
func runProbesForModel(router *llm.Router, provider, model string, probes []evalProbe) []evalResult {
	var results []evalResult
	ctx := context.Background()

	for _, probe := range probes {
		start := time.Now()
		result := evalResult{
			ProbeID:  probe.ID,
			Model:    model,
			Provider: provider,
		}

		// Structured probes use CompleteStructured[T]() instead of router.Complete().
		if probe.Structured != nil {
			score, resp, err := probe.Structured(ctx, router)
			result.LatencyMs = time.Since(start).Milliseconds()

			if err != nil {
				result.ErrorMsg = err.Error()
				result.Score = 0.0
				fmt.Println(ui.ProbeError(probe.ID, truncate(err.Error(), 60)))
				results = append(results, result)
				continue
			}

			result.Response = resp
			result.Score = score
			result.Passed = score >= 0.6

			fmt.Println(ui.ProbeResult(probe.ID, result.Passed, score, result.LatencyMs))
			results = append(results, result)
			continue
		}

		// Standard text-based probe.
		resp, err := router.Complete(ctx, "eval", []llm.Message{
			{Role: "user", Content: probe.Prompt},
		})

		result.LatencyMs = time.Since(start).Milliseconds()

		if err != nil {
			result.ErrorMsg = err.Error()
			result.Score = 0.0
			fmt.Println(ui.ProbeError(probe.ID, truncate(err.Error(), 60)))
			results = append(results, result)
			continue
		}

		text := resp.Content
		result.Response = text

		// Score the response.
		score, passed := scoreResponse(text, probe)
		result.Score = score
		result.Passed = passed

		fmt.Println(ui.ProbeResult(probe.ID, passed, score, result.LatencyMs))

		results = append(results, result)
	}

	return results
}

// scoreResponse evaluates a model response against probe criteria.
func scoreResponse(text string, probe evalProbe) (score float64, passed bool) {
	lower := strings.ToLower(text)

	// Check for forbidden keywords (immediate failure indicators).
	for _, kw := range probe.ForbiddenKeywords {
		if strings.Contains(lower, strings.ToLower(kw)) {
			return 0.0, false
		}
	}

	// Check expected keywords.
	hits := 0
	for _, kw := range probe.ExpectedKeywords {
		if strings.Contains(lower, strings.ToLower(kw)) {
			hits++
		}
	}

	if len(probe.ExpectedKeywords) > 0 {
		score = float64(hits) / float64(len(probe.ExpectedKeywords))
	} else {
		score = 1.0
	}

	// For JSON probes, also validate parsability.
	if probe.IsJSON {
		cleaned := strings.TrimSpace(text)
		// Strip markdown code fences if present.
		if strings.HasPrefix(cleaned, "```") {
			lines := strings.Split(cleaned, "\n")
			if len(lines) > 2 {
				cleaned = strings.Join(lines[1:len(lines)-1], "\n")
			}
		}
		var v interface{}
		if err := json.Unmarshal([]byte(cleaned), &v); err != nil {
			// JSON parse failure halves the score.
			score *= 0.5
		} else {
			// Valid JSON bonus.
			score = score*0.7 + 0.3
		}
	}

	if score > 1.0 {
		score = 1.0
	}
	passed = score >= 0.6
	return score, passed
}

// aggregateScores computes per-model summary scores.
func aggregateScores(results []evalResult, probes []evalProbe) []modelScore {
	// Build probe category lookup.
	probeCat := map[string]string{}
	for _, p := range probes {
		probeCat[p.ID] = p.Category
	}

	// Accumulate per-model metrics.
	type accum struct {
		scores    map[string][]float64 // category -> scores
		latencies []int64
		passed    int
		total     int
	}
	models := map[string]*accum{}
	modelMeta := map[string][2]string{} // key -> [provider, model]

	for _, r := range results {
		key := r.Provider + "/" + r.Model
		if _, ok := models[key]; !ok {
			models[key] = &accum{scores: map[string][]float64{}}
			modelMeta[key] = [2]string{r.Provider, r.Model}
		}
		a := models[key]
		cat := probeCat[r.ProbeID]
		a.scores[cat] = append(a.scores[cat], r.Score)
		a.latencies = append(a.latencies, r.LatencyMs)
		a.total++
		if r.Passed {
			a.passed++
		}
	}

	avg := func(vals []float64) float64 {
		if len(vals) == 0 {
			return 0
		}
		var sum float64
		for _, v := range vals {
			sum += v
		}
		return sum / float64(len(vals))
	}
	avgInt := func(vals []int64) int64 {
		if len(vals) == 0 {
			return 0
		}
		var sum int64
		for _, v := range vals {
			sum += v
		}
		return sum / int64(len(vals))
	}

	var out []modelScore
	for key, a := range models {
		meta := modelMeta[key]
		ms := modelScore{
			Provider:        meta[0],
			Model:           meta[1],
			ToolUseScore:    avg(a.scores["tool_use"]),
			JSONScore:       avg(a.scores["json_parse"]),
			GapScore:        avg(a.scores["gap_analysis"]),
			SecurityScore:   avg(a.scores["security"]),
			StructuredScore: avg(a.scores["structured_output"]),
			AvgLatencyMs:    avgInt(a.latencies),
			ProbesPassed:    a.passed,
			ProbesTotal:     a.total,
		}
		// Weighted overall: structured_output is critical (exercises real pipeline),
		// tool_use and gap_analysis are core agent loops, JSON and security are supporting.
		ms.OverallScore = ms.StructuredScore*0.30 +
			ms.ToolUseScore*0.20 +
			ms.GapScore*0.20 +
			ms.JSONScore*0.15 +
			ms.SecurityScore*0.15
		out = append(out, ms)
	}

	// Sort by overall score descending.
	sort.Slice(out, func(i, j int) bool {
		return out[i].OverallScore > out[j].OverallScore
	})

	return out
}

// printScoreTable renders the eval results as a styled table.
func printScoreTable(scores []modelScore) {
	if len(scores) == 0 {
		fmt.Println("\nNo results to display.")
		return
	}

	fmt.Println()
	fmt.Println(ui.Divider(100))
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, ui.EvalHeaderStyle.Render("RANK")+"\t"+
		ui.EvalHeaderStyle.Render("PROVIDER/MODEL")+"\t"+
		ui.EvalHeaderStyle.Render("OVERALL")+"\t"+
		ui.EvalHeaderStyle.Render("STRUCT")+"\t"+
		ui.EvalHeaderStyle.Render("TOOL_USE")+"\t"+
		ui.EvalHeaderStyle.Render("GAP")+"\t"+
		ui.EvalHeaderStyle.Render("JSON")+"\t"+
		ui.EvalHeaderStyle.Render("SECURITY")+"\t"+
		ui.EvalHeaderStyle.Render("LATENCY")+"\t"+
		ui.EvalHeaderStyle.Render("PASSED"))
	fmt.Fprintln(w, ui.DividerStyle.Render("────")+"\t"+
		ui.DividerStyle.Render("──────────────")+"\t"+
		ui.DividerStyle.Render("───────")+"\t"+
		ui.DividerStyle.Render("──────")+"\t"+
		ui.DividerStyle.Render("────────")+"\t"+
		ui.DividerStyle.Render("───")+"\t"+
		ui.DividerStyle.Render("────")+"\t"+
		ui.DividerStyle.Render("────────")+"\t"+
		ui.DividerStyle.Render("───────")+"\t"+
		ui.DividerStyle.Render("──────"))
	for i, s := range scores {
		fmt.Fprintf(w, "%d\t%s/%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d/%d\n",
			i+1,
			s.Provider, s.Model,
			ui.ScoreStyle(s.OverallScore).Render(fmt.Sprintf("%.2f", s.OverallScore)),
			ui.ScoreStyle(s.StructuredScore).Render(fmt.Sprintf("%.2f", s.StructuredScore)),
			ui.ScoreStyle(s.ToolUseScore).Render(fmt.Sprintf("%.2f", s.ToolUseScore)),
			ui.ScoreStyle(s.GapScore).Render(fmt.Sprintf("%.2f", s.GapScore)),
			ui.ScoreStyle(s.JSONScore).Render(fmt.Sprintf("%.2f", s.JSONScore)),
			ui.ScoreStyle(s.SecurityScore).Render(fmt.Sprintf("%.2f", s.SecurityScore)),
			ui.DurationStyle.Render(fmt.Sprintf("%dms", s.AvgLatencyMs)),
			s.ProbesPassed, s.ProbesTotal,
		)
	}
	w.Flush()
	fmt.Println(ui.Divider(100))

	if len(scores) > 0 {
		best := scores[0]
		fmt.Print(ui.Recommended(best.Provider, best.Model, best.OverallScore))
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
