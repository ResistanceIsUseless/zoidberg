package main

// eval.go — model evaluation subcommand
//
// Usage:
//   zoidberg eval                          # test all configured providers
//   zoidberg eval --provider openrouter    # test a specific provider
//   zoidberg eval --quick                  # 1 prompt per category (fast smoke test)
//   zoidberg eval --set-best               # auto-update config to use the best model
//
// Evaluates LLM models across four dimensions critical to Zoidberg's operation:
//
//   1. Tool calling reliability   — does the model output valid JSON function calls?
//   2. Gap analysis quality       — does it correctly identify the next recon step?
//   3. JSON parse reliability     — does it return well-formed structured output?
//   4. Security domain knowledge  — does it understand the security context?
//
// Inspired by ResistanceIsUseless/LLM-Eval but focused on what actually matters
// for autonomous security agent operation rather than general benchmarking.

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
)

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
	Model         string
	Provider      string
	OverallScore  float64
	ToolUseScore  float64
	JSONScore     float64
	GapScore      float64
	SecurityScore float64
	AvgLatencyMs  int64
	ProbesPassed  int
	ProbesTotal   int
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

	fmt.Printf("\nZoidberg Model Evaluation\n")
	fmt.Printf("Probes: %d | Providers: %d", len(probes), len(providers))
	if quick {
		fmt.Printf(" | Mode: quick")
	}
	fmt.Println()
	fmt.Println(strings.Repeat("─", 60))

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
				Providers: map[string]config.ProviderConfig{provName: provCfg},
				Tiers: map[string]config.TierConfig{
					"eval": {Provider: provName, Model: modelsToTest[0], MaxTokens: 256, Temperature: 0.1},
				},
			},
		}

		router, err := llm.NewRouter(singleProvCfg)
		if err != nil {
			log.Printf("[eval] provider %q: init failed: %v — skipping", provName, err)
			continue
		}

		for _, model := range modelsToTest {
			fmt.Printf("\n  Testing %s / %s ...\n", provName, model)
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
		fmt.Printf("\nBest model: %s / %s (score: %.2f)\n", best.Provider, best.Model, best.OverallScore)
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

		resp, err := router.Complete(ctx, "eval", []llm.Message{
			{Role: "user", Content: probe.Prompt},
		})

		result.LatencyMs = time.Since(start).Milliseconds()

		if err != nil {
			result.ErrorMsg = err.Error()
			result.Score = 0.0
			fmt.Printf("    ✗ %-30s  ERROR: %s\n", probe.ID, truncate(err.Error(), 60))
			results = append(results, result)
			continue
		}

		text := resp.Content
		result.Response = text

		// Score the response.
		score, passed := scoreResponse(text, probe)
		result.Score = score
		result.Passed = passed

		icon := "✓"
		if !passed {
			icon = "✗"
		}
		fmt.Printf("    %s %-30s  score=%.2f  latency=%dms\n", icon, probe.ID, score, result.LatencyMs)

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
			Provider:      meta[0],
			Model:         meta[1],
			ToolUseScore:  avg(a.scores["tool_use"]),
			JSONScore:     avg(a.scores["json_parse"]),
			GapScore:      avg(a.scores["gap_analysis"]),
			SecurityScore: avg(a.scores["security"]),
			AvgLatencyMs:  avgInt(a.latencies),
			ProbesPassed:  a.passed,
			ProbesTotal:   a.total,
		}
		// Weighted overall: tool_use and gap_analysis matter most for Zoidberg.
		ms.OverallScore = ms.ToolUseScore*0.30 +
			ms.GapScore*0.30 +
			ms.JSONScore*0.20 +
			ms.SecurityScore*0.20
		out = append(out, ms)
	}

	// Sort by overall score descending.
	sort.Slice(out, func(i, j int) bool {
		return out[i].OverallScore > out[j].OverallScore
	})

	return out
}

// printScoreTable renders the eval results as a formatted table.
func printScoreTable(scores []modelScore) {
	if len(scores) == 0 {
		fmt.Println("\nNo results to display.")
		return
	}

	fmt.Println()
	fmt.Println(strings.Repeat("─", 90))
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "RANK\tPROVIDER/MODEL\tOVERALL\tTOOL_USE\tGAP\tJSON\tSECURITY\tLATENCY\tPASSED")
	fmt.Fprintln(w, "────\t──────────────\t───────\t────────\t───\t────\t────────\t───────\t──────")
	for i, s := range scores {
		fmt.Fprintf(w, "%d\t%s/%s\t%.2f\t%.2f\t%.2f\t%.2f\t%.2f\t%dms\t%d/%d\n",
			i+1,
			s.Provider, s.Model,
			s.OverallScore,
			s.ToolUseScore,
			s.GapScore,
			s.JSONScore,
			s.SecurityScore,
			s.AvgLatencyMs,
			s.ProbesPassed, s.ProbesTotal,
		)
	}
	w.Flush()
	fmt.Println(strings.Repeat("─", 90))

	if len(scores) > 0 {
		best := scores[0]
		fmt.Printf("\n✓ Recommended: %s/%s (overall=%.2f)\n\n", best.Provider, best.Model, best.OverallScore)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
