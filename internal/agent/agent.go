package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ── Event types for WebSocket streaming ────────────────────────────────────

// Event is emitted by the agent loop for real-time UI updates.
type Event struct {
	Type      string      `json:"type"`
	Timestamp time.Time   `json:"timestamp"`
	Data      interface{} `json:"data,omitempty"`
}

// Typed event data payloads.

type EventIterationStart struct {
	Iteration int    `json:"iteration"`
	Gap       string `json:"gap"`
}

type EventToolSelected struct {
	Tool   string            `json:"tool"`
	Args   map[string]string `json:"args"`
	Reason string            `json:"reason"`
}

type EventToolComplete struct {
	Tool       string `json:"tool"`
	DurationMs int64  `json:"duration_ms"`
	ExitCode   int    `json:"exit_code"`
}

type EventFindingsNew struct {
	Count int            `json:"count"`
	Types map[string]int `json:"types"`
}

type EventAnalysis struct {
	Done           bool   `json:"done"`
	Reason         string `json:"reason"`
	NextSuggestion string `json:"next,omitempty"`
}

type EventCostUpdate struct {
	SessionTotal float64 `json:"session_total"`
	Tokens       int     `json:"tokens"`
}

type EventDone struct {
	Reason     string `json:"reason"`
	Iterations int    `json:"iterations"`
}

type EventError struct {
	Tool    string `json:"tool,omitempty"`
	Message string `json:"message"`
}

// ── Agent ──────────────────────────────────────────────────────────────────

// Agent orchestrates the autonomous tool-chaining loop.
type Agent struct {
	router      *llm.Router
	registry    *tools.Registry
	runner      *tools.Runner
	parser      *tools.ParserEngine
	store       *store.Store
	ctxBuild    *ContextBuilder
	config      *config.Config
	failTracker *failureTracker
	promptsDir  string     // directory containing prompt templates
	Events      chan Event // Buffered channel for UI consumers
}

// NewAgent creates an agent with all dependencies wired.
func NewAgent(
	router *llm.Router,
	registry *tools.Registry,
	runner *tools.Runner,
	parser *tools.ParserEngine,
	s *store.Store,
	cfg *config.Config,
) *Agent {
	return &Agent{
		router:      router,
		registry:    registry,
		runner:      runner,
		parser:      parser,
		store:       s,
		ctxBuild:    NewContextBuilder(s, registry),
		config:      cfg,
		failTracker: newFailureTracker(),
		promptsDir:  cfg.Prompts.Dir,
		Events:      make(chan Event, 100),
	}
}

// loadPrompt reads a prompt template from disk, falling back to a
// hardcoded default if the file is missing or unreadable.
func (a *Agent) loadPrompt(filename, fallback string) string {
	path := filepath.Join(a.promptsDir, filename)
	data, err := os.ReadFile(path)
	if err != nil {
		return fallback
	}
	content := strings.TrimSpace(string(data))
	if content == "" {
		return fallback
	}
	return content
}

// Run executes the agent loop for a session until done, max iterations,
// or context cancellation.
func (a *Agent) Run(ctx context.Context, sessionID string) error {
	session, err := a.store.GetSession(sessionID)
	if err != nil {
		return fmt.Errorf("get session: %w", err)
	}

	maxIter := a.config.Agent.MaxIterations
	evalInterval := a.config.Agent.SmartEvalInterval

	log.Printf("[agent] Starting loop for %s (target=%s, mode=%s, max=%d)",
		sessionID, session.Target, session.Mode, maxIter)

	for {
		// Check context cancellation.
		select {
		case <-ctx.Done():
			a.store.UpdateSessionStatus(sessionID, "paused")
			return ctx.Err()
		default:
		}

		// Refresh session state.
		session, err = a.store.GetSession(sessionID)
		if err != nil {
			return fmt.Errorf("refresh session: %w", err)
		}

		// Hard stop at max iterations.
		if maxIter > 0 && session.Iteration >= maxIter {
			reason := fmt.Sprintf("reached max iterations (%d)", maxIter)
			a.emit("done", EventDone{Reason: reason, Iterations: session.Iteration})
			a.store.UpdateSessionStatus(sessionID, "done")
			log.Printf("[agent] %s", reason)
			return nil
		}

		// ── 1. Build context ───────────────────────────────────────────
		agentCtx, err := a.ctxBuild.Build(session)
		if err != nil {
			return fmt.Errorf("build context (iter %d): %w", session.Iteration, err)
		}
		agentCtx.MaxIter = maxIter

		// ── 2. Gap heuristic ───────────────────────────────────────────
		gap := IdentifyGap(agentCtx, a.registry)

		// Filter blacklisted tools from the available set.
		gap.Available = a.failTracker.FilterBlacklisted(gap.Available)
		if len(gap.Available) == 0 {
			a.emit("error", EventError{
				Message: "all tools for gap are blacklisted due to failures",
			})
			log.Printf("[agent] All tools for gap %q blacklisted — skipping iteration",
				gap.GapType)
			a.store.IncrementIteration(sessionID)
			continue
		}

		a.emit("iteration_start", EventIterationStart{
			Iteration: session.Iteration,
			Gap:       gap.GapType,
		})
		log.Printf("[agent] Iteration %d — gap: %s (%s)",
			session.Iteration, gap.GapType, gap.Reason)

		// ── 3. Check done conditions ───────────────────────────────────
		if ShouldEvaluateDone(agentCtx, evalInterval) {
			analysis, err := a.evaluateDone(ctx, agentCtx)
			if err != nil {
				log.Printf("[agent] Done evaluation failed: %v", err)
				// Non-fatal — continue the loop.
			} else if analysis.Done {
				a.emit("analysis", EventAnalysis{
					Done:   true,
					Reason: analysis.Reason,
				})
				a.emit("done", EventDone{
					Reason:     analysis.Reason,
					Iterations: session.Iteration,
				})
				a.store.UpdateSessionStatus(sessionID, "done")
				log.Printf("[agent] Done: %s", analysis.Reason)
				return nil
			} else {
				a.emit("analysis", EventAnalysis{
					Done:           false,
					Reason:         analysis.Reason,
					NextSuggestion: analysis.NextSuggestion,
				})
				log.Printf("[agent] Continue: %s (suggestion: %s)",
					analysis.Reason, analysis.NextSuggestion)
			}
		}

		// ── 4. Global circuit breaker ─────────────────────────────────
		if a.failTracker.GlobalFailureCount() >= 5 {
			reason := "5 consecutive tool failures — aborting to prevent waste"
			a.emit("error", EventError{Message: reason})
			a.emit("done", EventDone{Reason: reason, Iterations: session.Iteration})
			a.store.UpdateSessionStatus(sessionID, "failed")
			log.Printf("[agent] %s", reason)
			return fmt.Errorf("%s", reason)
		}

		// ── 4b. Concurrent execution opportunity ──────────────────────
		// On early iterations with multiple zero-count gaps, run
		// independent tools in parallel to bootstrap coverage faster.
		if session.Iteration <= 2 {
			concGaps := identifyConcurrentGaps(agentCtx, a.registry, 3)
			if len(concGaps) >= 2 {
				// Build decisions for each gap using the LLM.
				var decisions []*ToolDecision
				for _, cg := range concGaps {
					cg.Available = a.failTracker.FilterBlacklisted(cg.Available)
					if len(cg.Available) == 0 {
						continue
					}
					dec, err := a.selectTool(ctx, agentCtx, cg)
					if err != nil {
						log.Printf("[agent] Concurrent tool selection for %s failed: %v", cg.GapType, err)
						continue
					}
					// Deduplicate — don't run the same tool twice.
					dupe := false
					for _, existing := range decisions {
						if existing.Tool == dec.Tool {
							dupe = true
							break
						}
					}
					if !dupe {
						decisions = append(decisions, dec)
						a.emit("tool_selected", EventToolSelected{
							Tool:   dec.Tool,
							Args:   dec.Args,
							Reason: fmt.Sprintf("concurrent: %s", dec.Reason),
						})
					}
				}

				if len(decisions) >= 2 {
					log.Printf("[agent] Running %d tools concurrently", len(decisions))
					results := a.runConcurrent(ctx, sessionID, decisions, agentCtx)

					totalInserted := 0
					allTypes := make(map[string]int)
					for _, cr := range results {
						for _, f := range cr.findings {
							allTypes[f.EntityType]++
						}
						totalInserted += len(cr.findings)
					}

					a.emit("findings_new", EventFindingsNew{
						Count: totalInserted,
						Types: allTypes,
					})

					costs := a.router.GetCostSession()
					a.emit("cost_update", EventCostUpdate{
						SessionTotal: costs.TotalCost,
						Tokens:       costs.TotalTokens,
					})

					a.store.IncrementIteration(sessionID)
					log.Printf("[agent] Concurrent iteration complete — %d findings from %d tools",
						totalInserted, len(results))
					continue
				}
			}
		}

		// ── 5. Cheap LLM selects tool ─────────────────────────────────
		decision, err := a.selectTool(ctx, agentCtx, gap)
		if err != nil {
			a.emit("error", EventError{Message: fmt.Sprintf("tool selection failed: %v", err)})
			log.Printf("[agent] Tool selection failed: %v", err)
			a.failTracker.RecordFailure("_llm_select", err.Error())
			a.store.IncrementIteration(sessionID)
			continue
		}

		a.emit("tool_selected", EventToolSelected{
			Tool:   decision.Tool,
			Args:   decision.Args,
			Reason: decision.Reason,
		})
		log.Printf("[agent] Selected: %s — %s", decision.Tool, decision.Reason)

		// ── 6. Load manifest and run tool (with retry) ────────────────
		manifest, err := a.registry.GetTool(decision.Tool)
		if err != nil {
			a.emit("error", EventError{
				Tool:    decision.Tool,
				Message: fmt.Sprintf("unknown tool: %v", err),
			})
			log.Printf("[agent] Unknown tool %s: %v", decision.Tool, err)
			a.store.IncrementIteration(sessionID)
			continue
		}

		// Merge target into args if not present.
		if decision.Args == nil {
			decision.Args = make(map[string]string)
		}
		if _, ok := decision.Args["target"]; !ok {
			decision.Args["target"] = session.Target
		}

		var result *tools.RunResult
		maxAttempts := a.failTracker.MaxRetries() + 1
	retryLoop:
		for attempt := 1; attempt <= maxAttempts; attempt++ {
			result = a.runner.Run(ctx, manifest, decision.Args)

			if result.Error == nil {
				break
			}

			// Don't retry on context cancellation.
			if ctx.Err() != nil {
				break
			}

			if attempt < maxAttempts {
				log.Printf("[agent] Tool %s failed (attempt %d/%d): %v — retrying in 2s",
					decision.Tool, attempt, maxAttempts, result.Error)
				a.emit("error", EventError{
					Tool:    decision.Tool,
					Message: fmt.Sprintf("attempt %d/%d failed: %v (retrying)", attempt, maxAttempts, result.Error),
				})
				select {
				case <-time.After(2 * time.Second):
				case <-ctx.Done():
					break retryLoop
				}
			}
		}

		a.emit("tool_complete", EventToolComplete{
			Tool:       decision.Tool,
			DurationMs: result.Duration.Milliseconds(),
			ExitCode:   result.ExitCode,
		})

		if result.Error != nil {
			a.failTracker.RecordFailure(decision.Tool, result.Error.Error())
			a.emit("error", EventError{
				Tool:    decision.Tool,
				Message: result.Error.Error(),
			})
			log.Printf("[agent] Tool %s failed after %d attempt(s): %v",
				decision.Tool, maxAttempts, result.Error)
			a.saveToolRun(sessionID, decision, result, 0)
			a.store.IncrementIteration(sessionID)
			continue
		}

		// Tool succeeded — reset failure tracking.
		a.failTracker.RecordSuccess(decision.Tool)

		log.Printf("[agent] %s completed in %dms (exit=%d, stdout=%d bytes)",
			decision.Tool, result.Duration.Milliseconds(),
			result.ExitCode, len(result.Stdout))

		// ── 7. Parse + compress output ─────────────────────────────────
		parsed := a.parser.Extract(manifest, result)
		findings := convertFindings(sessionID, decision.Tool, parsed)

		// ── 8. Optional: smart LLM raw review ─────────────────────────
		if manifest.Parsing.LLMReview != nil && manifest.Parsing.LLMReview.Enabled {
			if a.shouldReviewRaw(manifest, agentCtx) {
				extras, err := a.reviewRaw(ctx, manifest, result)
				if err != nil {
					log.Printf("[agent] Raw review failed for %s: %v", decision.Tool, err)
				} else {
					findings = append(findings, extras...)
				}
			}
		}

		// ── 9. Store everything ────────────────────────────────────────
		inserted, err := a.store.SaveFindings(sessionID, findings)
		if err != nil {
			log.Printf("[agent] Failed to save findings: %v", err)
		}

		runID := a.saveToolRun(sessionID, decision, result, inserted)

		// Store raw output (compressed).
		if err := a.store.SaveRawOutput(runID, result.Stdout, result.Stderr); err != nil {
			log.Printf("[agent] Failed to save raw output: %v", err)
		}

		a.emit("findings_new", EventFindingsNew{
			Count: inserted,
			Types: countByType(findings),
		})

		// Cost update.
		costs := a.router.GetCostSession()
		a.emit("cost_update", EventCostUpdate{
			SessionTotal: costs.TotalCost,
			Tokens:       costs.TotalTokens,
		})

		a.store.IncrementIteration(sessionID)
		log.Printf("[agent] Iteration %d complete — %d new findings stored",
			session.Iteration, inserted)
	}
}

// ── LLM interactions ───────────────────────────────────────────────────────

// selectTool asks the cheap LLM to pick the next tool.
func (a *Agent) selectTool(ctx context.Context, agentCtx *AgentContext, gap *GapAnalysis) (*ToolDecision, error) {
	available := a.registry.ToolsForGap(gap.GapType)
	if len(available) == 0 {
		return nil, fmt.Errorf("no tools available for gap %q", gap.GapType)
	}

	prompt := agentCtx.FormatToolSelect(gap, available)

	systemPrompt := a.loadPrompt("tool_select.md",
		"You are an autonomous security reconnaissance agent. Select the best tool for the current gap. Respond only with valid JSON.")

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: prompt},
	}

	decision, err := llm.CompleteStructured[ToolDecision](ctx, a.router, "cheap", messages)
	if err != nil {
		return nil, fmt.Errorf("cheap LLM: %w", err)
	}

	// Validate the selected tool exists.
	found := false
	for _, t := range available {
		if strings.EqualFold(t.Name, decision.Tool) {
			decision.Tool = t.Name // normalize case
			found = true
			break
		}
	}
	if !found {
		// LLM picked a tool not in the available list — use first available.
		log.Printf("[agent] LLM selected unknown tool %q, falling back to %s",
			decision.Tool, available[0].Name)
		decision.Tool = available[0].Name
		decision.Reason = "fallback: LLM selected unavailable tool"
	}

	return &decision, nil
}

// evaluateDone asks the smart LLM if the objective is met.
func (a *Agent) evaluateDone(ctx context.Context, agentCtx *AgentContext) (*AnalysisResult, error) {
	prompt := agentCtx.FormatAnalysis(true)

	systemPrompt := a.loadPrompt("done_eval.md",
		"You are evaluating whether a security reconnaissance session has met its objective. Consider coverage completeness, stagnation, and remaining attack surface. Respond only with valid JSON.")

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: prompt},
	}

	result, err := llm.CompleteStructured[AnalysisResult](ctx, a.router, "smart", messages)
	if err != nil {
		return nil, fmt.Errorf("smart LLM: %w", err)
	}
	return &result, nil
}

// reviewRaw sends a truncated sample of raw output to the smart LLM
// for findings that structural parsers might miss.
func (a *Agent) reviewRaw(ctx context.Context, manifest *tools.ToolManifest, result *tools.RunResult) ([]store.Finding, error) {
	review := manifest.Parsing.LLMReview

	// Prepare sample based on strategy.
	sample := sampleRawOutput(result.Stdout, review.SampleStrategy, review.SampleSize)
	if len(sample) == 0 {
		return nil, nil
	}

	prompt := FormatRawReview(manifest.Name, review.Prompt, sample)

	systemPrompt := a.loadPrompt("raw_review.md",
		"You are reviewing raw tool output for findings that automated parsers might miss. Return only a JSON array of findings.")

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: prompt},
	}

	var rawFindings []RawReviewFinding
	rawFindings, err := llm.CompleteStructured[[]RawReviewFinding](ctx, a.router, "smart", messages)
	if err != nil {
		return nil, fmt.Errorf("raw review LLM: %w", err)
	}

	// Convert to store.Finding.
	findings := make([]store.Finding, 0, len(rawFindings))
	for _, rf := range rawFindings {
		findings = append(findings, store.Finding{
			EntityType: rf.EntityType,
			Value:      rf.Value,
			SourceTool: manifest.Name + "/llm_review",
			Confidence: rf.Confidence,
			Metadata:   rf.Note,
		})
	}
	return findings, nil
}

// shouldReviewRaw decides whether to invoke the smart LLM for raw output.
func (a *Agent) shouldReviewRaw(manifest *tools.ToolManifest, agentCtx *AgentContext) bool {
	review := manifest.Parsing.LLMReview
	if review == nil || !review.Enabled {
		return false
	}

	switch review.Trigger {
	case "always":
		return true
	case "on_anomaly":
		// Review if stagnation detected (anomalous — nothing new from parsers).
		return agentCtx.Stagnation
	case "on_new_entity_types":
		// Review on first run of this tool.
		for _, t := range agentCtx.ToolsRun {
			if t == manifest.Name {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// ── Helpers ────────────────────────────────────────────────────────────────

// emit sends an event to the Events channel (non-blocking).
func (a *Agent) emit(eventType string, data interface{}) {
	event := Event{
		Type:      eventType,
		Timestamp: time.Now(),
		Data:      data,
	}
	select {
	case a.Events <- event:
	default:
		// Channel full — drop event rather than blocking the loop.
	}
}

// convertFindings converts parser output to store findings.
func convertFindings(sessionID, toolName string, parsed []tools.ParsedFinding) []store.Finding {
	findings := make([]store.Finding, 0, len(parsed))
	for _, p := range parsed {
		meta := ""
		if len(p.Metadata) > 0 {
			if b, err := json.Marshal(p.Metadata); err == nil {
				meta = string(b)
			}
		}
		findings = append(findings, store.Finding{
			SessionID:  sessionID,
			EntityType: p.EntityType,
			Value:      p.Value,
			SourceTool: toolName,
			Confidence: p.Confidence,
			Metadata:   meta,
		})
	}
	return findings
}

// saveToolRun records a tool execution to the store and returns the run ID.
func (a *Agent) saveToolRun(sessionID string, decision *ToolDecision, result *tools.RunResult, findingsCount int) int64 {
	argsJSON, _ := json.Marshal(decision.Args)

	costs := a.router.GetCostSession()

	run := store.ToolRun{
		Tool:          decision.Tool,
		Command:       result.Command,
		Args:          string(argsJSON),
		ExitCode:      result.ExitCode,
		DurationMs:    result.Duration.Milliseconds(),
		FindingsCount: findingsCount,
		Cost:          costs.TotalCost, // cumulative — could be improved
		Tokens:        costs.TotalTokens,
	}

	runID, err := a.store.SaveToolRun(sessionID, run)
	if err != nil {
		log.Printf("[agent] Failed to save tool run: %v", err)
		return 0
	}
	return runID
}

// countByType returns entity_type → count from a findings slice.
func countByType(findings []store.Finding) map[string]int {
	counts := make(map[string]int)
	for _, f := range findings {
		counts[f.EntityType]++
	}
	return counts
}

// sampleRawOutput extracts a sample from raw output based on strategy.
func sampleRawOutput(raw []byte, strategy string, maxSize int) string {
	if len(raw) == 0 {
		return ""
	}
	if maxSize <= 0 {
		maxSize = 2000
	}

	text := string(raw)

	switch strategy {
	case "head_tail":
		if len(text) <= maxSize {
			return text
		}
		half := maxSize / 2
		return text[:half] + "\n...[truncated]...\n" + text[len(text)-half:]

	case "full":
		if len(text) <= maxSize {
			return text
		}
		return text[:maxSize] + "\n...[truncated]..."

	default: // "head_tail" is the default
		if len(text) <= maxSize {
			return text
		}
		half := maxSize / 2
		return text[:half] + "\n...[truncated]...\n" + text[len(text)-half:]
	}
}
