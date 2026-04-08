// Package agent — gap.go implements the coverage-first gap heuristic (Phase 4).
//
// The GapHeuristic replaces the old entity-count chain approach with a
// StageTracker-driven coverage model:
//
//  1. Ask StageTracker for any stage with pending assets.
//  2. If any stage < 100% coverage, return its pending assets + tools.
//  3. Only after all stages reach coverage, fall back to the novelty
//     heuristic (deepening via entity counts).
//  4. If nothing novel either, signal stagnation → smart LLM decides.
//
// This guarantees pipeline.yaml is honored — no stage skipped just
// because earlier stages produced "enough" findings.
package agent

import (
	"context"
	"fmt"
	"log"

	"github.com/ResistanceIsUseless/zoidberg/internal/pipeline"
	"github.com/ResistanceIsUseless/zoidberg/internal/store/assetgraph"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// Candidate represents a single gap-driven action suggestion: a pipeline
// stage with pending assets and candidate tools to address it.
type Candidate struct {
	StageID   string              // Pipeline stage (e.g. "subdomain", "tls")
	StageName string              // Human-readable stage name
	Reason    string              // Why this candidate was selected
	Tools     []string            // Tool names that can address this stage
	Assets    []pipeline.AssetRef // Specific assets needing processing (may be empty for seed)
	Coverage  float64             // Current coverage fraction for this stage (0.0–1.0)
}

// GapHeuristic provides coverage-first gap detection when a pipeline spec
// and graph store are available. It wraps StageTracker to find stages with
// incomplete coverage and returns candidates in topological (stage) order.
//
// When no pipeline/graph is available, callers should fall back to the
// legacy IdentifyGap() function.
type GapHeuristic struct {
	tracker *pipeline.StageTracker
	spec    *pipeline.Spec
	graph   *assetgraph.Store
}

// NewGapHeuristic creates a coverage-first gap heuristic. All three
// parameters are required; returns nil if any is nil.
func NewGapHeuristic(spec *pipeline.Spec, graph *assetgraph.Store, scanID string) *GapHeuristic {
	if spec == nil || graph == nil {
		return nil
	}
	return &GapHeuristic{
		tracker: pipeline.NewStageTracker(graph, spec, scanID),
		spec:    spec,
		graph:   graph,
	}
}

// NextCandidates returns the highest-priority gap candidates ordered by
// pipeline stage. The algorithm:
//
//  1. Compute per-stage coverage via StageTracker.StageCoverage().
//  2. Walk stages in topological order. The first stage with coverage < 1.0
//     (and pending assets) is the primary candidate.
//  3. If all stages are at 100% coverage, return nil (pipeline satisfied).
//
// The caller (agent loop) uses the returned candidates to build a GapAnalysis
// and feed it to selectTool().
func (g *GapHeuristic) NextCandidates(ctx context.Context) ([]Candidate, error) {
	coverage, err := g.tracker.StageCoverage(ctx)
	if err != nil {
		return nil, fmt.Errorf("gap heuristic: stage coverage: %w", err)
	}

	var candidates []Candidate

	for _, stageID := range g.spec.StageOrder() {
		cov := coverage[stageID]
		if cov >= 1.0 {
			continue // stage fully covered
		}

		stage := g.spec.StageByID(stageID)
		if stage == nil {
			continue
		}

		// Get the specific pending assets for this stage.
		pending, pendErr := g.tracker.PendingAssets(ctx, stageID)
		if pendErr != nil {
			log.Printf("[gap] PendingAssets(%s) error: %v", stageID, pendErr)
			continue
		}

		if len(pending) == 0 && cov < 1.0 {
			// Coverage < 1.0 but no pending assets — likely a seed stage
			// that hasn't been run yet, or a tracker inconsistency.
			// Still include it with no specific assets.
		}

		candidates = append(candidates, Candidate{
			StageID:   stageID,
			StageName: stage.Name,
			Reason:    fmt.Sprintf("stage %q at %.0f%% coverage (%d pending assets)", stageID, cov*100, len(pending)),
			Tools:     stage.Tools,
			Assets:    pending,
			Coverage:  cov,
		})
	}

	return candidates, nil
}

// NextGapAnalysis is a convenience method that converts the first candidate
// into a GapAnalysis struct compatible with the existing selectTool() flow.
// It filters tools through the provided registry (only returns installed tools)
// and applies blacklist/exhaustion filters.
//
// Returns nil if no candidates exist (all stages complete).
func (g *GapHeuristic) NextGapAnalysis(
	ctx context.Context,
	agentCtx *AgentContext,
	registry *tools.Registry,
	ft *failureTracker,
	yt *yieldTracker,
) (*GapAnalysis, *pipeline.AssetRef) {
	candidates, err := g.NextCandidates(ctx)
	if err != nil {
		log.Printf("[gap] NextCandidates error: %v (falling back to entity-count heuristic)", err)
		return nil, nil
	}

	if len(candidates) == 0 {
		return nil, nil // all stages satisfied
	}

	// Try each candidate until we find one with available tools.
	for _, cand := range candidates {
		// Filter to tools that actually exist in the registry.
		var available []string
		for _, toolName := range cand.Tools {
			if m, mErr := registry.GetTool(toolName); mErr == nil && m != nil {
				available = append(available, toolName)
			}
		}
		if len(available) == 0 {
			continue
		}

		// Apply blacklist and exhaustion filters.
		available = ft.FilterBlacklisted(available)
		available = yt.FilterExhausted(available, cand.StageID)
		if len(available) == 0 {
			log.Printf("[gap] All tools for stage %q exhausted — trying next stage", cand.StageID)
			continue
		}

		gap := &GapAnalysis{
			GapType:      cand.StageID,
			Reason:       cand.Reason,
			Available:    available,
			EntityCounts: agentCtx.EntityCounts,
		}

		// Pick the first pending asset as the target.
		var assetRef *pipeline.AssetRef
		if len(cand.Assets) > 0 {
			assetRef = &cand.Assets[0]
		}

		return gap, assetRef
	}

	return nil, nil // all candidate stages exhausted
}

// Coverage returns the current per-stage coverage map.
func (g *GapHeuristic) Coverage(ctx context.Context) (map[string]float64, error) {
	return g.tracker.StageCoverage(ctx)
}

// HasPendingWork returns true if any stage has pending assets.
func (g *GapHeuristic) HasPendingWork(ctx context.Context) (bool, error) {
	return g.tracker.HasPendingWork(ctx)
}
