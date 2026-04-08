package pipeline

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/store/assetgraph"
)

// ── Engine types ──────────────────────────────────────────────────────────

// Action is a single unit of work the engine wants the agent to execute.
// It tells the agent: "run one of these tools against this asset, in this
// pipeline stage." The agent's cheap LLM picks the specific tool and args.
type Action struct {
	StageID    string   // pipeline stage (e.g. "subdomain", "web_recon")
	StageName  string   // human-readable stage name
	Asset      AssetRef // target asset for this action
	Tools      []string // candidate tools (intersection of stage tools ∩ objective's allowed tools ∩ installed)
	IsBackEdge bool     // true if this action was triggered by a cyclical back-edge
}

// StageStatus summarizes one pipeline stage's progress.
type StageStatus struct {
	StageID  string
	Name     string
	Pending  int
	Total    int
	Coverage float64 // 0.0-1.0
	Active   bool    // true if this stage is currently being worked
}

// EngineStatus is the full pipeline status for UI/logging.
type EngineStatus struct {
	Iteration   int
	MaxIter     int
	Stages      []StageStatus
	ActiveStage string
	Done        bool
	DoneReason  string
}

// Engine is the stage-driven pipeline execution controller. It walks stages
// in topological order, determines which assets need processing, and produces
// Actions for the agent loop to execute. It guarantees coverage: every
// relevant asset gets processed by every applicable stage before the engine
// considers the pipeline complete.
//
// The engine does NOT execute tools itself — it produces Actions that the
// agent loop executes via its existing executeWithDecision() pipeline.
type Engine struct {
	spec      *Spec
	objective *Objective
	tracker   *StageTracker
	scope     *ScopeValidator

	// allowedTools is the resolved set of tools the objective permits.
	allowedTools map[string]bool

	// installedTools is the set of tools with manifests in the tools/ dir.
	// Intersection with stage tools and allowed tools gives candidate tools.
	installedTools map[string]bool

	// seenSet tracks (stageID, assetValue) pairs to prevent reprocessing
	// within the same pipeline pass. Reset between full pipeline cycles.
	seenSet map[string]bool

	// iteration counters
	iteration     int
	maxIter       int
	stagnation    int // consecutive iterations with zero new findings
	stagnationCap int

	// State
	activeStage string
	done        bool
	doneReason  string
}

// EngineConfig holds constructor parameters for the Engine.
type EngineConfig struct {
	Spec        *Spec
	Objective   *Objective
	Graph       *assetgraph.Store
	ScanID      string
	ManifestDir string
}

// NewEngine creates a pipeline engine. It resolves the objective's allowed
// tools against available manifests and initializes the stage tracker.
func NewEngine(cfg EngineConfig) (*Engine, error) {
	if cfg.Spec == nil {
		return nil, fmt.Errorf("pipeline engine: spec is required")
	}
	if cfg.Graph == nil {
		return nil, fmt.Errorf("pipeline engine: graph store is required")
	}

	obj := cfg.Objective
	if obj == nil {
		obj = DefaultObjective()
	}

	// Resolve allowed tools.
	allowedSet := make(map[string]bool)
	if obj.AllowedTools != nil {
		tools, err := obj.AllowedTools.Resolve(cfg.ManifestDir)
		if err != nil {
			return nil, fmt.Errorf("pipeline engine: resolve tools: %w", err)
		}
		for _, t := range tools {
			allowedSet[t] = true
		}
		log.Printf("[pipeline] Resolved %d allowed tools from objective %q", len(allowedSet), obj.ID)
	}

	// Build installed tools set from manifests dir.
	installed, err := availableManifests(cfg.ManifestDir)
	if err != nil {
		return nil, fmt.Errorf("pipeline engine: scan manifests: %w", err)
	}

	// Determine max iterations.
	maxIter := cfg.Spec.Config.MaxIterations
	if obj.StoppingConditions.MaxIterations > 0 {
		maxIter = obj.StoppingConditions.MaxIterations
	}
	if maxIter == 0 {
		maxIter = 5 // safety default
	}

	stagnationCap := obj.StoppingConditions.StagnationThreshold
	if stagnationCap == 0 {
		stagnationCap = 3
	}

	// Build scope validator.
	var scopeVal *ScopeValidator
	if obj.Scope != nil {
		scopeVal = NewScopeValidator(obj.Scope)
	} else if len(cfg.Spec.Config.Scope.InScopeDomains) > 0 || len(cfg.Spec.Config.Scope.InScopeCIDR) > 0 {
		scopeVal = NewScopeValidatorFromConfig(cfg.Spec.Config.Scope)
	}

	return &Engine{
		spec:           cfg.Spec,
		objective:      obj,
		tracker:        NewStageTracker(cfg.Graph, cfg.Spec, cfg.ScanID),
		scope:          scopeVal,
		allowedTools:   allowedSet,
		installedTools: installed,
		seenSet:        make(map[string]bool),
		maxIter:        maxIter,
		stagnationCap:  stagnationCap,
	}, nil
}

// ── Core loop interface ───────────────────────────────────────────────────

// NextAction determines the next action the agent should take. It walks
// stages in topological order, finds the first stage with pending assets,
// and returns an Action with candidate tools.
//
// Returns nil when the pipeline is complete (all stages at 100% coverage)
// or a stopping condition is met. The agent loop should call MarkComplete()
// after successfully executing the action.
func (e *Engine) NextAction(ctx context.Context) (*Action, error) {
	if e.done {
		return nil, nil
	}

	// Check iteration cap.
	if e.iteration >= e.maxIter {
		e.done = true
		e.doneReason = fmt.Sprintf("reached max iterations (%d)", e.maxIter)
		log.Printf("[pipeline] %s", e.doneReason)
		return nil, nil
	}

	// Check stagnation.
	if e.stagnation >= e.stagnationCap {
		e.done = true
		e.doneReason = fmt.Sprintf("stagnation: %d consecutive iterations with zero new findings", e.stagnation)
		log.Printf("[pipeline] %s", e.doneReason)
		return nil, nil
	}

	// Walk stages in topological order (as defined in pipeline.yaml).
	for _, stageID := range e.spec.StageOrder() {
		// Skip stages not in the objective.
		if !e.objective.HasStage(stageID) {
			continue
		}

		stage := e.spec.StageByID(stageID)
		if stage == nil {
			continue
		}

		// Get pending assets for this stage.
		pending, err := e.tracker.PendingAssets(ctx, stageID)
		if err != nil {
			return nil, fmt.Errorf("pipeline: pending assets for %s: %w", stageID, err)
		}

		// Apply scope filtering (especially important after cyclical back-edges).
		if e.scope != nil {
			pending = e.scope.FilterAssets(pending)
		}

		// Filter out already-seen (stageID, asset) pairs in this pipeline pass.
		var unseen []AssetRef
		for _, asset := range pending {
			key := seenKey(stageID, asset.Value)
			if !e.seenSet[key] {
				unseen = append(unseen, asset)
			}
		}

		if len(unseen) == 0 {
			continue // stage fully covered for this pass
		}

		// Determine candidate tools: stage.tools ∩ allowed ∩ installed.
		candidates := e.candidateTools(stage)
		if len(candidates) == 0 {
			log.Printf("[pipeline] Stage %q: no candidate tools available (skipping %d assets)", stageID, len(unseen))
			// Mark all pending as seen so we don't re-check them.
			for _, asset := range unseen {
				e.seenSet[seenKey(stageID, asset.Value)] = true
			}
			continue
		}

		// Pick the first pending asset (FIFO ordering).
		asset := unseen[0]
		e.activeStage = stageID

		// Check if this is from a back-edge (the source stage produced new
		// assets that feed back into an earlier stage).
		isBackEdge := false
		for _, source := range e.spec.BackEdgesTo(stageID) {
			if source != "" {
				// We can't easily tell if *this specific* asset came from a
				// back-edge vs the initial pass, but we know the stage receives
				// back-edges. The scope filter already handles re-validation.
				isBackEdge = true
				break
			}
		}

		return &Action{
			StageID:    stageID,
			StageName:  stage.Name,
			Asset:      asset,
			Tools:      candidates,
			IsBackEdge: isBackEdge,
		}, nil
	}

	// No pending work across any stage. Check if this is a full pass completion
	// and we should evaluate cyclical back-edges for a new pass.
	if e.iteration > 0 {
		e.done = true
		e.doneReason = "all stages at 100% coverage"
		log.Printf("[pipeline] Pipeline complete: all stages covered")
		return nil, nil
	}

	// First pass, no assets at all — this means the graph is empty.
	// Return a seed action to bootstrap the pipeline.
	return e.seedAction()
}

// MarkComplete records that an action was executed and updates the tracker.
// Called by the agent loop after executeWithDecision() succeeds.
//
// newFindings is the count of new findings stored — used for stagnation
// detection.
func (e *Engine) MarkComplete(ctx context.Context, action *Action, newFindings int) error {
	// Mark (stage, asset) as seen in this pipeline pass.
	e.seenSet[seenKey(action.StageID, action.Asset.Value)] = true

	// Update the graph tracker.
	if err := e.tracker.MarkComplete(ctx, action.StageID, action.Asset.Label, action.Asset.Key, action.Asset.Value); err != nil {
		log.Printf("[pipeline] tracker.MarkComplete failed (non-fatal): %v", err)
	}

	// Update stagnation counter.
	if newFindings == 0 {
		e.stagnation++
	} else {
		e.stagnation = 0
	}

	e.iteration++
	return nil
}

// MarkSkipped records that an action was skipped (guardrail block, tool
// failure, etc.) without counting it as a full iteration.
func (e *Engine) MarkSkipped(action *Action) {
	e.seenSet[seenKey(action.StageID, action.Asset.Value)] = true
}

// ResetPass clears the seen set and iteration counter for a new pipeline
// pass. Called when cyclical back-edges have produced new assets and the
// engine should re-walk all stages.
func (e *Engine) ResetPass() {
	e.seenSet = make(map[string]bool)
	log.Printf("[pipeline] Reset for new pipeline pass (iteration %d)", e.iteration)
}

// ── Status / introspection ────────────────────────────────────────────────

// Status returns the current pipeline execution status.
func (e *Engine) Status(ctx context.Context) (*EngineStatus, error) {
	coverage, err := e.tracker.StageCoverage(ctx)
	if err != nil {
		return nil, fmt.Errorf("pipeline status: %w", err)
	}

	var stages []StageStatus
	for _, stageID := range e.spec.StageOrder() {
		if !e.objective.HasStage(stageID) {
			continue
		}
		stage := e.spec.StageByID(stageID)
		cov := coverage[stageID]
		stages = append(stages, StageStatus{
			StageID:  stageID,
			Name:     stage.Name,
			Coverage: cov,
			Active:   stageID == e.activeStage,
		})
	}

	return &EngineStatus{
		Iteration:   e.iteration,
		MaxIter:     e.maxIter,
		Stages:      stages,
		ActiveStage: e.activeStage,
		Done:        e.done,
		DoneReason:  e.doneReason,
	}, nil
}

// IsDone returns whether the engine has finished.
func (e *Engine) IsDone() bool {
	return e.done
}

// DoneReason returns the reason the engine stopped (empty if still running).
func (e *Engine) DoneReason() string {
	return e.doneReason
}

// Iteration returns the current iteration count.
func (e *Engine) Iteration() int {
	return e.iteration
}

// ActiveStage returns the ID of the currently active pipeline stage.
func (e *Engine) ActiveStage() string {
	return e.activeStage
}

// ── Internal ──────────────────────────────────────────────────────────────

// candidateTools returns the tools available for a stage, filtered by the
// objective's allowed tools and installed manifests.
func (e *Engine) candidateTools(stage *Stage) []string {
	var tools []string
	for _, t := range stage.Tools {
		// Must be both allowed by the objective and have a manifest installed.
		if (len(e.allowedTools) == 0 || e.allowedTools[t]) && e.installedTools[t] {
			tools = append(tools, t)
		}
	}
	return tools
}

// seedAction returns an action to bootstrap the pipeline when the graph
// is empty. It targets the root domain / seed with seed-stage tools.
func (e *Engine) seedAction() (*Action, error) {
	stage := e.spec.StageByID("seed")
	if stage == nil {
		e.done = true
		e.doneReason = "no seed stage defined and graph is empty"
		return nil, nil
	}

	candidates := e.candidateTools(stage)
	if len(candidates) == 0 {
		e.done = true
		e.doneReason = "no seed tools available"
		return nil, nil
	}

	// Return a seed action with a synthetic "root" asset.
	// The agent will use the session target as the actual target.
	return &Action{
		StageID:   "seed",
		StageName: stage.Name,
		Asset: AssetRef{
			Label: assetgraph.LabelApex,
			Key:   "name",
			Value: "_seed_", // sentinel: agent replaces with session target
		},
		Tools: candidates,
	}, nil
}

// seenKey returns the dedup key for a (stage, asset) pair.
func seenKey(stageID, assetValue string) string {
	return stageID + ":" + assetValue
}

// ── Cycle detection helpers ───────────────────────────────────────────────

// CheckBackEdges examines recent graph changes and determines if any
// cyclical back-edges have fired (new assets discovered that should feed
// back into earlier stages). Returns the stage IDs that need re-processing.
func (e *Engine) CheckBackEdges(ctx context.Context, since time.Time) ([]string, error) {
	if e.tracker.graph == nil {
		return nil, nil
	}

	// Query for new assets created since the given time.
	newAssets, err := e.tracker.graph.GetNewAssetsSince(ctx, since)
	if err != nil {
		return nil, fmt.Errorf("check back-edges: %w", err)
	}

	if len(newAssets) == 0 {
		return nil, nil
	}

	// Determine which stages should be re-queued based on new asset types.
	requeue := make(map[string]bool)
	for _, asset := range newAssets {
		for _, cycle := range e.spec.Cycles {
			// Check if the new asset's type matches what the cycle produces.
			// E.g., a new Subdomain should trigger re-processing of stages
			// that the subdomain stage feeds into.
			targetStage := e.spec.StageByID(cycle.To)
			if targetStage == nil {
				continue
			}
			if assetMatchesStageInput(asset.Label, cycle.To) {
				requeue[cycle.To] = true
			}
		}
	}

	var stages []string
	for s := range requeue {
		stages = append(stages, s)
	}

	if len(stages) > 0 {
		log.Printf("[pipeline] Back-edges fired: %d new assets trigger re-processing of stages %v", len(newAssets), stages)
	}

	return stages, nil
}

// assetMatchesStageInput returns true if an asset of the given label should
// feed into the given stage (based on the stage's expected input types).
func assetMatchesStageInput(assetLabel, stageID string) bool {
	// Map node labels to the stages they feed into.
	switch assetLabel {
	case assetgraph.LabelSubdomain:
		return stageID == "subdomain" || stageID == "ip_host"
	case assetgraph.LabelHost:
		return stageID == "ip_host" || stageID == "service"
	case assetgraph.LabelPort:
		return stageID == "service" || stageID == "tls"
	case assetgraph.LabelURL:
		return stageID == "web_recon" || stageID == "web_vuln"
	case assetgraph.LabelCertificate:
		return stageID == "tls"
	case assetgraph.LabelRepo:
		return stageID == "cloud_supply_chain"
	case assetgraph.LabelApex:
		return stageID == "seed"
	default:
		return false
	}
}
