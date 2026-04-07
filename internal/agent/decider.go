package agent

import (
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ── Target type detection ──────────────────────────────────────────────────

// TargetType classifies the user-provided target.
type TargetType string

const (
	TargetDomain TargetType = "domain"
	TargetIP     TargetType = "ip"
	TargetURL    TargetType = "url"
	TargetRepo   TargetType = "repo"
)

var (
	cidrPattern = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(/\d{1,2})?$`)
	repoPattern = regexp.MustCompile(`(?i)(github|gitlab|bitbucket)\.(com|org)/`)
)

// DetectTargetType classifies a target string via simple pattern matching.
func DetectTargetType(target string) TargetType {
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		// Check if it's a repo URL.
		if repoPattern.MatchString(target) {
			return TargetRepo
		}
		return TargetURL
	}
	if repoPattern.MatchString(target) {
		return TargetRepo
	}
	if cidrPattern.MatchString(target) {
		return TargetIP
	}
	if ip := net.ParseIP(target); ip != nil {
		return TargetIP
	}
	return TargetDomain
}

// ── Priority chains ────────────────────────────────────────────────────────

// priorityChains defines the default entity type priority order per target type.
// Earlier entries represent bigger gaps (should be filled first).
var priorityChains = map[TargetType][]string{
	TargetDomain: {"domain", "ip", "port", "service", "endpoint", "technology", "vulnerability"},
	TargetIP:     {"host", "port", "service", "endpoint", "technology", "vulnerability"},
	TargetURL:    {"endpoint", "javascript_source", "form", "technology", "vulnerability"},
	TargetRepo:   {"source_file", "dependency", "secret", "vulnerability"},
}

// pentestChains extends the default chains with post-exploitation entity types
// relevant to penetration testing engagements.
var pentestChains = map[TargetType][]string{
	TargetDomain: {"domain", "ip", "port", "service", "technology", "vulnerability", "credential", "misconfiguration", "access_vector", "exposure"},
	TargetIP:     {"host", "port", "service", "technology", "vulnerability", "credential", "misconfiguration", "access_vector"},
	TargetURL:    {"endpoint", "technology", "vulnerability", "form", "misconfiguration", "credential", "exposure", "access_vector"},
	TargetRepo:   {"source_file", "dependency", "secret", "vulnerability", "misconfiguration", "credential", "exposure"},
}

// bountyChains prioritises high-impact finding types that are typical for
// bug-bounty programmes.
var bountyChains = map[TargetType][]string{
	TargetDomain: {"domain", "ip", "port", "service", "endpoint", "technology", "vulnerability", "credential", "exposure"},
	TargetIP:     {"host", "port", "service", "endpoint", "technology", "vulnerability", "credential"},
	TargetURL:    {"endpoint", "javascript_source", "form", "technology", "vulnerability", "credential", "exposure"},
	TargetRepo:   {"source_file", "dependency", "secret", "vulnerability", "credential", "exposure"},
}

// ctfChains are intentionally flat and broad — CTF challenges span arbitrary
// techniques and aren't strictly ordered. The chain is short so the agent
// reaches "vulnerability" fast and pivots via the smart LLM analysis prompt
// rather than mechanically filling every entity type.
var ctfChains = map[TargetType][]string{
	TargetDomain: {"domain", "raw", "endpoint", "credential", "secret", "vulnerability", "exposure"},
	TargetIP:     {"ip", "raw", "port", "service", "credential", "secret", "vulnerability", "exposure"},
	TargetURL:    {"raw", "endpoint", "credential", "secret", "vulnerability", "exposure", "source_file"},
	TargetRepo:   {"source_file", "raw", "secret", "credential", "vulnerability", "exposure"},
}

// quickChains use the same pipeline stages as the full recon chains but with
// fewer iterations per stage. The LLM is told to follow the most promising
// signal paths instead of exhaustively enumerating. The full pipeline order
// ensures no stage is structurally skipped — web_recon feeds into web_vuln,
// service detection feeds into CVE matching, TLS SANs cycle back to subdomain
// discovery, etc.
//
// Pipeline stages → entity types:
//
//	seed          → domain (implicit)
//	subdomain     → subdomain, ip
//	ip_host       → ip, port
//	service       → service, technology
//	tls           → certificate, technology
//	web_recon     → endpoint, technology, javascript_source, form, parameter
//	web_vuln      → vulnerability
//	cloud/supply  → secret, dependency
var quickChains = map[TargetType][]string{
	TargetDomain: {"domain", "subdomain", "ip", "port", "service", "endpoint", "technology", "vulnerability", "secret"},
	TargetIP:     {"ip", "port", "service", "endpoint", "technology", "vulnerability"},
	TargetURL:    {"endpoint", "technology", "javascript_source", "form", "parameter", "vulnerability", "secret"},
	TargetRepo:   {"source_file", "dependency", "secret", "vulnerability"},
}

// chainsForMode returns the priority chain map appropriate for the given mode.
func chainsForMode(mode string) map[TargetType][]string {
	switch mode {
	case "pentest":
		return pentestChains
	case "bounty":
		return bountyChains
	case "ctf":
		return ctfChains
	default:
		return priorityChains
	}
}

// chainsForContext returns the priority chain for the given context, respecting
// quick mode. Quick mode uses sparse chains regardless of the underlying mode.
func chainsForContext(ctx *AgentContext) []string {
	targetType := DetectTargetType(ctx.Target)
	if ctx.Quick {
		chain := quickChains[targetType]
		if chain != nil {
			return chain
		}
	}
	chains := chainsForMode(ctx.Mode)
	return chains[targetType]
}

// ── Gap analysis ───────────────────────────────────────────────────────────

// GapAnalysis identifies the entity type with the biggest coverage gap.
type GapAnalysis struct {
	GapType      string         // entity type with biggest gap
	Reason       string         // human-readable explanation
	Available    []string       // tool names that produce this entity type
	EntityCounts map[string]int // current counts per entity type
}

// IdentifyGap examines entity counts against the priority chain for the
// target type and returns the most important missing entity type.
func IdentifyGap(ctx *AgentContext, registry *tools.Registry) *GapAnalysis {
	targetType := DetectTargetType(ctx.Target)
	chain := chainsForContext(ctx)

	gap := &GapAnalysis{
		EntityCounts: ctx.EntityCounts,
	}

	// The target itself implicitly satisfies the first entity type in its
	// chain. E.g., if the target is "example.com" (TargetDomain), the chain
	// starts with "domain" — but we already *have* a domain. Similarly for
	// TargetURL→"endpoint" and TargetIP→"host"/"ip". Without this, the gap
	// heuristic gets stuck demanding findings for an entity type that the
	// target already represents.
	implicitEntity := implicitEntityForTarget(targetType)

	// Walk the priority chain. The first entity type with zero count
	// (or significantly under-explored) is the gap.
	for _, entityType := range chain {
		count := ctx.EntityCounts[entityType]

		// If this entity type is implicitly satisfied by the target itself,
		// treat it as having at least 1 finding.
		if count == 0 && entityType == implicitEntity {
			count = 1
		}

		// Check if any tool that produces this type has been run.
		available := registry.ToolsForGap(entityType)
		if len(available) == 0 {
			continue // no tools for this type, skip
		}

		toolNames := make([]string, len(available))
		for i, t := range available {
			toolNames[i] = t.Name
		}

		if count == 0 {
			gap.GapType = entityType
			gap.Reason = fmt.Sprintf("have not discovered any %s yet", entityType)
			gap.Available = toolNames
			return gap
		}

		// Check for ratio gaps: compare with the immediately preceding entity
		// type in the chain. A 10:1 ratio or greater suggests under-exploration.
		// Use multiplication to avoid integer division truncation.
		for idx, priorType := range chain {
			if priorType == entityType {
				// Only compare with the immediately prior chain item.
				if idx > 0 {
					prevType := chain[idx-1]
					prevCount := ctx.EntityCounts[prevType]
					// Also apply the implicit entity boost to prev count.
					if prevCount == 0 && prevType == implicitEntity {
						prevCount = 1
					}
					if prevCount > 0 && count > 0 && prevCount >= count*10 {
						gap.GapType = entityType
						gap.Reason = fmt.Sprintf("have %d %s but only %d %s",
							prevCount, prevType, count, entityType)
						gap.Available = toolNames
						return gap
					}
				}
				break
			}
		}
	}

	// No clear gap — find the deepest entity type in the chain that has
	// available tools and might benefit from more exploration.
	for i := len(chain) - 1; i >= 0; i-- {
		entityType := chain[i]
		available := registry.ToolsForGap(entityType)
		if len(available) == 0 {
			continue
		}
		toolNames := make([]string, len(available))
		for j, t := range available {
			toolNames[j] = t.Name
		}
		gap.GapType = entityType
		gap.Reason = fmt.Sprintf("deepening %s coverage (currently %d)",
			entityType, ctx.EntityCounts[entityType])
		gap.Available = toolNames
		return gap
	}

	// Fallback — nothing available.
	gap.GapType = "unknown"
	gap.Reason = "no tools available for any entity type in the priority chain"
	return gap
}

// implicitEntityForTarget returns the entity type that the target itself
// already satisfies. E.g., a domain target implicitly has 1 domain entity,
// a URL target implicitly has 1 endpoint, etc.
func implicitEntityForTarget(tt TargetType) string {
	switch tt {
	case TargetDomain:
		return "domain"
	case TargetIP:
		return "ip"
	case TargetURL:
		return "endpoint"
	default:
		return ""
	}
}

// IdentifyGapSkipping finds the next gap in the priority chain where at least
// one tool is neither blacklisted nor exhausted. Used when all tools for the
// primary gap are exhausted.
func IdentifyGapSkipping(ctx *AgentContext, registry *tools.Registry, ft *failureTracker, yt *yieldTracker) *GapAnalysis {
	chain := chainsForContext(ctx)

	for _, entityType := range chain {
		available := registry.ToolsForGap(entityType)
		if len(available) == 0 {
			continue
		}

		toolNames := make([]string, len(available))
		for i, t := range available {
			toolNames[i] = t.Name
		}

		// Filter out blacklisted and exhausted tools.
		toolNames = ft.FilterBlacklisted(toolNames)
		toolNames = yt.FilterExhausted(toolNames, entityType)

		if len(toolNames) == 0 {
			continue // all tools for this gap are unavailable
		}

		count := ctx.EntityCounts[entityType]
		reason := fmt.Sprintf("skipped to %s (count=%d) — prior gaps exhausted", entityType, count)
		return &GapAnalysis{
			GapType:      entityType,
			Reason:       reason,
			Available:    toolNames,
			EntityCounts: ctx.EntityCounts,
		}
	}

	return nil // everything exhausted
}

// ── Done evaluation ────────────────────────────────────────────────────────

// ShouldEvaluateDone returns true if conditions warrant a smart LLM done check.
// Triggers: stagnation, periodic interval, or max iteration reached.
func ShouldEvaluateDone(ctx *AgentContext, periodicInterval int) bool {
	// Skip iteration 1 — too early to evaluate, no meaningful data yet.
	if ctx.Iteration > 0 && ctx.Iteration == 1 {
		return false
	}

	// Stagnation triggers early evaluation.
	if ctx.Stagnation {
		return true
	}

	// Periodic evaluation every N iterations.
	if periodicInterval > 0 && ctx.Iteration > 0 && ctx.Iteration%periodicInterval == 0 {
		return true
	}

	// Max iteration reached.
	if ctx.MaxIter > 0 && ctx.Iteration >= ctx.MaxIter {
		return true
	}

	return false
}

// ── Tool decision ──────────────────────────────────────────────────────────

// ToolDecision is the cheap LLM's response for which tool to run next.
type ToolDecision struct {
	Tool   string            `json:"tool"`
	Args   map[string]string `json:"args"`
	Reason string            `json:"reason"`
}

// AnalysisResult is the smart LLM's evaluation of the current session state.
type AnalysisResult struct {
	Done           bool   `json:"done"`
	Reason         string `json:"reason"`
	NextSuggestion string `json:"next_suggestion"`
}

// RawReviewFinding is a single finding from the smart LLM raw output review.
type RawReviewFinding struct {
	EntityType string `json:"entity_type"`
	Value      string `json:"value"`
	Confidence string `json:"confidence"`
	Note       string `json:"note"`
}

// ── Entity graph enrichment gap analysis (Change 6) ────────────────────────

// EnrichmentGap represents an entity that needs a specific technique applied.
// Used by the enrichment-driven agent loop to select the next action.
type EnrichmentGap struct {
	// Entity is the entity that needs enrichment.
	Entity store.Entity
	// Technique is the enrichment technique that hasn't been run yet.
	Technique string
	// TechniqueDesc is a human-readable description from the enrichment config.
	TechniqueDesc string
	// Tools lists which tools can perform this technique, filtered to those
	// available in the registry.
	Tools []string
	// Priority is a computed sort key (lower = more urgent).
	Priority int
	// Reason is a human-readable explanation of why this gap exists.
	Reason string
}

// FindEnrichmentGaps queries the entity graph for under-enriched entities.
// It combines the config's enrichment map with the store's gap query and
// filters against actually available tools in the registry.
//
// Returns gaps sorted by priority: high-value annotations first, breadth
// first (domain > subdomain > ip > ...), technique order within each type.
func FindEnrichmentGaps(
	st *store.Store,
	cfg *config.EnrichmentConfig,
	registry *tools.Registry,
	sessionID string,
	limit int,
) ([]EnrichmentGap, error) {
	if !cfg.Enabled || len(cfg.Map) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 10
	}

	// Build the technique map for the store query.
	techMap := cfg.TechniqueMap()

	// Query the store for raw gaps.
	rawGaps, err := st.FindEnrichmentGaps(sessionID, techMap, limit*3)
	if err != nil {
		return nil, fmt.Errorf("enrichment gap query: %w", err)
	}

	var gaps []EnrichmentGap
	priority := 0
	for _, raw := range rawGaps {
		// Look up the technique config to get tools and description.
		tech := cfg.GetTechnique(raw.EntityType, raw.Technique)
		if tech == nil {
			continue // shouldn't happen — means config and store are out of sync
		}

		// Filter tools to those actually available in the registry.
		var available []string
		for _, toolName := range tech.Tools {
			if toolName == "manual" {
				continue // "manual" means agent constructs the action, no tool needed
			}
			if _, err := registry.GetTool(toolName); err == nil {
				available = append(available, toolName)
			}
		}
		if len(available) == 0 {
			continue // no installed tools for this technique
		}

		// Check RequiresEnrichment — skip if prerequisites not met.
		if len(tech.RequiresEnrichment) > 0 {
			done, techErr := st.GetCompletedTechniques(raw.EntityID)
			if techErr == nil {
				prereqMet := true
				for _, req := range tech.RequiresEnrichment {
					if !done[req] {
						prereqMet = false
						break
					}
				}
				if !prereqMet {
					continue // prerequisites not yet completed
				}
			}
		}

		// Build the Entity struct from the raw gap row.
		entity := store.Entity{
			ID:         raw.EntityID,
			SessionID:  sessionID,
			EntityType: raw.EntityType,
			Value:      raw.Value,
			ParentID:   raw.ParentID,
			Metadata:   raw.Metadata,
		}

		reason := fmt.Sprintf("%s (%s) has not had %s (%s) performed yet",
			raw.Value, raw.EntityType, raw.Technique, tech.Description)

		gaps = append(gaps, EnrichmentGap{
			Entity:        entity,
			Technique:     raw.Technique,
			TechniqueDesc: tech.Description,
			Tools:         available,
			Priority:      priority,
			Reason:        reason,
		})
		priority++

		if len(gaps) >= limit {
			break
		}
	}

	return gaps, nil
}

// BatchedGap groups multiple entities that need the same technique+tool
// combination so they can be processed in a single tool invocation.
type BatchedGap struct {
	Technique     string
	TechniqueDesc string
	Tool          string
	Entities      []store.Entity
	Gaps          []EnrichmentGap
}

// BatchEnrichmentGaps groups individual gaps by (technique, preferred_tool)
// for tools that support batch mode. Non-batch tools produce one BatchedGap
// per entity. Batch tools group entities up to MaxBatchSize.
func BatchEnrichmentGaps(gaps []EnrichmentGap, registry *tools.Registry) []BatchedGap {
	// Group by (technique, first_tool).
	type batchKey struct {
		technique string
		tool      string
	}
	groups := make(map[batchKey]*BatchedGap)
	var order []batchKey // preserve priority ordering
	var singles []BatchedGap

	for _, g := range gaps {
		if len(g.Tools) == 0 {
			continue
		}
		tool := g.Tools[0] // prefer first (highest priority) tool

		// Check if this tool supports batch mode via manifest.
		manifest, mErr := registry.GetTool(tool)
		if mErr != nil || manifest == nil {
			continue
		}

		if !manifest.BatchMode {
			// Non-batch tool: one BatchedGap per entity.
			singles = append(singles, BatchedGap{
				Technique:     g.Technique,
				TechniqueDesc: g.TechniqueDesc,
				Tool:          tool,
				Entities:      []store.Entity{g.Entity},
				Gaps:          []EnrichmentGap{g},
			})
			continue
		}

		// Batch tool: group entities by (technique, tool).
		key := batchKey{technique: g.Technique, tool: tool}
		batch, ok := groups[key]
		if !ok {
			batch = &BatchedGap{
				Technique:     g.Technique,
				TechniqueDesc: g.TechniqueDesc,
				Tool:          tool,
			}
			groups[key] = batch
			order = append(order, key)
		}

		// Respect max batch size.
		maxSize := manifest.MaxBatchSize
		if maxSize <= 0 {
			maxSize = 50 // default
		}
		if len(batch.Entities) >= maxSize {
			// Start a new batch for overflow.
			overflowBatch := &BatchedGap{
				Technique:     g.Technique,
				TechniqueDesc: g.TechniqueDesc,
				Tool:          tool,
			}
			overflowBatch.Entities = append(overflowBatch.Entities, g.Entity)
			overflowBatch.Gaps = append(overflowBatch.Gaps, g)
			singles = append(singles, *overflowBatch) // treat overflow as singles
			continue
		}

		batch.Entities = append(batch.Entities, g.Entity)
		batch.Gaps = append(batch.Gaps, g)
	}

	// Collect batched groups in priority order, then singles.
	result := make([]BatchedGap, 0, len(order)+len(singles))
	for _, key := range order {
		result = append(result, *groups[key])
	}
	result = append(result, singles...)
	return result
}
