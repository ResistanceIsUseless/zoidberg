package agent

import (
	"fmt"
	"net"
	"regexp"
	"strings"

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

// quickChains are sparse chains for quick/triage mode. They skip middle
// layers (service, technology, endpoint enumeration) and jump straight from
// initial discovery to exploitation-relevant types. The missing middle types
// are still discovered as side-effects of broad tools (nmap produces ports
// AND services, httpx produces endpoints AND technologies), but they aren't
// the priority — signals drive investigation of interesting findings instead.
var quickChains = map[TargetType][]string{
	TargetDomain: {"domain", "port", "vulnerability"},
	TargetIP:     {"port", "vulnerability"},
	TargetURL:    {"endpoint", "vulnerability"},
	TargetRepo:   {"secret", "vulnerability"},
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
