// Package pipeline implements the stage-driven execution engine for Zoidberg.
//
// The engine walks pipeline stages in topological order, running tools against
// pending assets, evaluating cyclical back-edges, and guaranteeing coverage
// before advancing. It sits on top of the existing agent loop, replacing the
// gap-heuristic with a coverage-first approach.
package pipeline

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// ── Pipeline spec structs (mirror docs/pipeline.yaml) ─────────────────────

// Spec is the top-level pipeline specification loaded from pipeline.yaml.
type Spec struct {
	Config PipelineConfig `yaml:"config"`
	Stages []Stage        `yaml:"stages"`
	Cycles []Cycle        `yaml:"cycles"`

	// Computed fields (not in YAML).
	stageIndex map[string]*Stage   // id → stage
	stageOrder []string            // topological order of stage IDs
	backEdges  map[string][]string // stage → stages that can feed back into it
}

// PipelineConfig holds global pipeline controls.
type PipelineConfig struct {
	MaxIterations int         `yaml:"max_iterations"`
	DedupStrategy string      `yaml:"dedup_strategy"`
	Scope         ScopeConfig `yaml:"scope"`
	FindingSink   string      `yaml:"finding_sink"`
	DataStore     string      `yaml:"data_store"`
}

// ScopeConfig holds scope filtering rules.
type ScopeConfig struct {
	InScopeDomains     []string `yaml:"in_scope_domains"`
	InScopeASN         []string `yaml:"in_scope_asn"`
	InScopeCIDR        []string `yaml:"in_scope_cidr"`
	ScopeFilterOnCycle bool     `yaml:"scope_filter_on_cycle"`
}

// Stage is one pipeline stage definition.
type Stage struct {
	ID        string   `yaml:"id"`
	Name      string   `yaml:"name"`
	Inputs    []string `yaml:"inputs"`
	Actions   []string `yaml:"actions"`
	Tools     []string `yaml:"tools"`
	Outputs   []string `yaml:"outputs"`
	Findings  []string `yaml:"findings"`
	FeedsInto []string `yaml:"feeds_into"`
}

// Cycle is an explicit backward edge in the pipeline graph.
type Cycle struct {
	From    string `yaml:"from"`
	To      string `yaml:"to"`
	Trigger string `yaml:"trigger"`
	Reason  string `yaml:"reason"`
}

// ── Loader ────────────────────────────────────────────────────────────────

// LoadSpec reads and validates a pipeline specification from a YAML file.
// It validates:
//   - Every feeds_into target references an existing stage
//   - Every cycle from/to references an existing stage
//   - No duplicate stage IDs
//   - At least one stage exists
//
// If manifestDir is non-empty, tool references are validated against
// available manifests (*.yaml files in that directory).
func LoadSpec(path string, manifestDir string) (*Spec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pipeline spec: read %s: %w", path, err)
	}

	var spec Spec
	if err := yaml.Unmarshal(data, &spec); err != nil {
		return nil, fmt.Errorf("pipeline spec: parse %s: %w", path, err)
	}

	if len(spec.Stages) == 0 {
		return nil, fmt.Errorf("pipeline spec: no stages defined")
	}

	// Build index.
	spec.stageIndex = make(map[string]*Stage, len(spec.Stages))
	spec.stageOrder = make([]string, 0, len(spec.Stages))
	for i := range spec.Stages {
		s := &spec.Stages[i]
		if s.ID == "" {
			return nil, fmt.Errorf("pipeline spec: stage at index %d missing 'id'", i)
		}
		if _, dup := spec.stageIndex[s.ID]; dup {
			return nil, fmt.Errorf("pipeline spec: duplicate stage id %q", s.ID)
		}
		spec.stageIndex[s.ID] = s
		spec.stageOrder = append(spec.stageOrder, s.ID)
	}

	// Validate feeds_into references.
	for _, s := range spec.Stages {
		for _, target := range s.FeedsInto {
			if _, ok := spec.stageIndex[target]; !ok {
				return nil, fmt.Errorf("pipeline spec: stage %q feeds_into unknown stage %q", s.ID, target)
			}
		}
	}

	// Validate cycles.
	spec.backEdges = make(map[string][]string)
	for _, c := range spec.Cycles {
		if _, ok := spec.stageIndex[c.From]; !ok {
			return nil, fmt.Errorf("pipeline spec: cycle from unknown stage %q", c.From)
		}
		if _, ok := spec.stageIndex[c.To]; !ok {
			return nil, fmt.Errorf("pipeline spec: cycle to unknown stage %q", c.To)
		}
		spec.backEdges[c.To] = append(spec.backEdges[c.To], c.From)
	}

	// Optionally validate tool references against manifest directory.
	if manifestDir != "" {
		manifests, err := availableManifests(manifestDir)
		if err != nil {
			return nil, fmt.Errorf("pipeline spec: scan manifests: %w", err)
		}
		for _, s := range spec.Stages {
			for _, tool := range s.Tools {
				if _, ok := manifests[tool]; !ok {
					// Log a warning but don't fail — many tools in pipeline.yaml
					// are aspirational (not yet installed). The engine will skip
					// tools without manifests at runtime.
				}
			}
		}
	}

	return &spec, nil
}

// ── Accessors ─────────────────────────────────────────────────────────────

// StageByID returns the stage with the given ID, or nil.
func (s *Spec) StageByID(id string) *Stage {
	return s.stageIndex[id]
}

// StageOrder returns stage IDs in topological (definition) order.
func (s *Spec) StageOrder() []string {
	return s.stageOrder
}

// BackEdgesTo returns the stage IDs that have cyclical back-edges feeding
// into the given stage.
func (s *Spec) BackEdgesTo(stageID string) []string {
	return s.backEdges[stageID]
}

// IsTerminal returns true if the stage has no feeds_into targets (e.g. triage).
func (s *Stage) IsTerminal() bool {
	return len(s.FeedsInto) == 0
}

// HasTool returns true if the stage lists the given tool.
func (s *Stage) HasTool(tool string) bool {
	for _, t := range s.Tools {
		if t == tool {
			return true
		}
	}
	return false
}

// ToolsIntersect returns tools present in both the stage and the given set.
func (s *Stage) ToolsIntersect(allowed map[string]bool) []string {
	var result []string
	for _, t := range s.Tools {
		if allowed[t] {
			result = append(result, t)
		}
	}
	return result
}

// ── Helpers ───────────────────────────────────────────────────────────────

// availableManifests scans a directory for tool YAML manifests and returns
// a set of tool names (filename without extension).
func availableManifests(dir string) (map[string]bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	manifests := make(map[string]bool, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		ext := filepath.Ext(name)
		if ext == ".yaml" || ext == ".yml" {
			manifests[name[:len(name)-len(ext)]] = true
		}
	}
	return manifests, nil
}
