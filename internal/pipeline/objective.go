package pipeline

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ── Objective types ───────────────────────────────────────────────────────

// Objective defines a scan objective — what stages to run, which tools are
// allowed, scope constraints, and stopping conditions. Loaded from YAML
// files in the objectives/ directory.
type Objective struct {
	ID                  string             `yaml:"id"`
	Name                string             `yaml:"name"`
	PipelineStages      []string           `yaml:"pipeline_stages"`
	Scope               *Scope             `yaml:"scope"`
	AllowedTools        *AllowedTools      `yaml:"allowed_tools"`
	Intrusive           bool               `yaml:"intrusive"`
	LLMFreeformCommands bool               `yaml:"llm_freeform_commands"`
	FindingSink         SinkConfig         `yaml:"finding_sink"`
	StoppingConditions  StoppingConditions `yaml:"stopping_conditions"`
}

// Scope defines target constraints for an objective.
type Scope struct {
	InScopeDomains     []string `yaml:"in_scope_domains"`
	InScopeASN         []string `yaml:"in_scope_asn"`
	OutOfScopePatterns []string `yaml:"out_of_scope_patterns"`
}

// AllowedTools controls which tools the engine may use. Supports:
//   - Explicit list: ["subfinder", "httpx", "nuclei"]
//   - Wildcard: "*" (all tools with manifests)
//   - Exclusions: ["*", "!sqlmap"] (all except sqlmap)
type AllowedTools struct {
	Wildcard bool
	Include  []string
	Exclude  []string
}

// UnmarshalYAML implements custom YAML unmarshaling for AllowedTools.
// Handles both string ("*") and list (["subfinder", "!sqlmap"]) forms.
func (a *AllowedTools) UnmarshalYAML(value *yaml.Node) error {
	// Try string first: allowed_tools: "*"
	if value.Kind == yaml.ScalarNode {
		if value.Value == "*" {
			a.Wildcard = true
			return nil
		}
		a.Include = []string{value.Value}
		return nil
	}

	// Try list: allowed_tools: ["subfinder", "httpx", "!sqlmap"]
	if value.Kind == yaml.SequenceNode {
		var items []string
		if err := value.Decode(&items); err != nil {
			return fmt.Errorf("allowed_tools: %w", err)
		}
		for _, item := range items {
			if item == "*" {
				a.Wildcard = true
			} else if strings.HasPrefix(item, "!") {
				a.Exclude = append(a.Exclude, item[1:])
			} else {
				a.Include = append(a.Include, item)
			}
		}
		return nil
	}

	return fmt.Errorf("allowed_tools: expected string or list, got %v", value.Kind)
}

// Resolve expands the allowed tools list against available manifests.
// If Wildcard is true, all manifests in the directory are included,
// minus any explicit exclusions. Returns the final tool list.
func (a *AllowedTools) Resolve(manifestDir string) ([]string, error) {
	if a == nil {
		// No constraint → allow all.
		return allManifestNames(manifestDir)
	}

	if a.Wildcard {
		all, err := allManifestNames(manifestDir)
		if err != nil {
			return nil, err
		}
		// Filter out exclusions.
		excludeSet := make(map[string]bool, len(a.Exclude))
		for _, e := range a.Exclude {
			excludeSet[e] = true
		}
		var result []string
		for _, t := range all {
			if !excludeSet[t] {
				result = append(result, t)
			}
		}
		return result, nil
	}

	return a.Include, nil
}

// SinkConfig specifies where findings should be reported.
type SinkConfig struct {
	Type        string `yaml:"type"`         // "defectdojo", "file", "stdout"
	MinSeverity string `yaml:"min_severity"` // "critical", "high", "medium", "low", "info"
}

// StoppingConditions define when the engine should halt.
type StoppingConditions struct {
	MaxIterations       int     `yaml:"max_iterations"`
	MaxCostUSD          float64 `yaml:"max_cost_usd"`
	StagnationThreshold int     `yaml:"stagnation_threshold"`
}

// ── Loader ────────────────────────────────────────────────────────────────

// LoadObjective reads and validates an objective from a YAML file.
func LoadObjective(path string) (*Objective, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("objective: read %s: %w", path, err)
	}

	var obj Objective
	if err := yaml.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("objective: parse %s: %w", path, err)
	}

	if obj.ID == "" {
		return nil, fmt.Errorf("objective: missing 'id' in %s", path)
	}
	if obj.Name == "" {
		obj.Name = obj.ID
	}

	return &obj, nil
}

// DefaultObjective returns a sensible default objective for full recon.
// Used when no objective file is specified.
func DefaultObjective() *Objective {
	return &Objective{
		ID:   "recon",
		Name: "Reconnaissance",
		PipelineStages: []string{
			"seed", "subdomain", "ip_host", "service",
			"tls", "web_recon", "web_vuln", "cloud_supply_chain", "triage",
		},
		AllowedTools: &AllowedTools{
			Wildcard: true,
			Exclude:  []string{"sqlmap", "zap"},
		},
		StoppingConditions: StoppingConditions{
			MaxIterations:       8,
			MaxCostUSD:          15.0,
			StagnationThreshold: 3,
		},
	}
}

// ToolSet returns the objective's allowed tools as a set (map) for fast lookup.
// Must be called after Resolve().
func (o *Objective) ToolSet(manifestDir string) (map[string]bool, error) {
	tools, err := o.AllowedTools.Resolve(manifestDir)
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(tools))
	for _, t := range tools {
		set[t] = true
	}
	return set, nil
}

// HasStage returns true if the objective includes the given pipeline stage.
func (o *Objective) HasStage(stageID string) bool {
	for _, s := range o.PipelineStages {
		if s == stageID {
			return true
		}
	}
	return false
}

// ── Helpers ───────────────────────────────────────────────────────────────

// allManifestNames returns all tool names from manifest files in a directory.
func allManifestNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read manifest dir: %w", err)
	}

	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		ext := filepath.Ext(name)
		if ext == ".yaml" || ext == ".yml" {
			names = append(names, name[:len(name)-len(ext)])
		}
	}
	return names, nil
}
