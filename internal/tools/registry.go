package tools

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// ── Manifest types (YAML-backed) ───────────────────────────────────────────

// ToolManifest is the full parsed YAML manifest for a single tool.
type ToolManifest struct {
	Name         string            `yaml:"name"`
	Description  string            `yaml:"description"`
	Install      string            `yaml:"install"`
	Command      string            `yaml:"command"`
	Timeout      int               `yaml:"timeout"`                 // seconds
	OutputFile   bool              `yaml:"output_file,omitempty"`   // if true, runner injects {output_file} temp path and reads it as stdout
	AcceptsStdin bool              `yaml:"accepts_stdin,omitempty"` // if true, agent pipes prior findings to stdin
	Replaces     []string          `yaml:"replaces,omitempty"`
	Requires     []string          `yaml:"requires,omitempty"`
	Produces     []string          `yaml:"produces,omitempty"`
	Tags         []string          `yaml:"tags,omitempty"`
	Presets      map[string]Preset `yaml:"presets,omitempty"`
	Splitting    *SplittingConfig  `yaml:"splitting,omitempty"`
	Parsing      ParsingConfig     `yaml:"parsing"`

	// Batch enrichment fields (Change 6.7).
	// BatchMode indicates the tool can process multiple entities in one invocation.
	BatchMode bool `yaml:"batch_mode,omitempty"`
	// BatchInput describes how batch targets are provided: "file" (-iL style),
	// "stdin" (piped), or "comma" (comma-separated argument).
	BatchInput string `yaml:"batch_input,omitempty"`
	// MaxBatchSize caps how many entities can be batched in one invocation.
	MaxBatchSize int `yaml:"max_batch_size,omitempty"`
	// TimeoutTips are user-facing suggestions shown when this tool times out.
	// Each entry is a single actionable tip string. If empty, a generic
	// fallback ("increase timeout in tools/<name>.yaml") is shown.
	TimeoutTips []string `yaml:"timeout_tips,omitempty"`
}

// SplittingConfig controls automatic target fan-out for a tool.
// When enabled, large targets (CIDRs, multi-URL lists) are split into
// per-host or per-target shards that run in parallel subprocesses,
// preventing single-process timeouts on large scopes.
type SplittingConfig struct {
	// Enabled activates target splitting for this tool.
	Enabled bool `yaml:"enabled"`

	// Strategy determines how targets are split:
	//   "per_host"   — expand CIDRs into individual IPs (nmap, naabu)
	//   "per_target" — split comma-separated or multi-line targets (nuclei, httpx)
	Strategy string `yaml:"strategy"`

	// MaxParallel caps how many shards run concurrently.
	// Each shard is a separate subprocess. Default: 8.
	MaxParallel int `yaml:"max_parallel,omitempty"`

	// ShardTimeout overrides the per-shard timeout in seconds.
	// Default: min(tool_timeout / 4, 300).
	ShardTimeout int `yaml:"shard_timeout,omitempty"`

	// MinTargets is the minimum number of targets required before
	// splitting activates. Below this, the tool runs normally.
	// Default: 4.
	MinTargets int `yaml:"min_targets,omitempty"`
}

// Preset is a named set of flags and optional parameters for a tool.
type Preset struct {
	Flags       string            `yaml:"flags"`
	Description string            `yaml:"description,omitempty"`
	Params      map[string]string `yaml:"params,omitempty"` // tool-specific overrides
}

// HasTag returns true if the manifest's Tags slice contains the given tag
// (case-insensitive comparison).
func (m *ToolManifest) HasTag(tag string) bool {
	for _, t := range m.Tags {
		if strings.EqualFold(t, tag) {
			return true
		}
	}
	return false
}

// ParsingConfig describes how to extract findings from tool output.
type ParsingConfig struct {
	Format     string                     `yaml:"format,omitempty"` // "json" | "jsonl" | ""
	Extractors map[string]ExtractorConfig `yaml:"extractors,omitempty"`
	LLMReview  *LLMReviewConfig           `yaml:"llm_review,omitempty"`
}

// ExtractorConfig is the per-extractor block inside parsing.extractors.
// Fields are a superset — each extractor type uses only the fields it needs.
type ExtractorConfig struct {
	Enabled             bool              `yaml:"enabled"`
	JSONPath            string            `yaml:"json_path,omitempty"`
	JSONFilter          string            `yaml:"json_filter,omitempty"`
	EntityType          string            `yaml:"entity_type,omitempty"`
	EntityMappings      []EntityMapping   `yaml:"entity_mappings,omitempty"`
	Deduplicate         bool              `yaml:"deduplicate,omitempty"`
	Normalize           string            `yaml:"normalize,omitempty"`
	StoreAs             string            `yaml:"store_as,omitempty"` // "metadata" to store as session metadata
	Interesting         []string          `yaml:"interesting,omitempty"`
	DetectRoutingSplits bool              `yaml:"detect_routing_splits,omitempty"`
	ExtractJSURLs       bool              `yaml:"extract_js_urls,omitempty"`
	InlinePatterns      []string          `yaml:"inline_patterns,omitempty"`
	HiddenFields        bool              `yaml:"hidden_fields,omitempty"`
	ActionsAsEndpoints  bool              `yaml:"actions_as_endpoints,omitempty"`
	Confidence          string            `yaml:"confidence,omitempty"`
	MetadataKey         string            `yaml:"metadata_key,omitempty"`
	Custom              []CustomExtractor `yaml:"custom,omitempty"`
}

// EntityMapping maps a JSON field to an entity type.
type EntityMapping struct {
	Field       string `yaml:"field"`
	EntityType  string `yaml:"entity_type,omitempty"`
	Confidence  string `yaml:"confidence,omitempty"`
	MetadataKey string `yaml:"metadata_key,omitempty"`
}

// CustomExtractor is a regex or json_filter based custom rule.
type CustomExtractor struct {
	Name        string `yaml:"name"`
	Pattern     string `yaml:"pattern,omitempty"`
	JSONFilter  string `yaml:"json_filter,omitempty"`
	EntityType  string `yaml:"entity_type"`
	MetadataKey string `yaml:"metadata_key,omitempty"`
	Confidence  string `yaml:"confidence,omitempty"`
}

// LLMReviewConfig controls the optional smart-LLM pass over raw output.
type LLMReviewConfig struct {
	Enabled        bool   `yaml:"enabled"`
	Trigger        string `yaml:"trigger"`         // "always" | "on_new_entity_types" | "on_anomaly"
	SampleStrategy string `yaml:"sample_strategy"` // "head_tail" | "random" | "full"
	SampleSize     int    `yaml:"sample_size"`     // chars
	Prompt         string `yaml:"prompt"`
}

// ── Summary type (lightweight, always available) ───────────────────────────

// ToolSummary is the lightweight view used for LLM context and gap filtering.
type ToolSummary struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Produces    []string `json:"produces"`
	Requires    []string `json:"requires,omitempty"`
	Replaces    []string `json:"replaces,omitempty"`
	IsCompound  bool     `json:"is_compound"`
	Installed   bool     `json:"installed"`              // populated lazily
	Presets     []string `json:"presets,omitempty"`      // preset names from manifest
	AcceptsArgs []string `json:"accepts_args,omitempty"` // template variable names from command (e.g. "target", "flags", "depth")
}

// ── Registry ───────────────────────────────────────────────────────────────

// Registry discovers and loads tool manifests from a directory.
// Manifests are lazy-loaded: summaries are always available, full manifests
// are parsed only on GetTool().
type Registry struct {
	dir string

	mu        sync.RWMutex
	summaries map[string]*ToolSummary  // always populated on scan
	manifests map[string]*ToolManifest // lazily populated
	files     map[string]string        // name → file path

	// compound tool tracking: replaced tool → compound tool name
	replacements map[string]string
}

// NewRegistry creates a registry and scans the given directory for YAML manifests.
func NewRegistry(dir string) (*Registry, error) {
	r := &Registry{
		dir:          dir,
		summaries:    make(map[string]*ToolSummary),
		manifests:    make(map[string]*ToolManifest),
		files:        make(map[string]string),
		replacements: make(map[string]string),
	}
	if err := r.scan(); err != nil {
		return nil, fmt.Errorf("registry scan: %w", err)
	}
	return r, nil
}

// scan reads all .yaml files in the tools directory, parsing only the
// lightweight header fields needed for summaries.
// NOTE: scan() writes to maps without holding r.mu because it is only called
// from NewRegistry() before the Registry is shared with other goroutines.
func (r *Registry) scan() error {
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // empty registry is fine
		}
		return fmt.Errorf("read tools dir %s: %w", r.dir, err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}
		path := filepath.Join(r.dir, name)
		if err := r.loadSummary(path); err != nil {
			return fmt.Errorf("load %s: %w", path, err)
		}
	}

	// Build replacement map: for each compound tool, record what it replaces.
	for _, s := range r.summaries {
		if len(s.Replaces) > 0 {
			for _, replaced := range s.Replaces {
				r.replacements[replaced] = s.Name
			}
		}
	}

	return nil
}

// loadSummary parses just enough of a YAML manifest to build a ToolSummary.
func (r *Registry) loadSummary(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	// Parse only the lightweight fields.
	var header struct {
		Name        string                 `yaml:"name"`
		Description string                 `yaml:"description"`
		Command     string                 `yaml:"command"`
		Install     string                 `yaml:"install"`
		Produces    []string               `yaml:"produces"`
		Requires    []string               `yaml:"requires"`
		Replaces    []string               `yaml:"replaces"`
		Presets     map[string]interface{} `yaml:"presets"`
	}
	if err := yaml.Unmarshal(data, &header); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	if header.Name == "" {
		return fmt.Errorf("manifest %s missing 'name' field", path)
	}

	// Check if the tool binary is available in PATH or has an install command
	// (the runner handles auto-installation for tools with install commands).
	installed := false
	binary := extractBinary(header.Command)
	if binary != "" {
		if _, err := exec.LookPath(binary); err == nil {
			installed = true
		} else if header.Install != "" {
			// Tool has an auto-install command — treat as available.
			installed = true
		}
	}

	summary := &ToolSummary{
		Name:        header.Name,
		Description: header.Description,
		Produces:    header.Produces,
		Requires:    header.Requires,
		Replaces:    header.Replaces,
		IsCompound:  len(header.Replaces) > 0,
		Installed:   installed,
	}
	if len(header.Presets) > 0 {
		presetNames := make([]string, 0, len(header.Presets))
		for name := range header.Presets {
			presetNames = append(presetNames, name)
		}
		sort.Strings(presetNames)
		summary.Presets = presetNames
	}
	// Extract template variable names from command (e.g. {target}, {flags}, {depth:3}).
	// These tell the LLM what args each tool actually accepts.
	summary.AcceptsArgs = extractTemplateVars(header.Command)
	r.summaries[header.Name] = summary
	r.files[header.Name] = path
	return nil
}

// extractTemplateVars parses {name} and {name:default} placeholders from a
// command template and returns the unique variable names (sorted). Internal
// variables like "output_file" are excluded since the runner manages them.
func extractTemplateVars(command string) []string {
	matches := templateVar.FindAllStringSubmatch(command, -1)
	seen := make(map[string]bool)
	var names []string
	for _, m := range matches {
		name := m[1]
		// Skip internal runner-managed variables.
		if name == "output_file" {
			continue
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// ListTools returns summaries for all discovered tools.
func (r *Registry) ListTools() []ToolSummary {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make([]ToolSummary, 0, len(r.summaries))
	for _, s := range r.summaries {
		result = append(result, *s)
	}
	return result
}

// GetTool returns the full manifest for a tool, loading it lazily.
func (r *Registry) GetTool(name string) (*ToolManifest, error) {
	r.mu.RLock()
	if m, ok := r.manifests[name]; ok {
		r.mu.RUnlock()
		return m, nil
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()

	// Double-check after acquiring write lock.
	if m, ok := r.manifests[name]; ok {
		return m, nil
	}

	path, ok := r.files[name]
	if !ok {
		return nil, fmt.Errorf("unknown tool: %s", name)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest %s: %w", path, err)
	}

	var manifest ToolManifest
	if err := yaml.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", path, err)
	}

	r.manifests[name] = &manifest
	return &manifest, nil
}

// ToolsForGap returns tools that produce the given entity type.
// Compound tools appear first; tools that are replaced by an available
// compound tool are deprioritized (placed at the end).
// Results are sorted alphabetically within each tier for determinism.
func (r *Registry) ToolsForGap(entityType string) []ToolSummary {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var compound []ToolSummary
	var primary []ToolSummary
	var fallback []ToolSummary

	for _, s := range r.summaries {
		if !produces(s.Produces, entityType) {
			continue
		}

		// Is this tool replaced by a compound tool that's also in the registry?
		if compoundName, replaced := r.replacements[s.Name]; replaced {
			if _, compoundExists := r.summaries[compoundName]; compoundExists {
				fallback = append(fallback, *s)
				continue
			}
		}

		// Separate compound tools from regular ones.
		if s.IsCompound {
			compound = append(compound, *s)
		} else {
			primary = append(primary, *s)
		}
	}

	// Sort each tier alphabetically for deterministic ordering.
	sort.Slice(compound, func(i, j int) bool { return compound[i].Name < compound[j].Name })
	sort.Slice(primary, func(i, j int) bool { return primary[i].Name < primary[j].Name })
	sort.Slice(fallback, func(i, j int) bool { return fallback[i].Name < fallback[j].Name })

	result := make([]ToolSummary, 0, len(compound)+len(primary)+len(fallback))
	result = append(result, compound...)
	result = append(result, primary...)
	result = append(result, fallback...)
	return result
}

// ToolCount returns the number of discovered tools.
func (r *Registry) ToolCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.summaries)
}

// ── Helpers ────────────────────────────────────────────────────────────────

func produces(list []string, entityType string) bool {
	for _, p := range list {
		if strings.EqualFold(p, entityType) {
			return true
		}
	}
	return false
}
