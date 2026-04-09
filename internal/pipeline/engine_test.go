package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// ── spec.go tests ─────────────────────────────────────────────────────────

func TestLoadSpec_RealPipeline(t *testing.T) {
	// Load the actual pipeline.yaml from the project root.
	specPath := filepath.Join("..", "..", "docs", "pipeline.yaml")
	if _, err := os.Stat(specPath); os.IsNotExist(err) {
		t.Skip("docs/pipeline.yaml not found (run from project root)")
	}

	spec, err := LoadSpec(specPath, "")
	if err != nil {
		t.Fatalf("LoadSpec: %v", err)
	}

	// Verify basic structure.
	if len(spec.Stages) != 9 {
		t.Errorf("expected 9 stages, got %d", len(spec.Stages))
	}
	if len(spec.Cycles) != 8 {
		t.Errorf("expected 8 cycles, got %d", len(spec.Cycles))
	}

	// Verify stage order.
	order := spec.StageOrder()
	expectedOrder := []string{"seed", "subdomain", "ip_host", "service", "tls", "web_recon", "web_vuln", "cloud_supply_chain", "triage"}
	if len(order) != len(expectedOrder) {
		t.Fatalf("stage order length: got %d, want %d", len(order), len(expectedOrder))
	}
	for i, id := range order {
		if id != expectedOrder[i] {
			t.Errorf("stage order[%d]: got %q, want %q", i, id, expectedOrder[i])
		}
	}

	// Verify accessors.
	seed := spec.StageByID("seed")
	if seed == nil {
		t.Fatal("seed stage not found")
	}
	if seed.Name != "Seed / OSINT" {
		t.Errorf("seed name: got %q", seed.Name)
	}
	if !seed.HasTool("subfinder") {
		t.Error("seed should have subfinder")
	}

	triage := spec.StageByID("triage")
	if triage == nil {
		t.Fatal("triage stage not found")
	}
	if !triage.IsTerminal() {
		t.Error("triage should be terminal (empty feeds_into)")
	}

	// Verify back-edges.
	backToSub := spec.BackEdgesTo("subdomain")
	if len(backToSub) == 0 {
		t.Error("subdomain should have back-edges feeding into it")
	}
}

func TestLoadSpec_Validation(t *testing.T) {
	// Test missing file.
	_, err := LoadSpec("/nonexistent/pipeline.yaml", "")
	if err == nil {
		t.Error("expected error for missing file")
	}

	// Test empty stages.
	tmpDir := t.TempDir()
	emptyYAML := filepath.Join(tmpDir, "empty.yaml")
	os.WriteFile(emptyYAML, []byte("config:\n  max_iterations: 1\nstages: []\ncycles: []"), 0644)
	_, err = LoadSpec(emptyYAML, "")
	if err == nil {
		t.Error("expected error for empty stages")
	}

	// Test duplicate stage IDs.
	dupYAML := filepath.Join(tmpDir, "dup.yaml")
	os.WriteFile(dupYAML, []byte(`
stages:
  - id: foo
    name: Foo
    feeds_into: []
  - id: foo
    name: Foo 2
    feeds_into: []
cycles: []
`), 0644)
	_, err = LoadSpec(dupYAML, "")
	if err == nil {
		t.Error("expected error for duplicate stage IDs")
	}

	// Test bad feeds_into reference.
	badRefYAML := filepath.Join(tmpDir, "badref.yaml")
	os.WriteFile(badRefYAML, []byte(`
stages:
  - id: foo
    name: Foo
    feeds_into: [nonexistent]
cycles: []
`), 0644)
	_, err = LoadSpec(badRefYAML, "")
	if err == nil {
		t.Error("expected error for bad feeds_into reference")
	}
}

func TestStage_ToolsIntersect(t *testing.T) {
	s := &Stage{
		Tools: []string{"subfinder", "httpx", "nuclei", "nmap"},
	}

	allowed := map[string]bool{"httpx": true, "nuclei": true, "ffuf": true}
	result := s.ToolsIntersect(allowed)
	if len(result) != 2 {
		t.Fatalf("expected 2 intersecting tools, got %d", len(result))
	}
}

// ── objective.go tests ────────────────────────────────────────────────────

func TestLoadObjective_Recon(t *testing.T) {
	objPath := filepath.Join("..", "..", "objectives", "recon.yaml")
	if _, err := os.Stat(objPath); os.IsNotExist(err) {
		t.Skip("objectives/recon.yaml not found")
	}

	obj, err := LoadObjective(objPath)
	if err != nil {
		t.Fatalf("LoadObjective: %v", err)
	}

	if obj.ID != "recon" {
		t.Errorf("objective ID: got %q, want %q", obj.ID, "recon")
	}
	if !obj.HasStage("web_recon") {
		t.Error("recon objective should include web_recon stage")
	}
	if obj.AllowedTools == nil || !obj.AllowedTools.Wildcard {
		t.Error("recon objective should have wildcard allowed_tools")
	}
}

func TestLoadObjective_Bounty(t *testing.T) {
	objPath := filepath.Join("..", "..", "objectives", "bounty.yaml")
	if _, err := os.Stat(objPath); os.IsNotExist(err) {
		t.Skip("objectives/bounty.yaml not found")
	}

	obj, err := LoadObjective(objPath)
	if err != nil {
		t.Fatalf("LoadObjective: %v", err)
	}

	if obj.ID != "bounty" {
		t.Errorf("objective ID: got %q, want %q", obj.ID, "bounty")
	}
	if obj.AllowedTools == nil || obj.AllowedTools.Wildcard {
		t.Error("bounty objective should NOT have wildcard tools")
	}
	if len(obj.AllowedTools.Include) == 0 {
		t.Error("bounty objective should have explicit tool list")
	}
}

func TestLoadObjective_SingleTarget(t *testing.T) {
	objPath := filepath.Join("..", "..", "objectives", "single-target.yaml")
	if _, err := os.Stat(objPath); os.IsNotExist(err) {
		t.Skip("objectives/single-target.yaml not found")
	}

	obj, err := LoadObjective(objPath)
	if err != nil {
		t.Fatalf("LoadObjective: %v", err)
	}

	if obj.ID != "single-target" {
		t.Errorf("objective ID: got %q, want %q", obj.ID, "single-target")
	}
	if !obj.HasStage("subdomain") {
		t.Error("single-target should include subdomain stage")
	}
	if !obj.HasStage("web_recon") {
		t.Error("single-target should include web_recon stage")
	}
	if obj.HasStage("cloud_supply_chain") {
		t.Error("single-target should NOT include cloud_supply_chain stage")
	}

	// Must NOT include subscope — individual tools preferred for single domain.
	if obj.AllowedTools == nil || obj.AllowedTools.Wildcard {
		t.Error("single-target should have explicit tool list, not wildcard")
	}
	for _, tool := range obj.AllowedTools.Include {
		if tool == "subscope" {
			t.Error("single-target should NOT include subscope")
		}
	}

	// Must include individual subdomain enumeration tools.
	hasSubfinder := false
	hasDnsx := false
	for _, tool := range obj.AllowedTools.Include {
		if tool == "subfinder" {
			hasSubfinder = true
		}
		if tool == "dnsx" {
			hasDnsx = true
		}
	}
	if !hasSubfinder {
		t.Error("single-target should include subfinder")
	}
	if !hasDnsx {
		t.Error("single-target should include dnsx")
	}

	if obj.Intrusive {
		t.Error("single-target should not be intrusive")
	}
}

func TestAllowedTools_Resolve(t *testing.T) {
	// Create a temp dir with fake manifests.
	tmpDir := t.TempDir()
	for _, name := range []string{"subfinder", "httpx", "nuclei", "sqlmap", "nmap"} {
		os.WriteFile(filepath.Join(tmpDir, name+".yaml"), []byte("name: "+name), 0644)
	}

	// Test wildcard.
	at := &AllowedTools{Wildcard: true}
	tools, err := at.Resolve(tmpDir)
	if err != nil {
		t.Fatalf("Resolve wildcard: %v", err)
	}
	if len(tools) != 5 {
		t.Errorf("wildcard: expected 5 tools, got %d", len(tools))
	}

	// Test wildcard with exclusion.
	at = &AllowedTools{Wildcard: true, Exclude: []string{"sqlmap"}}
	tools, err = at.Resolve(tmpDir)
	if err != nil {
		t.Fatalf("Resolve wildcard-exclude: %v", err)
	}
	if len(tools) != 4 {
		t.Errorf("wildcard-exclude: expected 4 tools, got %d", len(tools))
	}
	for _, tool := range tools {
		if tool == "sqlmap" {
			t.Error("sqlmap should be excluded")
		}
	}

	// Test explicit list.
	at = &AllowedTools{Include: []string{"httpx", "nuclei"}}
	tools, err = at.Resolve(tmpDir)
	if err != nil {
		t.Fatalf("Resolve explicit: %v", err)
	}
	if len(tools) != 2 {
		t.Errorf("explicit: expected 2 tools, got %d", len(tools))
	}
}

func TestDefaultObjective(t *testing.T) {
	obj := DefaultObjective()
	if obj.ID != "recon" {
		t.Errorf("default ID: got %q", obj.ID)
	}
	if !obj.HasStage("seed") {
		t.Error("default should include seed stage")
	}
	if !obj.HasStage("triage") {
		t.Error("default should include triage stage")
	}
	if obj.StoppingConditions.MaxIterations != 8 {
		t.Errorf("default max iterations: got %d, want 8", obj.StoppingConditions.MaxIterations)
	}
}

// ── scope.go tests ────────────────────────────────────────────────────────

func TestScopeValidator_InScope(t *testing.T) {
	sv := NewScopeValidator(&Scope{
		InScopeDomains: []string{"example.com", "test.io"},
	})

	tests := []struct {
		value string
		want  bool
	}{
		{"example.com", true},
		{"sub.example.com", true},
		{"deep.sub.example.com", true},
		{"test.io", true},
		{"api.test.io", true},
		{"notscope.com", false},
		{"https://sub.example.com/path", true},
		{"192.168.1.1", false}, // IP not matching any domain
	}

	for _, tt := range tests {
		got := sv.InScope(tt.value)
		if got != tt.want {
			t.Errorf("InScope(%q) = %v, want %v", tt.value, got, tt.want)
		}
	}
}

func TestScopeValidator_NilAllowsAll(t *testing.T) {
	var sv *ScopeValidator
	if !sv.InScope("anything.com") {
		t.Error("nil scope should allow everything")
	}
}

func TestScopeValidator_OutOfScope(t *testing.T) {
	sv := &ScopeValidator{
		domains: []string{"example.com"},
		outPat:  []string{"*.internal.*"},
	}

	if sv.InScope("app.internal.example.com") {
		t.Error("should be out of scope (matches *.internal.*)")
	}
	if !sv.InScope("app.example.com") {
		t.Error("app.example.com should be in scope")
	}
}

func TestScopeValidator_FilterAssets(t *testing.T) {
	sv := NewScopeValidator(&Scope{
		InScopeDomains: []string{"example.com"},
	})

	assets := []AssetRef{
		{Label: "Subdomain", Key: "name", Value: "api.example.com"},
		{Label: "Subdomain", Key: "name", Value: "api.other.com"},
		{Label: "Host", Key: "ip", Value: "192.168.1.1"},
	}

	filtered := sv.FilterAssets(assets)
	if len(filtered) != 1 {
		t.Errorf("expected 1 in-scope asset, got %d", len(filtered))
	}
	if filtered[0].Value != "api.example.com" {
		t.Errorf("expected api.example.com, got %s", filtered[0].Value)
	}
}

// ── engine.go tests (no Neo4j required — tests the control flow) ─────────

func TestEngine_CandidateTools(t *testing.T) {
	// Build a minimal spec with one stage.
	spec := &Spec{
		Stages: []Stage{
			{
				ID:    "web_recon",
				Name:  "Web Recon",
				Tools: []string{"httpx", "katana", "ffuf", "nuclei"},
			},
		},
		stageIndex: map[string]*Stage{},
		stageOrder: []string{"web_recon"},
	}
	spec.stageIndex["web_recon"] = &spec.Stages[0]

	engine := &Engine{
		spec: spec,
		objective: &Objective{
			PipelineStages: []string{"web_recon"},
		},
		allowedTools:   map[string]bool{"httpx": true, "katana": true, "nuclei": true},
		installedTools: map[string]bool{"httpx": true, "ffuf": true},
		seenSet:        make(map[string]bool),
	}

	stage := spec.StageByID("web_recon")
	candidates := engine.candidateTools(stage)

	// Only httpx is in all three sets (stage, allowed, installed).
	if len(candidates) != 1 {
		t.Fatalf("expected 1 candidate, got %d: %v", len(candidates), candidates)
	}
	if candidates[0] != "httpx" {
		t.Errorf("expected httpx, got %s", candidates[0])
	}
}

func TestEngine_SeedAction(t *testing.T) {
	// Build a minimal pipeline with just seed stage.
	spec := &Spec{
		Config: PipelineConfig{MaxIterations: 5},
		Stages: []Stage{
			{
				ID:    "seed",
				Name:  "Seed",
				Tools: []string{"subfinder"},
			},
		},
		stageIndex: map[string]*Stage{},
		stageOrder: []string{"seed"},
		backEdges:  map[string][]string{},
	}
	spec.stageIndex["seed"] = &spec.Stages[0]

	engine := &Engine{
		spec: spec,
		objective: &Objective{
			ID:             "test",
			PipelineStages: []string{"seed"},
			AllowedTools:   &AllowedTools{Wildcard: true},
		},
		tracker:        &StageTracker{spec: spec},
		allowedTools:   map[string]bool{"subfinder": true},
		installedTools: map[string]bool{"subfinder": true},
		seenSet:        make(map[string]bool),
		maxIter:        5,
		stagnationCap:  3,
	}

	// With nil graph, PendingAssets returns empty, so engine falls through
	// to seedAction().
	action, err := engine.NextAction(context.Background())
	if err != nil {
		t.Fatalf("NextAction: %v", err)
	}
	if action == nil {
		t.Fatal("expected seed action, got nil")
	}
	if action.StageID != "seed" {
		t.Errorf("expected seed stage, got %q", action.StageID)
	}
	if action.Asset.Value != "_seed_" {
		t.Errorf("expected _seed_ sentinel, got %q", action.Asset.Value)
	}
	if len(action.Tools) != 1 || action.Tools[0] != "subfinder" {
		t.Errorf("expected [subfinder], got %v", action.Tools)
	}
}

func TestEngine_MarkComplete(t *testing.T) {
	spec := &Spec{
		stageOrder: []string{"seed"},
		stageIndex: map[string]*Stage{"seed": {ID: "seed"}},
	}
	engine := &Engine{
		spec:          spec,
		tracker:       &StageTracker{spec: spec},
		seenSet:       make(map[string]bool),
		stagnationCap: 3,
	}

	action := &Action{
		StageID: "seed",
		Asset:   AssetRef{Label: "Apex", Key: "name", Value: "example.com"},
	}

	// Mark with findings — should reset stagnation.
	engine.stagnation = 2
	engine.MarkComplete(context.Background(), action, 5)
	if engine.stagnation != 0 {
		t.Errorf("stagnation should reset to 0, got %d", engine.stagnation)
	}
	if engine.iteration != 1 {
		t.Errorf("iteration should be 1, got %d", engine.iteration)
	}

	// Mark without findings — should increment stagnation.
	engine.MarkComplete(context.Background(), &Action{
		StageID: "seed",
		Asset:   AssetRef{Label: "Apex", Key: "name", Value: "other.com"},
	}, 0)
	if engine.stagnation != 1 {
		t.Errorf("stagnation should be 1, got %d", engine.stagnation)
	}
}

func TestEngine_StoppingConditions(t *testing.T) {
	spec := &Spec{
		stageOrder: []string{"seed"},
		stageIndex: map[string]*Stage{"seed": {ID: "seed"}},
	}

	// Test max iterations stop.
	engine := &Engine{
		spec:          spec,
		objective:     &Objective{PipelineStages: []string{"seed"}},
		tracker:       &StageTracker{spec: spec},
		seenSet:       make(map[string]bool),
		maxIter:       3,
		iteration:     3,
		stagnationCap: 10,
	}
	action, _ := engine.NextAction(context.Background())
	if action != nil {
		t.Error("should return nil when max iterations reached")
	}
	if !engine.IsDone() {
		t.Error("engine should be done")
	}

	// Test stagnation stop.
	engine2 := &Engine{
		spec:          spec,
		objective:     &Objective{PipelineStages: []string{"seed"}},
		tracker:       &StageTracker{spec: spec},
		seenSet:       make(map[string]bool),
		maxIter:       100,
		stagnation:    3,
		stagnationCap: 3,
	}
	action, _ = engine2.NextAction(context.Background())
	if action != nil {
		t.Error("should return nil when stagnation threshold reached")
	}
	if !engine2.IsDone() {
		t.Error("engine should be done due to stagnation")
	}
}

func TestEngine_SeenSetDedup(t *testing.T) {
	engine := &Engine{
		seenSet: make(map[string]bool),
	}

	// Mark an asset as seen.
	action := &Action{
		StageID: "subdomain",
		Asset:   AssetRef{Label: "Subdomain", Key: "name", Value: "api.example.com"},
	}
	engine.MarkSkipped(action)

	// Check the seen set.
	key := seenKey("subdomain", "api.example.com")
	if !engine.seenSet[key] {
		t.Error("asset should be in seen set after MarkSkipped")
	}
}

func TestEngine_ResetPass(t *testing.T) {
	engine := &Engine{
		seenSet: map[string]bool{
			"seed:example.com":       true,
			"subdomain:api.test.com": true,
		},
	}
	if len(engine.seenSet) != 2 {
		t.Fatalf("precondition: expected 2 seen entries")
	}

	engine.ResetPass()
	if len(engine.seenSet) != 0 {
		t.Error("seen set should be empty after ResetPass")
	}
}

// ── tracker.go tests (unit tests without Neo4j) ──────────────────────────

func TestStageNodeTypes(t *testing.T) {
	tests := []struct {
		stageID    string
		wantLabels []string
	}{
		{"seed", []string{"Apex"}},
		{"subdomain", []string{"Subdomain"}},
		{"ip_host", []string{"Host"}},
		{"service", []string{"Port"}},
		{"tls", []string{"Host"}},
		{"web_recon", []string{"URL", "Host"}},
		{"web_vuln", []string{"URL"}},
		{"cloud_supply_chain", []string{"Repo", "Bucket", "Apex"}},
		{"triage", []string{"Finding"}},
		{"unknown", nil},
	}

	for _, tt := range tests {
		lks := stageNodeTypes(tt.stageID)
		if tt.wantLabels == nil {
			if lks != nil {
				t.Errorf("stageNodeTypes(%q): expected nil, got %v", tt.stageID, lks)
			}
			continue
		}
		if len(lks) != len(tt.wantLabels) {
			t.Errorf("stageNodeTypes(%q): expected %d entries, got %d", tt.stageID, len(tt.wantLabels), len(lks))
			continue
		}
		for i, lk := range lks {
			if lk.label != tt.wantLabels[i] {
				t.Errorf("stageNodeTypes(%q)[%d]: got label %q, want %q", tt.stageID, i, lk.label, tt.wantLabels[i])
			}
		}
	}
}

func TestAssetMatchesStageInput(t *testing.T) {
	tests := []struct {
		label   string
		stageID string
		want    bool
	}{
		{"Subdomain", "subdomain", true},
		{"Subdomain", "ip_host", true},
		{"Subdomain", "web_recon", false},
		{"Host", "ip_host", true},
		{"Host", "service", true},
		{"Host", "seed", false},
		{"URL", "web_recon", true},
		{"URL", "web_vuln", true},
		{"URL", "seed", false},
		{"Apex", "seed", true},
		{"Apex", "subdomain", false},
	}

	for _, tt := range tests {
		got := assetMatchesStageInput(tt.label, tt.stageID)
		if got != tt.want {
			t.Errorf("assetMatchesStageInput(%q, %q) = %v, want %v", tt.label, tt.stageID, got, tt.want)
		}
	}
}
