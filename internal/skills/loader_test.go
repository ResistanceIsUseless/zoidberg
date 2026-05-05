package skills

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExtractDescription_InlineValue(t *testing.T) {
	content := `---
name: test-skill
description: A simple inline description
tools_required: []
---

# Test Skill
Body text here.
`
	got := extractDescription(content)
	want := "A simple inline description"
	if got != want {
		t.Errorf("extractDescription() = %q, want %q", got, want)
	}
}

func TestExtractDescription_QuotedValue(t *testing.T) {
	content := `---
name: test-skill
description: "A quoted description"
---

# Test Skill
`
	got := extractDescription(content)
	want := "A quoted description"
	if got != want {
		t.Errorf("extractDescription() = %q, want %q", got, want)
	}
}

func TestExtractDescription_FoldedScalar(t *testing.T) {
	content := `---
name: recon-basic
description: >-
  Run passive reconnaissance against a target domain whenever the user
  asks to "do recon on", "enumerate", or "scan" a domain. Do NOT use
  for active scanning.
tools_required: [fieldkit-mcp]
---

# Basic Recon
`
	got := extractDescription(content)
	want := `Run passive reconnaissance against a target domain whenever the user asks to "do recon on", "enumerate", or "scan" a domain. Do NOT use for active scanning.`
	if got != want {
		t.Errorf("extractDescription() =\n  %q\nwant\n  %q", got, want)
	}
}

func TestExtractDescription_LiteralScalar(t *testing.T) {
	content := `---
name: test
description: |-
  Line one of the description.
  Line two of the description.
tools_required: []
---
`
	got := extractDescription(content)
	want := "Line one of the description. Line two of the description."
	if got != want {
		t.Errorf("extractDescription() = %q, want %q", got, want)
	}
}

func TestExtractDescription_Fallback(t *testing.T) {
	content := `# My Skill

This is the first non-heading line.
`
	got := extractDescription(content)
	want := "This is the first non-heading line."
	if got != want {
		t.Errorf("extractDescription() = %q, want %q", got, want)
	}
}

func TestExtractDescription_NoFrontmatter(t *testing.T) {
	content := `# Heading

Some body text that is really quite long and exceeds eighty characters limit for a description field here.
`
	got := extractDescription(content)
	if len(got) > 84 { // 80 + "..."
		t.Errorf("expected truncation, got %d chars: %q", len(got), got)
	}
}

func TestLoadSkills_LazyContent(t *testing.T) {
	// Create a temp skill directory structure.
	dir := t.TempDir()
	skillDir := filepath.Join(dir, "test-skill")
	if err := os.Mkdir(skillDir, 0755); err != nil {
		t.Fatal(err)
	}

	skillContent := `---
name: test-skill
description: >-
  A test skill for unit testing. Triggers on "test me".
  Do NOT use for production.
tools_required: []
---

# Test Skill

This is the full body of the skill.
`
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(skillContent), 0644); err != nil {
		t.Fatal(err)
	}

	skills, err := LoadSkills(dir)
	if err != nil {
		t.Fatal(err)
	}

	if len(skills) != 1 {
		t.Fatalf("expected 1 skill, got %d", len(skills))
	}

	s := skills[0]
	if s.Name != "test-skill" {
		t.Errorf("Name = %q, want %q", s.Name, "test-skill")
	}

	// Content should be empty (lazy loaded).
	if s.Content != "" {
		t.Errorf("Content should be empty before LoadBody(), got %d bytes", len(s.Content))
	}

	// Description should be populated from frontmatter.
	if s.Description == "" {
		t.Error("Description should not be empty")
	}
	wantDesc := `A test skill for unit testing. Triggers on "test me". Do NOT use for production.`
	if s.Description != wantDesc {
		t.Errorf("Description = %q, want %q", s.Description, wantDesc)
	}

	// LoadBody should populate Content.
	if err := s.LoadBody(); err != nil {
		t.Fatal(err)
	}
	if s.Content == "" {
		t.Error("Content should be populated after LoadBody()")
	}
	if s.Content != skillContent {
		t.Errorf("Content mismatch after LoadBody()")
	}

	// Second call should be a no-op.
	if err := s.LoadBody(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadSkills_MissingDir(t *testing.T) {
	skills, err := LoadSkills("/nonexistent/path")
	if err != nil {
		t.Fatalf("expected nil error for missing dir, got: %v", err)
	}
	if len(skills) != 0 {
		t.Errorf("expected 0 skills, got %d", len(skills))
	}
}

func TestLoadSkills_Override(t *testing.T) {
	// Create two dirs with the same skill name — second should override.
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	for i, dir := range []string{dir1, dir2} {
		skillDir := filepath.Join(dir, "my-skill")
		os.Mkdir(skillDir, 0755)
		desc := "Description from dir1"
		if i == 1 {
			desc = "Description from dir2"
		}
		content := "---\nname: my-skill\ndescription: " + desc + "\n---\n\n# My Skill\n"
		os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(content), 0644)
	}

	skills, err := LoadSkills(dir1, dir2)
	if err != nil {
		t.Fatal(err)
	}

	if len(skills) != 1 {
		t.Fatalf("expected 1 skill (override), got %d", len(skills))
	}
	if skills[0].Description != "Description from dir2" {
		t.Errorf("expected override description, got %q", skills[0].Description)
	}
}

func TestFindSkill(t *testing.T) {
	skills := []Skill{
		{Name: "alpha"},
		{Name: "beta"},
		{Name: "gamma"},
	}

	if s := FindSkill(skills, "beta"); s == nil || s.Name != "beta" {
		t.Error("FindSkill should find 'beta'")
	}
	if s := FindSkill(skills, "delta"); s != nil {
		t.Error("FindSkill should return nil for missing skill")
	}
}

func TestSkillsIndex(t *testing.T) {
	skills := []Skill{
		{Name: "recon-basic", Description: "Run passive recon"},
		{Name: "dedup-findings", Description: "Deduplicate findings"},
	}

	idx := SkillsIndex(skills)

	if idx == "" {
		t.Fatal("SkillsIndex should not be empty")
	}

	// Check it contains skill names and descriptions.
	for _, s := range skills {
		if !contains(idx, s.Name) {
			t.Errorf("index should contain skill name %q", s.Name)
		}
		if !contains(idx, s.Description) {
			t.Errorf("index should contain description %q", s.Description)
		}
	}
}

func TestSkillsIndex_Empty(t *testing.T) {
	if idx := SkillsIndex(nil); idx != "" {
		t.Errorf("SkillsIndex(nil) should return empty string, got %q", idx)
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsStr(s, substr))
}

func containsStr(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
