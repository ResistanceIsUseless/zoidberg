// Package skills loads SKILL.md files from skill directories.
//
// Skills use progressive disclosure: at load time only the name and
// description (from YAML frontmatter) are parsed. The full skill body
// is loaded on demand via Skill.LoadBody(). This keeps the system prompt
// small when many skills are registered — only the skills index is
// injected by default, and individual bodies are fetched when needed.
package skills

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Skill is a loaded skill definition. Content is empty until LoadBody()
// is called; Name, Description, and Path are always populated.
type Skill struct {
	Name        string // directory name (e.g. "recon-basic")
	Description string // from YAML frontmatter
	Content     string // full markdown content (empty until LoadBody)
	Path        string // file path for debugging
}

// LoadBody reads the full SKILL.md file into Content. Safe to call
// multiple times — subsequent calls are no-ops.
func (s *Skill) LoadBody() error {
	if s.Content != "" {
		return nil
	}
	data, err := os.ReadFile(s.Path)
	if err != nil {
		return fmt.Errorf("skills: read %s: %w", s.Path, err)
	}
	s.Content = string(data)
	return nil
}

// LoadSkills scans directories for skill definitions (SKILL.md files).
// Each skill is expected at <dir>/<name>/SKILL.md.
// Multiple directories are scanned in order; later dirs override earlier ones.
//
// Only frontmatter (name, description) is parsed at load time. Call
// Skill.LoadBody() to read the full content when needed.
func LoadSkills(dirs ...string) ([]Skill, error) {
	seen := make(map[string]int) // name → index in result
	var skills []Skill

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue // skip missing directories
			}
			return nil, fmt.Errorf("skills: read dir %s: %w", dir, err)
		}

		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}

			skillPath := filepath.Join(dir, entry.Name(), "SKILL.md")
			data, err := os.ReadFile(skillPath)
			if err != nil {
				continue // no SKILL.md in this directory
			}

			skill := Skill{
				Name: entry.Name(),
				Path: skillPath,
			}

			// Extract description from frontmatter. Content is NOT
			// populated here — lazy-loaded via LoadBody().
			skill.Description = extractDescription(string(data))

			if idx, ok := seen[skill.Name]; ok {
				skills[idx] = skill // override
			} else {
				seen[skill.Name] = len(skills)
				skills = append(skills, skill)
			}
		}
	}

	return skills, nil
}

// FindSkill returns the skill with the given name, or nil.
func FindSkill(skills []Skill, name string) *Skill {
	for i := range skills {
		if skills[i].Name == name {
			return &skills[i]
		}
	}
	return nil
}

// SkillsIndex returns a formatted skills index suitable for injection into
// a system prompt. Lists each skill name and description so the LLM knows
// what's available without loading full bodies.
func SkillsIndex(skills []Skill) string {
	if len(skills) == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString("## Available Skills\n\n")
	b.WriteString("The following skills are available. Each skill provides specialized " +
		"guidance for a specific task. Follow the triggering conditions in each " +
		"description to decide when to apply a skill's guidance.\n\n")

	for _, s := range skills {
		desc := s.Description
		if desc == "" {
			desc = "(no description)"
		}
		fmt.Fprintf(&b, "- **%s** — %s\n", s.Name, desc)
	}

	return b.String()
}

// extractDescription pulls the description from YAML frontmatter or uses
// the first non-empty line as a fallback. Handles multi-line YAML scalar
// syntax (>-, |-, >, |, and continuation lines).
func extractDescription(content string) string {
	// Try frontmatter.
	if strings.HasPrefix(content, "---\n") {
		end := strings.Index(content[4:], "\n---")
		if end >= 0 {
			fm := content[4 : 4+end]
			lines := strings.Split(fm, "\n")
			for i, line := range lines {
				trimmed := strings.TrimSpace(line)
				if !strings.HasPrefix(trimmed, "description:") {
					continue
				}

				after := strings.TrimPrefix(trimmed, "description:")
				after = strings.TrimSpace(after)

				// Block/folded scalar indicator (>-, |-, >, |).
				if after == ">-" || after == "|-" || after == ">" || after == "|" {
					return collectIndentedLines(lines[i+1:])
				}

				// Inline value (possibly quoted).
				after = strings.Trim(after, `"'`)
				if after != "" {
					return after
				}
			}
		}
	}

	// Fallback: first non-empty, non-heading line.
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "---") {
			if len(line) > 80 {
				return line[:80] + "..."
			}
			return line
		}
	}

	return ""
}

// collectIndentedLines joins YAML continuation lines (indented relative to
// the key) into a single string, stopping at the first non-indented line.
func collectIndentedLines(lines []string) string {
	var parts []string
	for _, line := range lines {
		if line == "" {
			continue
		}
		// Continuation lines must be indented (start with space/tab).
		if line[0] != ' ' && line[0] != '\t' {
			break
		}
		parts = append(parts, strings.TrimSpace(line))
	}
	return strings.Join(parts, " ")
}
