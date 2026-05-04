// Package skills loads SKILL.md files from skill directories.
package skills

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Skill is a loaded skill definition.
type Skill struct {
	Name        string // directory name (e.g. "recon-basic")
	Description string // from frontmatter or first heading
	Content     string // full markdown content
	Path        string // file path for debugging
}

// LoadSkills scans directories for skill definitions (SKILL.md files).
// Each skill is expected at <dir>/<name>/SKILL.md.
// Multiple directories are scanned in order; later dirs override earlier ones.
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
				Name:    entry.Name(),
				Content: string(data),
				Path:    skillPath,
			}

			// Extract description from frontmatter or first line.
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

// extractDescription pulls the description from YAML frontmatter or uses
// the first non-empty line as a fallback.
func extractDescription(content string) string {
	// Try frontmatter.
	if strings.HasPrefix(content, "---\n") {
		end := strings.Index(content[4:], "\n---")
		if end >= 0 {
			fm := content[4 : 4+end]
			for _, line := range strings.Split(fm, "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "description:") {
					desc := strings.TrimPrefix(line, "description:")
					desc = strings.TrimSpace(desc)
					desc = strings.Trim(desc, `"'`)
					return desc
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
