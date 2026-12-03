package solver

import (
	"strings"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/skills"
)

func TestRestartConfigUsesPerSessionThresholds(t *testing.T) {
	tests := []struct {
		name   string
		config RestartConfig
		state  SessionState
		want   bool
	}{
		{
			name:   "turn threshold not reached",
			config: RestartConfig{MaxTurnsPerSession: 15},
			state:  SessionState{TurnCount: 100, SessionTurns: 14},
		},
		{
			name:   "turn threshold reached",
			config: RestartConfig{MaxTurnsPerSession: 15},
			state:  SessionState{SessionTurns: 15},
			want:   true,
		},
		{
			name:   "token threshold reached",
			config: RestartConfig{MaxTokensBeforeRestart: 100_000},
			state:  SessionState{TokensUsed: 200_000, SessionTokens: 100_000},
			want:   true,
		},
		{
			name:  "no restart limits",
			state: SessionState{SessionTurns: 15, SessionTokens: 100_000},
			want:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.config.ShouldRestart(tt.state); got != tt.want {
				t.Fatalf("ShouldRestart() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestBuildGoalPromptIncludesLoopAndTargetDiscipline(t *testing.T) {
	prompt := buildGoalPrompt("Find exposed services", "app.example.com", "")
	for _, required := range []string{
		"four consecutive turns",
		"$AUDIT_DIR/findings.jsonl",
		"Never rewrite the user's target",
		"Web/HTTP tools must use DNS hostnames, never bare IPs",
		"Never use curl against a bare IP",
		"DNS enumeration before any other network action",
	} {
		if !strings.Contains(prompt, required) {
			t.Errorf("goal prompt missing %q", required)
		}
	}
}

func TestBuildRestartPromptRetainsLoopDiscipline(t *testing.T) {
	prompt := buildRestartPrompt("Find exposed services", "app.example.com", SessionState{}, "")
	for _, required := range []string{
		"four consecutive turns",
		"Never rewrite the user's target",
		"Never use curl against a bare IP",
	} {
		if !strings.Contains(prompt, required) {
			t.Errorf("restart prompt missing %q", required)
		}
	}
}

func TestLoadRequiredGoalSkillsIncludesFullBodies(t *testing.T) {
	skillSet := []skills.Skill{
		{Name: "pentest-investigation-playbook", Content: "playbook full body"},
		{Name: "scope-validate-before-action", Content: "scope validation full body"},
	}

	got, err := loadRequiredGoalSkills(skillSet)
	if err != nil {
		t.Fatalf("loadRequiredGoalSkills: %v", err)
	}
	for _, body := range []string{"playbook full body", "scope validation full body"} {
		if !strings.Contains(got, body) {
			t.Errorf("loaded skill context missing %q", body)
		}
	}
}

func TestLoadRequiredGoalSkillsReportsMissingBody(t *testing.T) {
	_, err := loadRequiredGoalSkills([]skills.Skill{
		{Name: "pentest-investigation-playbook", Content: "playbook full body"},
	})
	if err == nil || !strings.Contains(err.Error(), "scope-validate-before-action") {
		t.Fatalf("error = %v, want missing scope skill error", err)
	}
}
