package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/ResistanceIsUseless/zoidberg/internal/fleet"
	"github.com/ResistanceIsUseless/zoidberg/internal/launcher"
	"github.com/ResistanceIsUseless/zoidberg/internal/skills"
	"github.com/ResistanceIsUseless/zoidberg/pkg/audit"
	pkgscope "github.com/ResistanceIsUseless/zoidberg/pkg/scope"
	"github.com/resistanceisuseless/autotron"
)

// runRun handles the `zoidberg run <skill-or-chain>` command.
// If the argument matches a skill name, it launches Claude Code with that skill.
// If it's a path to a chain YAML, it runs it directly via autotron.
func runRun(nameOrPath, target, scopePath, profile string) error {
	// Load skills from built-in and user directories.
	home, _ := os.UserHomeDir()
	builtinDir := findSkillsDir()
	userDir := filepath.Join(home, ".zoidberg", "skills")
	allSkills, err := skills.LoadSkills(builtinDir, userDir)
	if err != nil {
		return fmt.Errorf("load skills: %w", err)
	}

	// Optionally load fleet config for remote dispatch.
	fleetConfigPath := filepath.Join(home, ".zoidberg", "fleet.yaml")
	var fl *fleet.Fleet
	if _, err := os.Stat(fleetConfigPath); err == nil {
		auditDir := filepath.Join(home, ".zoidberg", "audit")
		al, _ := audit.NewLogger(auditDir)
		fl, err = fleet.New(fleet.Config{
			PolicyPath: fleetConfigPath,
			AuditLog:   al,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: fleet config invalid, using local execution: %v\n", err)
		} else {
			fl.Start()
			defer fl.Stop()
			if al != nil {
				defer al.Close()
			}
			fmt.Fprintf(os.Stderr, "Fleet routing active (%d workers)\n", len(fl.Status()))
		}
	}

	// Check if it's a skill name.
	if skill := skills.FindSkill(allSkills, nameOrPath); skill != nil {
		return runSkill(skill, target, scopePath, allSkills)
	}

	// Check if it's a chain file.
	if _, err := os.Stat(nameOrPath); err == nil {
		return runChain(nameOrPath, target, scopePath)
	}

	// Check built-in chains.
	if chainsDir, ok := resolveAutotronChainsDir(""); ok {
		chainPath := filepath.Join(chainsDir, nameOrPath+".yaml")
		if _, err := os.Stat(chainPath); err == nil {
			return runChain(chainPath, target, scopePath)
		}
	}
	_ = fl // fleet dispatch is used via fieldkit-mcp's own routing for now

	return fmt.Errorf("unknown skill or chain: %q\nAvailable skills: %s", nameOrPath, skillNames(allSkills))
}

func runSkill(skill *skills.Skill, target, scopePath string, allSkills []skills.Skill) error {
	// Load the requested skill's body on demand (progressive disclosure).
	if err := skill.LoadBody(); err != nil {
		return fmt.Errorf("load skill body: %w", err)
	}

	var skillContents []string

	// Always include scope-validate-before-action if available.
	if scopeSkill := skills.FindSkill(allSkills, "scope-validate-before-action"); scopeSkill != nil {
		if err := scopeSkill.LoadBody(); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not load scope-validate skill: %v\n", err)
		} else {
			skillContents = append(skillContents, scopeSkill.Content)
		}
	}
	skillContents = append(skillContents, skill.Content)

	prompt := fmt.Sprintf("Run the %s skill against target: %s", skill.Name, target)

	l := &launcher.Launcher{
		ScopePath:   scopePath,
		SkillsIndex: skills.SkillsIndex(allSkills),
		Skills:      skillContents,
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	fmt.Printf("Running skill %q via Claude Code...\n", skill.Name)
	return l.Run(ctx, prompt)
}

func runChain(chainPath, target, scopePath string) error {
	if target == "" {
		return fmt.Errorf("--target is required for chain execution")
	}

	chain, err := autotron.LoadChain(chainPath)
	if err != nil {
		return fmt.Errorf("load chain: %w", err)
	}

	runner := &autotron.Runner{
		Logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}

	// Load scope if provided. If absent, synthesize an ad-hoc scope
	// from --target so chains needing scope_required still run, with a
	// real engagement label (audit trail) and a domain allow-list
	// derived from the target.
	if scopePath != "" {
		scope, err := pkgscope.Load(scopePath)
		if err != nil {
			return fmt.Errorf("load scope: %w", err)
		}
		runner.Scope = scope
	} else {
		runner.Scope = pkgscope.FromTarget(target)
		if chain.ScopeRequired {
			fmt.Fprintf(os.Stderr,
				"Note: --scope not provided; using ad-hoc scope for %q (engagement=%s).\n",
				target, runner.Scope.Engagement)
		}
	}

	// Initialize audit logger.
	home, _ := os.UserHomeDir()
	auditDir := filepath.Join(home, ".zoidberg", "audit")
	al, err := audit.NewLogger(auditDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: audit logger unavailable: %v\n", err)
	} else {
		runner.AuditLog = al
		defer al.Close()
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	fmt.Printf("Running chain %q against %s (%d steps)...\n", chain.Name, target, len(chain.Steps))

	result, err := runner.RunSimple(ctx, chain, target)
	if err != nil {
		return fmt.Errorf("chain failed: %w", err)
	}

	// Output as markdown.
	return autotron.FormatMarkdown(os.Stdout, result)
}

func skillNames(ss []skills.Skill) string {
	names := ""
	for i, s := range ss {
		if i > 0 {
			names += ", "
		}
		names += s.Name
	}
	return names
}

// findSkillsDir returns the path to the built-in skills directory.
func findSkillsDir() string {
	// Try relative to executable.
	exe, err := os.Executable()
	if err == nil {
		dir := filepath.Join(filepath.Dir(exe), "..", "skills")
		if _, err := os.Stat(dir); err == nil {
			return dir
		}
	}
	// Try relative to CWD (development mode).
	if _, err := os.Stat("skills"); err == nil {
		return "skills"
	}
	return "skills"
}

