// Package launcher spawns Claude Code as a subprocess with fieldkit-mcp
// registered as an MCP server and engagement scope injected.
package launcher

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

// mcpConfig is the JSON structure Claude Code expects for --mcp-config.
type mcpConfig struct {
	MCPServers map[string]mcpServer `json:"mcpServers"`
}

type mcpServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

// Launcher spawns Claude Code with fieldkit-mcp registered and engagement
// scope injected as initial context.
type Launcher struct {
	// FieldkitBin is the path to the fieldkit-mcp binary.
	// If empty, "fieldkit-mcp" is looked up on PATH.
	FieldkitBin string

	// ScopePath is the path to the engagement scope YAML file.
	// Injected as FIELDKIT_SCOPE_FILE env var for fieldkit-mcp.
	ScopePath string

	// AuditDir is the directory for audit JSONL files.
	// Injected as FIELDKIT_AUDIT_DIR env var for fieldkit-mcp.
	AuditDir string

	// Skills are skill markdown contents to inject as system context.
	Skills []string

	// Stdout and Stderr for the Claude process. Default to os.Stdout/Stderr.
	Stdout io.Writer
	Stderr io.Writer
}

// Run spawns `claude` with the given prompt and waits for completion.
func (l *Launcher) Run(ctx context.Context, prompt string) error {
	// Build MCP config with fieldkit-mcp.
	bin := l.FieldkitBin
	if bin == "" {
		bin = "fieldkit-mcp"
	}

	env := map[string]string{}
	if l.ScopePath != "" {
		env["FIELDKIT_SCOPE_FILE"] = l.ScopePath
	}
	if l.AuditDir != "" {
		env["FIELDKIT_AUDIT_DIR"] = l.AuditDir
	}

	cfg := mcpConfig{
		MCPServers: map[string]mcpServer{
			"fieldkit": {
				Command: bin,
				Env:     env,
			},
		},
	}

	// Write temp MCP config file.
	tmpDir, err := os.MkdirTemp("", "zoidberg-mcp-*")
	if err != nil {
		return fmt.Errorf("launcher: create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	cfgPath := filepath.Join(tmpDir, "mcp.json")
	cfgData, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("launcher: marshal mcp config: %w", err)
	}
	if err := os.WriteFile(cfgPath, cfgData, 0644); err != nil {
		return fmt.Errorf("launcher: write mcp config: %w", err)
	}

	// Build the full prompt with skills and scope context.
	fullPrompt := l.buildPrompt(prompt)

	// Spawn claude CLI.
	args := []string{
		"-p", fullPrompt,
		"--mcp-config", cfgPath,
		"--output-format", "stream-json",
	}

	cmd := exec.CommandContext(ctx, "claude", args...)
	cmd.Stdout = l.stdout()
	cmd.Stderr = l.stderr()

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("launcher: claude exited: %w", err)
	}
	return nil
}

func (l *Launcher) buildPrompt(prompt string) string {
	var full string

	// Inject scope context if available.
	if l.ScopePath != "" {
		full += fmt.Sprintf("IMPORTANT: All tool calls must respect the engagement scope defined in %s. "+
			"Validate targets before any external calls.\n\n", l.ScopePath)
	}

	// Inject skills.
	for _, skill := range l.Skills {
		full += skill + "\n\n"
	}

	full += prompt
	return full
}

func (l *Launcher) stdout() io.Writer {
	if l.Stdout != nil {
		return l.Stdout
	}
	return os.Stdout
}

func (l *Launcher) stderr() io.Writer {
	if l.Stderr != nil {
		return l.Stderr
	}
	return os.Stderr
}
