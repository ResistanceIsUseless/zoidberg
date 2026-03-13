package tools

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// ── RunResult ──────────────────────────────────────────────────────────────

// RunResult captures the outcome of a single tool execution.
type RunResult struct {
	Tool     string        `json:"tool"`
	Command  string        `json:"command"`
	Stdout   []byte        `json:"stdout"`
	Stderr   []byte        `json:"stderr"`
	ExitCode int           `json:"exit_code"`
	Duration time.Duration `json:"duration"`
	Error    error         `json:"error,omitempty"`
}

// ── Runner ─────────────────────────────────────────────────────────────────

// Runner executes tools as subprocesses based on their manifests.
type Runner struct {
	autoInstall    bool
	envPassthrough []string // additional env vars to forward
}

// NewRunner creates a runner. If autoInstall is true, missing tool binaries
// are installed using the manifest's install command before execution.
func NewRunner(autoInstall bool) *Runner {
	return &Runner{
		autoInstall: autoInstall,
	}
}

// Run executes a tool with the given variables substituted into the command template.
// The vars map should contain at minimum "target". Keys like "depth", "flow", "flags"
// override template defaults.
func (r *Runner) Run(ctx context.Context, manifest *ToolManifest, vars map[string]string) *RunResult {
	result := &RunResult{Tool: manifest.Name}
	start := time.Now()

	// Build the command string from template.
	cmdStr := expandTemplate(manifest.Command, vars)
	result.Command = cmdStr

	// Apply timeout from manifest (or context deadline, whichever is sooner).
	if manifest.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(manifest.Timeout)*time.Second)
		defer cancel()
	}

	// Extract binary name for install check.
	binary := extractBinary(cmdStr)

	// Check if binary exists in PATH; install if needed.
	if _, err := exec.LookPath(binary); err != nil {
		if !r.autoInstall || manifest.Install == "" {
			result.Error = fmt.Errorf("tool %q not found in PATH (install: %s)", binary, manifest.Install)
			result.Duration = time.Since(start)
			return result
		}
		log.Printf("[runner] %s not found, installing: %s", binary, manifest.Install)
		if err := r.install(ctx, manifest.Install); err != nil {
			result.Error = fmt.Errorf("auto-install failed for %s: %w", binary, err)
			result.Duration = time.Since(start)
			return result
		}
		// Verify install worked.
		if _, err := exec.LookPath(binary); err != nil {
			result.Error = fmt.Errorf("tool %q still not found after install", binary)
			result.Duration = time.Since(start)
			return result
		}
		log.Printf("[runner] %s installed successfully", binary)
	}

	// Execute the command.
	cmd := exec.CommandContext(ctx, "sh", "-c", cmdStr)

	// Forward environment: inherit current env + any extras.
	cmd.Env = os.Environ()
	for _, key := range r.envPassthrough {
		if val, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+val)
		}
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	result.Stdout = stdout.Bytes()
	result.Stderr = stderr.Bytes()
	result.Duration = time.Since(start)

	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			result.Error = fmt.Errorf("timeout after %ds", manifest.Timeout)
			result.ExitCode = -1
			return result
		}
		if exitErr, ok := err.(*exec.ExitError); ok {
			result.ExitCode = exitErr.ExitCode()
		} else {
			result.Error = err
			result.ExitCode = -1
		}
	}

	return result
}

// RunWithStdin executes a tool and pipes the given input to its stdin.
// Used for tools that accept input from a previous tool's output.
func (r *Runner) RunWithStdin(ctx context.Context, manifest *ToolManifest, vars map[string]string, stdin []byte) *RunResult {
	result := &RunResult{Tool: manifest.Name}
	start := time.Now()

	cmdStr := expandTemplate(manifest.Command, vars)
	result.Command = cmdStr

	if manifest.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(manifest.Timeout)*time.Second)
		defer cancel()
	}

	binary := extractBinary(cmdStr)
	if _, err := exec.LookPath(binary); err != nil {
		if !r.autoInstall || manifest.Install == "" {
			result.Error = fmt.Errorf("tool %q not found in PATH", binary)
			result.Duration = time.Since(start)
			return result
		}
		if err := r.install(ctx, manifest.Install); err != nil {
			result.Error = fmt.Errorf("auto-install failed for %s: %w", binary, err)
			result.Duration = time.Since(start)
			return result
		}
	}

	cmd := exec.CommandContext(ctx, "sh", "-c", cmdStr)
	cmd.Env = os.Environ()
	cmd.Stdin = bytes.NewReader(stdin)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	result.Stdout = stdout.Bytes()
	result.Stderr = stderr.Bytes()
	result.Duration = time.Since(start)

	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			result.Error = fmt.Errorf("timeout after %ds", manifest.Timeout)
			result.ExitCode = -1
			return result
		}
		if exitErr, ok := err.(*exec.ExitError); ok {
			result.ExitCode = exitErr.ExitCode()
		} else {
			result.Error = err
			result.ExitCode = -1
		}
	}

	return result
}

// install runs the manifest's install command.
func (r *Runner) install(ctx context.Context, installCmd string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", installCmd)
	cmd.Env = os.Environ()
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, string(output))
	}
	return nil
}

// ── Template expansion ─────────────────────────────────────────────────────

// templateVar matches {name} or {name:default}.
var templateVar = regexp.MustCompile(`\{(\w+)(?::([^}]*))?\}`)

// expandTemplate replaces {var} and {var:default} placeholders in the command
// template with values from vars. If a var is not in the map and has a default,
// the default is used. If neither, the placeholder is removed.
func expandTemplate(tmpl string, vars map[string]string) string {
	return templateVar.ReplaceAllStringFunc(tmpl, func(match string) string {
		parts := templateVar.FindStringSubmatch(match)
		if parts == nil {
			return match
		}
		name := parts[1]
		defaultVal := parts[2]

		if val, ok := vars[name]; ok {
			return val
		}
		if defaultVal != "" {
			return defaultVal
		}
		return ""
	})
}

// extractBinary pulls the first word from a command string (the binary name).
func extractBinary(cmdStr string) string {
	fields := strings.Fields(cmdStr)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}
