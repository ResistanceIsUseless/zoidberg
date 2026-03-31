package tools

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/ratelimit"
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

// safeEnvKeys are environment variable prefixes that are safe to pass to tool subprocesses.
// Other env vars (API keys, tokens, etc.) are NOT forwarded.
var safeEnvKeys = []string{
	"PATH", "HOME", "USER", "SHELL", "TERM", "LANG", "LC_",
	"TMPDIR", "TMP", "TEMP",
	"GOPATH", "GOROOT", "GOBIN",
	"XDG_", "DISPLAY", "WAYLAND_DISPLAY",
}

// Runner executes tools as subprocesses based on their manifests.
type Runner struct {
	autoInstall    bool
	envPassthrough []string               // additional env var names/prefixes to forward
	limiter        *ratelimit.ToolLimiter // nil = no rate limiting
}

// NewRunner creates a runner. If autoInstall is true, missing tool binaries
// are installed using the manifest's install command before execution.
// envPassthrough specifies additional environment variable names to forward
// to tool subprocesses (beyond the safe defaults like PATH, HOME, etc.).
func NewRunner(autoInstall bool, envPassthrough ...string) *Runner {
	return &Runner{
		autoInstall:    autoInstall,
		envPassthrough: envPassthrough,
	}
}

// SetLimiter attaches a ToolLimiter to this runner. When set, every Run
// and RunWithStdin call will acquire a rate limit slot before executing
// and release it when the tool completes. This prevents parallel tool
// runs from saturating the network.
func (r *Runner) SetLimiter(limiter *ratelimit.ToolLimiter) {
	r.limiter = limiter
}

// buildSafeEnv constructs a minimal environment for tool subprocesses.
// Only safe system vars + explicitly allowed vars are forwarded.
// The Go bin directory (GOPATH/bin) is prepended to PATH so Go-installed
// security tools (httpx, nuclei, etc.) take priority over system shims.
func (r *Runner) buildSafeEnv() []string {
	var env []string
	allKeys := append(safeEnvKeys, r.envPassthrough...)

	for _, kv := range os.Environ() {
		eqIdx := strings.IndexByte(kv, '=')
		if eqIdx < 0 {
			continue
		}
		key := kv[:eqIdx]
		for _, prefix := range allKeys {
			if key == prefix || strings.HasPrefix(key, prefix) {
				env = append(env, kv)
				break
			}
		}
	}

	// Prepend GOPATH/bin to PATH so Go-installed tools (httpx, nuclei, katana,
	// subfinder, etc.) take priority over Python shims or system versions.
	gobin := os.Getenv("GOPATH")
	if gobin == "" {
		// Fall back to default GOPATH if not set.
		if home, err := os.UserHomeDir(); err == nil {
			gobin = home + "/go"
		}
	}
	if gobin != "" {
		gobinPath := gobin + "/bin"
		for i, kv := range env {
			if strings.HasPrefix(kv, "PATH=") {
				env[i] = "PATH=" + gobinPath + string(os.PathListSeparator) + kv[5:]
				break
			}
		}
	}

	return env
}

// sanitizeVarValue validates a variable value is safe for shell interpolation.
// Rejects values containing shell metacharacters.
var unsafeChars = regexp.MustCompile(`[;&|$` + "`" + `(){}!<>\\]`)

func sanitizeVarValue(val string) (string, error) {
	if unsafeChars.MatchString(val) {
		return "", fmt.Errorf("variable value contains unsafe characters: %.50s", val)
	}
	return val, nil
}

// resolvePreset merges a named preset's flags into the args map.
// Called before command template expansion.
func resolvePreset(manifest *ToolManifest, args map[string]string) {
	presetName, ok := args["preset"]
	if !ok || presetName == "" {
		return
	}
	preset, exists := manifest.Presets[presetName]
	if !exists {
		log.Printf("[runner] Unknown preset %q for tool %s, ignoring", presetName, manifest.Name)
		delete(args, "preset")
		return
	}
	// Only apply preset flags if no explicit flags provided
	if _, hasFlags := args["flags"]; !hasFlags {
		args["flags"] = preset.Flags
	}
	// Apply preset params as fallbacks
	for k, v := range preset.Params {
		if _, exists := args[k]; !exists {
			args[k] = v
		}
	}
	delete(args, "preset") // remove so it doesn't appear in template expansion
}

// Run executes a tool with the given variables substituted into the command template.
// The vars map should contain at minimum "target". Keys like "depth", "flow", "flags"
// override template defaults.
func (r *Runner) Run(ctx context.Context, manifest *ToolManifest, vars map[string]string) *RunResult {
	result := &RunResult{Tool: manifest.Name}
	start := time.Now()

	// Acquire rate limit slot before executing. Blocks until allowed
	// or ctx is cancelled. Prevents parallel tools from killing the network.
	if r.limiter != nil {
		release, err := r.limiter.Acquire(ctx, manifest.Name)
		if err != nil {
			result.Error = fmt.Errorf("rate limit: %w", err)
			result.Duration = time.Since(start)
			return result
		}
		defer release()
	}

	// Resolve named preset into flags/params before anything else.
	resolvePreset(manifest, vars)

	// Validate variable values to prevent injection.
	for key, val := range vars {
		if _, err := sanitizeVarValue(val); err != nil {
			result.Error = fmt.Errorf("unsafe variable %q: %w", key, err)
			result.Duration = time.Since(start)
			return result
		}
	}

	// Apply "quick" preset flags when no flags are specified by the caller.
	// This ensures compound tools like subscope run in fast mode by default
	// rather than the full (slow) pipeline.
	if _, hasFlags := vars["flags"]; !hasFlags {
		if manifest.Presets != nil {
			if quick, ok := manifest.Presets["quick"]; ok && quick.Flags != "" {
				if vars == nil {
					vars = make(map[string]string)
				}
				vars["flags"] = quick.Flags
			}
		}
	}

	// If the manifest declares output_file, create a temp file path and inject it.
	var outputFilePath string
	if manifest.OutputFile {
		tmpDir := os.TempDir()
		f, err := os.CreateTemp(tmpDir, "zoidberg-output-*.json")
		if err != nil {
			result.Error = fmt.Errorf("create temp output file: %w", err)
			result.Duration = time.Since(start)
			return result
		}
		outputFilePath = f.Name()
		f.Close()
		os.Remove(outputFilePath) // remove so tool creates it fresh
		defer os.Remove(outputFilePath)
		if vars == nil {
			vars = make(map[string]string)
		}
		vars["output_file"] = outputFilePath
	}

	// Build the command string from template.
	cmdStr := expandTemplate(manifest.Command, vars)
	result.Command = cmdStr

	// Apply timeout from manifest (or context deadline, whichever is sooner).
	var timeoutSec int
	if manifest.Timeout > 0 {
		timeoutSec = manifest.Timeout
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(manifest.Timeout)*time.Second)
		defer cancel()
	}

	// Extract binary name for install check.
	binary := extractBinary(cmdStr)

	// Prefer GOPATH/bin for security tools over system shims.
	// Resolve the full path using the safe env PATH (which prepends GOPATH/bin).
	safeEnv := r.buildSafeEnv()
	var resolvedBinary string
	for _, kv := range safeEnv {
		if strings.HasPrefix(kv, "PATH=") {
			pathVal := kv[5:]
			for _, dir := range strings.Split(pathVal, string(os.PathListSeparator)) {
				candidate := filepath.Join(dir, binary)
				if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
					resolvedBinary = candidate
					break
				}
			}
			break
		}
	}
	if resolvedBinary != "" {
		// Replace bare binary name with full path in the command string.
		cmdStr = resolvedBinary + cmdStr[len(binary):]
	}

	// Check if binary exists in PATH; install if needed.
	if resolvedBinary == "" {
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
	}

	// Execute the command — use direct exec with args parsed from template
	// instead of sh -c to prevent injection.
	args := shellSplit(cmdStr)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)

	// Only forward safe environment variables.
	cmd.Env = r.buildSafeEnv()

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	result.Stdout = stdout.Bytes()
	result.Stderr = stderr.Bytes()
	result.Duration = time.Since(start)

	// If output_file was used, read the file contents as stdout for parsing.
	if outputFilePath != "" {
		if data, readErr := os.ReadFile(outputFilePath); readErr == nil && len(data) > 0 {
			log.Printf("[runner] %s: read %d bytes from output file", manifest.Name, len(data))
			result.Stdout = data
		} else if readErr != nil && err == nil {
			log.Printf("[runner] %s: output file not found or unreadable: %v", manifest.Name, readErr)
		}
	}

	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			if timeoutSec > 0 {
				result.Error = fmt.Errorf("timeout after %ds (manifest limit)", timeoutSec)
			} else {
				result.Error = fmt.Errorf("timeout after %s (parent context deadline)", result.Duration.Round(time.Second))
			}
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

	// Acquire rate limit slot before executing. Same enforcement as Run().
	if r.limiter != nil {
		release, err := r.limiter.Acquire(ctx, manifest.Name)
		if err != nil {
			result.Error = fmt.Errorf("rate limit: %w", err)
			result.Duration = time.Since(start)
			return result
		}
		defer release()
	}

	// Resolve named preset into flags/params before anything else.
	resolvePreset(manifest, vars)

	// Validate variable values to prevent injection.
	for key, val := range vars {
		if _, err := sanitizeVarValue(val); err != nil {
			result.Error = fmt.Errorf("unsafe variable %q: %w", key, err)
			result.Duration = time.Since(start)
			return result
		}
	}

	// Apply "quick" preset flags when no flags are specified.
	if _, hasFlags := vars["flags"]; !hasFlags {
		if manifest.Presets != nil {
			if quick, ok := manifest.Presets["quick"]; ok && quick.Flags != "" {
				if vars == nil {
					vars = make(map[string]string)
				}
				vars["flags"] = quick.Flags
			}
		}
	}

	// If the manifest declares output_file, create a temp file path and inject it.
	var outputFilePathStdin string
	if manifest.OutputFile {
		tmpDir := os.TempDir()
		f, err := os.CreateTemp(tmpDir, "zoidberg-output-*.json")
		if err != nil {
			result.Error = fmt.Errorf("create temp output file: %w", err)
			result.Duration = time.Since(start)
			return result
		}
		outputFilePathStdin = f.Name()
		f.Close()
		os.Remove(outputFilePathStdin) // remove so tool creates it fresh
		defer os.Remove(outputFilePathStdin)
		if vars == nil {
			vars = make(map[string]string)
		}
		vars["output_file"] = outputFilePathStdin
	}

	cmdStr := expandTemplate(manifest.Command, vars)
	result.Command = cmdStr

	var timeoutSec int
	if manifest.Timeout > 0 {
		timeoutSec = manifest.Timeout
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
		// Verify install worked (was missing in original).
		if _, err := exec.LookPath(binary); err != nil {
			result.Error = fmt.Errorf("tool %q still not found after install", binary)
			result.Duration = time.Since(start)
			return result
		}
	}

	args := shellSplit(cmdStr)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = r.buildSafeEnv()
	cmd.Stdin = bytes.NewReader(stdin)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	result.Stdout = stdout.Bytes()
	result.Stderr = stderr.Bytes()
	result.Duration = time.Since(start)

	// If output_file was used, read the file contents as stdout for parsing.
	if outputFilePathStdin != "" {
		if data, readErr := os.ReadFile(outputFilePathStdin); readErr == nil && len(data) > 0 {
			log.Printf("[runner] %s: read %d bytes from output file", manifest.Name, len(data))
			result.Stdout = data
		} else if readErr != nil && err == nil {
			log.Printf("[runner] %s: output file not found or unreadable: %v", manifest.Name, readErr)
		}
	}

	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			if timeoutSec > 0 {
				result.Error = fmt.Errorf("timeout after %ds (manifest limit)", timeoutSec)
			} else {
				result.Error = fmt.Errorf("timeout after %s (parent context deadline)", result.Duration.Round(time.Second))
			}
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
	cmd.Env = os.Environ() // install needs full env for package managers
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

// shellSplit splits a command string into binary + args, handling simple quoting.
// This is NOT a full shell parser — it handles double and single quotes but not
// escapes, variable expansion, or other shell features.
func shellSplit(s string) []string {
	var args []string
	var current strings.Builder
	inSingle := false
	inDouble := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case c == ' ' && !inSingle && !inDouble:
			if current.Len() > 0 {
				args = append(args, current.String())
				current.Reset()
			}
		default:
			current.WriteByte(c)
		}
	}
	if current.Len() > 0 {
		args = append(args, current.String())
	}
	if len(args) == 0 {
		return []string{""}
	}
	return args
}
