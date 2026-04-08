package tools

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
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
	"SECLISTS_PATH",
}

// Runner executes tools as subprocesses based on their manifests.
type Runner struct {
	autoInstall    bool
	envPassthrough []string               // additional env var names/prefixes to forward
	limiter        *ratelimit.ToolLimiter // nil = no rate limiting
	wordlistCfg    *config.WordlistConfig // nil = no wordlist resolution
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

// SetWordlistConfig attaches wordlist configuration for path resolution.
// When set, wordlist template variables (e.g. {wordlist:...}) are resolved
// against the configured base path and category defaults.
func (r *Runner) SetWordlistConfig(wc *config.WordlistConfig) {
	r.wordlistCfg = wc
}

// resolveWordlistVar resolves a wordlist variable value. If the runner has
// wordlist config, it tries to resolve the value as a category/name reference
// first. Falls back to the raw value (which may be an absolute path or
// a seclists-relative path resolved by expandTemplate's default mechanism).
func (r *Runner) resolveWordlistVar(val string) string {
	if r.wordlistCfg == nil {
		return val
	}
	if resolved, ok := r.wordlistCfg.ResolveWordlistPath(val); ok {
		return resolved
	}
	return val
}

// resolveWordlists resolves wordlist variables in the vars map and populates
// the {wordlist_flag} template variable when needed. This is called from both
// Run() and RunWithStdin() after preset resolution.
func (r *Runner) resolveWordlists(manifest *ToolManifest, vars map[string]string) {
	wl, ok := vars["wordlist"]
	if !ok {
		return
	}
	resolved := r.resolveWordlistVar(wl)
	vars["wordlist"] = resolved

	// Auto-populate {wordlist_flag} if the command template uses it.
	// This allows tools like dnsx to have "-w <path>" injected only when
	// a wordlist is specified (e.g. brute preset) without affecting other presets.
	if _, hasFlag := vars["wordlist_flag"]; !hasFlag && strings.Contains(manifest.Command, "{wordlist_flag}") {
		vars["wordlist_flag"] = "-w " + resolved
	}
}

// buildSafeEnv constructs a minimal environment for tool subprocesses.
// Only safe system vars + explicitly allowed vars are forwarded.
// The Go bin directory (GOPATH/bin) is prepended to PATH so Go-installed
// security tools (httpx, nuclei, etc.) take priority over system shims.
func (r *Runner) buildSafeEnv() []string {
	var env []string
	// Force copy to avoid mutating the package-level safeEnvKeys slice.
	allKeys := make([]string, 0, len(safeEnvKeys)+len(r.envPassthrough))
	allKeys = append(allKeys, safeEnvKeys...)
	allKeys = append(allKeys, r.envPassthrough...)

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
		// Try case-insensitive match before giving up.
		lower := strings.ToLower(presetName)
		for name, p := range manifest.Presets {
			if strings.ToLower(name) == lower {
				log.Printf("[runner] Resolved preset %q as %q (case mismatch) for tool %s", presetName, name, manifest.Name)
				preset = p
				exists = true
				break
			}
		}
	}
	if !exists {
		// Try common synonym mapping: "default"→"standard"→"quick", "aggressive"→"full".
		synonyms := map[string][]string{
			"default":    {"standard", "quick"},
			"standard":   {"quick"},
			"aggressive": {"full"},
			"bounty":     {"standard", "quick"},
			"normal":     {"standard", "quick"},
			"pentest":    {"standard", "full"},
		}
		if candidates, ok := synonyms[strings.ToLower(presetName)]; ok {
			for _, candidate := range candidates {
				if p, found := manifest.Presets[candidate]; found {
					log.Printf("[runner] Resolved preset %q as %q (synonym) for tool %s", presetName, candidate, manifest.Name)
					preset = p
					exists = true
					break
				}
			}
		}
	}
	if !exists {
		log.Printf("[runner] Unknown preset %q for tool %s (valid: %s), ignoring",
			presetName, manifest.Name, presetNames(manifest))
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

// presetNames returns a comma-separated list of valid preset names for logging.
func presetNames(manifest *ToolManifest) string {
	if len(manifest.Presets) == 0 {
		return "(none)"
	}
	names := make([]string, 0, len(manifest.Presets))
	for name := range manifest.Presets {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// crossToolFlags maps flag patterns that are specific to one tool. If these
// appear in the "flags" arg of a different tool, they are stripped.
var crossToolFlags = map[string][]string{
	"nuclei": {"-tags", "-severity", "-type", "-t ", "-c "},
	"nmap":   {"-oX", "-sV", "--top-ports", "-sC", "-sS", "-Pn"},
	"httpx":  {"-title", "-status-code", "-tech-detect", "-follow-redirects"},
	"ffuf":   {"-mc ", "-of ", "-w "},
}

// sanitizeFlags removes flags that look like they belong to a different tool.
// This defends against LLM "flag contamination" where nuclei-style flags like
// "-severity high,critical" get appended to nmap, httpx, or curl commands.
// Also removes flags that duplicate what the command template already provides.
func sanitizeFlags(toolName string, flags string) string {
	if flags == "" {
		return flags
	}
	original := flags

	// Phase 1: Remove cross-tool contamination.
	for ownerTool, patterns := range crossToolFlags {
		if ownerTool == toolName {
			continue // these flags belong to this tool
		}
		for _, pat := range patterns {
			flags = stripFlagAndValue(flags, pat)
		}
	}

	// Phase 2: Remove flags that duplicate the command template.
	// E.g., if template has "-u {target}" don't allow flags to re-add "-u <url>".
	// This catches the common LLM pattern of adding "-u http://..." to httpx flags.
	flags = stripFlagAndValue(flags, "-u ")
	flags = stripFlagAndValue(flags, "-d ")

	flags = strings.TrimSpace(flags)
	if flags != original {
		log.Printf("[runner] Sanitized flags for %s: %q → %q (removed cross-tool contamination)", toolName, original, flags)
	}
	return flags
}

// stripFlagAndValue removes a flag and its value from a flags string.
// Handles both "-flag value" and adjacent patterns.
func stripFlagAndValue(flags string, pat string) string {
	idx := strings.Index(flags, pat)
	for idx >= 0 {
		end := idx + len(pat)
		// Skip whitespace after the flag.
		for end < len(flags) && flags[end] == ' ' {
			end++
		}
		// Consume the value (non-space chars).
		for end < len(flags) && flags[end] != ' ' {
			end++
		}
		// Also consume any trailing spaces.
		for end < len(flags) && flags[end] == ' ' {
			end++
		}
		flags = flags[:idx] + flags[end:]
		idx = strings.Index(flags, pat)
	}
	return flags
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

	// Sanitize flags to remove cross-tool contamination (e.g. nuclei flags on nmap).
	if flags, ok := vars["flags"]; ok {
		vars["flags"] = sanitizeFlags(manifest.Name, flags)
	}

	// Resolve wordlist paths and auto-populate {wordlist_flag} when needed.
	r.resolveWordlists(manifest, vars)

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
	resolvedBinary := r.resolveBinary(binary)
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
			data = maybeDecompress(data)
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

// RunDirect executes a tool bypassing the rate limiter. Used by split-shard
// execution where the parent tool has already acquired the rate limit slot
// and shards manage their own concurrency via a local semaphore.
//
// This creates a temporary limiter-less runner to avoid race conditions
// when multiple shards call this concurrently.
func (r *Runner) RunDirect(ctx context.Context, manifest *ToolManifest, vars map[string]string) *RunResult {
	noLimit := &Runner{
		autoInstall:    r.autoInstall,
		envPassthrough: r.envPassthrough,
		limiter:        nil, // no rate limiting for shards
		wordlistCfg:    r.wordlistCfg,
	}
	return noLimit.Run(ctx, manifest, vars)
}

// RunWithStdinDirect is like RunWithStdin but bypasses the rate limiter.
// Used by split-shard execution.
func (r *Runner) RunWithStdinDirect(ctx context.Context, manifest *ToolManifest, vars map[string]string, stdin []byte) *RunResult {
	noLimit := &Runner{
		autoInstall:    r.autoInstall,
		envPassthrough: r.envPassthrough,
		limiter:        nil,
		wordlistCfg:    r.wordlistCfg,
	}
	return noLimit.RunWithStdin(ctx, manifest, vars, stdin)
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

	// Sanitize flags to remove cross-tool contamination (e.g. nuclei flags on nmap).
	if flags, ok := vars["flags"]; ok {
		vars["flags"] = sanitizeFlags(manifest.Name, flags)
	}

	// Resolve wordlist paths and auto-populate {wordlist_flag} when needed.
	r.resolveWordlists(manifest, vars)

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

	// Prefer GOPATH/bin for security tools over system shims (mirrors Run()).
	resolvedBinary := r.resolveBinary(binary)
	if resolvedBinary != "" {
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
			data = maybeDecompress(data)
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
// Uses direct exec (no shell) to prevent command injection from manifest strings.
func (r *Runner) install(ctx context.Context, installCmd string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	parts := shellSplit(installCmd)
	if len(parts) == 0 {
		return fmt.Errorf("empty install command")
	}

	cmd := exec.CommandContext(ctx, parts[0], parts[1:]...)
	cmd.Env = os.Environ() // install needs full env for package managers
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, string(output))
	}
	return nil
}

// maybeDecompress detects zlib or gzip compressed data and decompresses it.
// Returns the original data unchanged if it's not compressed.
// zlib: starts with 0x78 (0x9C, 0x01, 0x5E, 0xDA)
// gzip: starts with 0x1F 0x8B
func maybeDecompress(data []byte) []byte {
	if len(data) < 2 {
		return data
	}

	// Try zlib (deflate with zlib header): first byte 0x78.
	if data[0] == 0x78 && (data[1] == 0x9C || data[1] == 0x01 || data[1] == 0x5E || data[1] == 0xDA) {
		reader := flate.NewReader(bytes.NewReader(data[2:])) // skip 2-byte zlib header
		defer reader.Close()
		decompressed, err := io.ReadAll(reader)
		if err == nil && len(decompressed) > 0 {
			log.Printf("[runner] Decompressed zlib data: %d → %d bytes", len(data), len(decompressed))
			return decompressed
		}
		// Fallback: try with full zlib wrapper (some implementations include checksum).
		// Use compress/zlib if raw deflate didn't work.
	}

	// Try gzip: magic bytes 0x1F 0x8B.
	if data[0] == 0x1F && data[1] == 0x8B {
		reader, err := gzip.NewReader(bytes.NewReader(data))
		if err == nil {
			defer reader.Close()
			decompressed, err := io.ReadAll(reader)
			if err == nil && len(decompressed) > 0 {
				log.Printf("[runner] Decompressed gzip data: %d → %d bytes", len(data), len(decompressed))
				return decompressed
			}
		}
	}

	return data
}

// ── Template expansion ─────────────────────────────────────────────────────

// templateVar matches {name} or {name:default}.
var templateVar = regexp.MustCompile(`\{(\w+)(?::([^}]*))?\}`)

// expandTemplate replaces {var} and {var:default} placeholders in the command
// template with values from vars. If a var is not in the map and has a default,
// the default is used. If neither, the placeholder is removed.
//
// Every substituted value is sanitized through sanitizeVarValue as a
// defense-in-depth measure. This ensures that values injected after the
// early validation loop (e.g. quick-preset fallback, output_file) cannot
// introduce shell metacharacters. Unsafe values are replaced with empty string
// and logged.
func expandTemplate(tmpl string, vars map[string]string) string {
	return templateVar.ReplaceAllStringFunc(tmpl, func(match string) string {
		parts := templateVar.FindStringSubmatch(match)
		if parts == nil {
			return match
		}
		name := parts[1]
		defaultVal := parts[2]

		if val, ok := vars[name]; ok {
			if safe, err := sanitizeVarValue(val); err != nil {
				log.Printf("[runner] expandTemplate: dropping unsafe value for {%s}: %v", name, err)
				return ""
			} else {
				return safe
			}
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

// resolveBinary looks up a binary name in the safe env PATH (which prepends
// GOPATH/bin). Returns the full path if found, or empty string if not.
// This ensures Go-installed security tools take priority over system shims.
func (r *Runner) resolveBinary(binary string) string {
	safeEnv := r.buildSafeEnv()
	for _, kv := range safeEnv {
		if strings.HasPrefix(kv, "PATH=") {
			pathVal := kv[5:]
			for _, dir := range strings.Split(pathVal, string(os.PathListSeparator)) {
				candidate := filepath.Join(dir, binary)
				if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
					return candidate
				}
			}
			break
		}
	}
	return ""
}
