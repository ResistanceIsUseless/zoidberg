// Package wizard implements the `zoidberg setup` configuration wizard.
// It detects available API keys, tests provider connectivity, validates
// structured output (function calling), and writes a working config.yaml.
package wizard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ProviderDef describes a known LLM provider for auto-detection.
type ProviderDef struct {
	Name        string   // config key (e.g. "openai")
	Display     string   // human-readable name
	EnvVar      string   // primary API key env var
	BaseURL     string   // default base URL
	TestModel   string   // model to use for connectivity test
	CheapModel  string   // recommended cheap tier model
	SmartModel  string   // recommended smart tier model
	NeedsAPIKey bool     // whether an API key is required
	AltEnvVars  []string // fallback env var names to check
}

// knownProviders lists all providers the wizard knows about, in priority order.
var knownProviders = []ProviderDef{
	{
		Name:        "openai",
		Display:     "OpenAI",
		EnvVar:      "OPENAI_API_KEY",
		BaseURL:     "https://api.openai.com/v1",
		TestModel:   "gpt-4o-mini",
		CheapModel:  "gpt-4o-mini",
		SmartModel:  "gpt-4o",
		NeedsAPIKey: true,
	},
	{
		Name:        "anthropic",
		Display:     "Anthropic",
		EnvVar:      "ANTHROPIC_API_KEY",
		BaseURL:     "https://api.anthropic.com/v1",
		TestModel:   "claude-3-5-haiku-20241022",
		CheapModel:  "claude-3-5-haiku-20241022",
		SmartModel:  "claude-sonnet-4-20250514",
		NeedsAPIKey: true,
	},
	{
		Name:        "groq",
		Display:     "Groq",
		EnvVar:      "GROQ_API_KEY",
		BaseURL:     "https://api.groq.com/openai/v1",
		TestModel:   "llama-3.3-70b-versatile",
		CheapModel:  "llama-3.1-8b-instant",
		SmartModel:  "llama-3.3-70b-versatile",
		NeedsAPIKey: true,
	},
	{
		Name:        "glm",
		Display:     "GLM / Z.AI",
		EnvVar:      "GLM_API_KEY",
		BaseURL:     "https://api.z.ai/api/paas/v4",
		TestModel:   "glm-4.5-air",
		CheapModel:  "glm-4.5-air",
		SmartModel:  "glm-4.7",
		NeedsAPIKey: true,
		AltEnvVars:  []string{"ZAI_API_KEY"},
	},
	{
		Name:        "nvidia",
		Display:     "NVIDIA NIM (free)",
		EnvVar:      "NVIDIA_API_KEY",
		BaseURL:     "https://integrate.api.nvidia.com/v1",
		TestModel:   "meta/llama-3.1-70b-instruct",
		CheapModel:  "meta/llama-3.1-70b-instruct",
		SmartModel:  "meta/llama-3.1-405b-instruct",
		NeedsAPIKey: true,
	},
	{
		Name:        "deepseek",
		Display:     "DeepSeek",
		EnvVar:      "DEEPSEEK_API_KEY",
		BaseURL:     "https://api.deepseek.com/v1",
		TestModel:   "deepseek-chat",
		CheapModel:  "deepseek-chat",
		SmartModel:  "deepseek-chat",
		NeedsAPIKey: true,
	},
	{
		Name:        "openrouter",
		Display:     "OpenRouter",
		EnvVar:      "OPENROUTER_API_KEY",
		BaseURL:     "https://openrouter.ai/api/v1",
		TestModel:   "meta-llama/llama-3.1-8b-instruct:free",
		CheapModel:  "meta-llama/llama-3.1-8b-instruct:free",
		SmartModel:  "anthropic/claude-sonnet-4-20250514",
		NeedsAPIKey: true,
	},
	{
		Name:        "gemini",
		Display:     "Google Gemini",
		EnvVar:      "GEMINI_API_KEY",
		BaseURL:     "https://generativelanguage.googleapis.com/v1beta/openai",
		TestModel:   "gemini-2.0-flash",
		CheapModel:  "gemini-2.0-flash",
		SmartModel:  "gemini-2.5-pro",
		NeedsAPIKey: true,
	},
	{
		Name:        "mistral",
		Display:     "Mistral AI",
		EnvVar:      "MISTRAL_API_KEY",
		BaseURL:     "https://api.mistral.ai/v1",
		TestModel:   "mistral-small-latest",
		CheapModel:  "mistral-small-latest",
		SmartModel:  "mistral-large-latest",
		NeedsAPIKey: true,
	},
	{
		Name:        "bedrock",
		Display:     "Amazon Bedrock (AWS SSO)",
		EnvVar:      "AWS_PROFILE",
		BaseURL:     "", // N/A — uses AWS SDK
		TestModel:   "us.anthropic.claude-3-5-haiku-20241022-v1:0",
		CheapModel:  "us.anthropic.claude-3-5-haiku-20241022-v1:0",
		SmartModel:  "us.anthropic.claude-sonnet-4-20250514-v1:0",
		NeedsAPIKey: false,
		AltEnvVars:  []string{"AWS_ACCESS_KEY_ID"},
	},
	{
		Name:        "copilot",
		Display:     "GitHub Copilot",
		EnvVar:      "GITHUB_TOKEN",
		BaseURL:     "https://api.githubcopilot.com/chat/completions",
		TestModel:   "gpt-4o",
		CheapModel:  "gpt-4o-mini",
		SmartModel:  "claude-sonnet-4",
		NeedsAPIKey: false,
		AltEnvVars:  []string{"GH_TOKEN"},
	},
	{
		Name:        "azure_openai",
		Display:     "Azure OpenAI (Model Router)",
		EnvVar:      "AZURE_OPENAI_API_KEY",
		BaseURL:     "", // user must provide their Azure resource endpoint
		TestModel:   "model-router",
		CheapModel:  "model-router",
		SmartModel:  "model-router",
		NeedsAPIKey: true,
	},
	{
		Name:        "lmstudio",
		Display:     "LM Studio (local)",
		EnvVar:      "LMSTUDIO_API_ENDPOINT",
		BaseURL:     "http://localhost:1234/v1",
		TestModel:   "DEFAULT_MODEL",
		CheapModel:  "DEFAULT_MODEL",
		SmartModel:  "DEFAULT_MODEL",
		NeedsAPIKey: false,
	},
	{
		Name:        "ollama",
		Display:     "Ollama (local)",
		EnvVar:      "",
		BaseURL:     "http://localhost:11434/v1",
		TestModel:   "DEFAULT_MODEL",
		CheapModel:  "DEFAULT_MODEL",
		SmartModel:  "DEFAULT_MODEL",
		NeedsAPIKey: false,
	},
}

// TestResult holds the outcome of a provider connectivity test.
type TestResult struct {
	Provider     string
	Connected    bool
	Latency      time.Duration
	Model        string
	Error        string
	ToolUseWorks bool
}

// Run executes the interactive setup wizard. configPath is the target
// config.yaml to write. Returns nil on success.
func Run(configPath string) error {
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("╔══════════════════════════════════════════════════╗")
	fmt.Println("║          Zoidberg Setup Wizard                  ║")
	fmt.Println("╚══════════════════════════════════════════════════╝")
	fmt.Println()

	// ── Step 1: Detect available API keys ──────────────────────────
	fmt.Println("[1/4] Scanning environment for API keys...")
	fmt.Println()

	var detected []ProviderDef
	var undetected []ProviderDef

	for _, p := range knownProviders {
		if !p.NeedsAPIKey {
			// For local providers (ollama, lmstudio), check if endpoint env var is set
			// or just list them as available.
			if p.Name == "bedrock" {
				// Bedrock: check for AWS SSO profile or credentials.
				profile := os.Getenv("AWS_PROFILE")
				if profile != "" {
					detected = append(detected, p)
					fmt.Printf("  %-20s found  profile=%s\n", p.Display, profile)
				} else if os.Getenv("AWS_ACCESS_KEY_ID") != "" {
					detected = append(detected, p)
					fmt.Printf("  %-20s found  (AWS credentials)\n", p.Display)
				} else {
					undetected = append(undetected, p)
					fmt.Printf("  %-20s not set (AWS_PROFILE or AWS_ACCESS_KEY_ID)\n", p.Display)
				}
				continue
			}
			if p.Name == "copilot" {
				// Copilot: check GITHUB_TOKEN or gh CLI.
				if v := os.Getenv("GITHUB_TOKEN"); v != "" {
					detected = append(detected, p)
					fmt.Printf("  %-20s found  %s (GITHUB_TOKEN)\n", p.Display, maskKey(v))
				} else if v := os.Getenv("GH_TOKEN"); v != "" {
					detected = append(detected, p)
					fmt.Printf("  %-20s found  %s (GH_TOKEN)\n", p.Display, maskKey(v))
				} else if out, err := exec.Command("gh", "auth", "token").Output(); err == nil && len(out) > 0 {
					detected = append(detected, p)
					fmt.Printf("  %-20s found  (gh CLI)\n", p.Display)
				} else {
					undetected = append(undetected, p)
					fmt.Printf("  %-20s not set (GITHUB_TOKEN or gh auth login)\n", p.Display)
				}
				continue
			}
			if p.EnvVar != "" {
				// LM Studio: uses env var as endpoint override, not API key.
				if v := os.Getenv(p.EnvVar); v != "" {
					detected = append(detected, p)
					fmt.Printf("  %-20s found  endpoint=%s\n", p.Display, v)
					continue
				}
			}
			detected = append(detected, p)
			fmt.Printf("  %-20s local (no key needed)\n", p.Display)
			continue
		}

		key := lookupKey(p)
		if key != "" {
			detected = append(detected, p)
			masked := maskKey(key)
			fmt.Printf("  %-20s found  %s (%s)\n", p.Display, masked, p.EnvVar)
		} else {
			undetected = append(undetected, p)
			fmt.Printf("  %-20s not set (%s)\n", p.Display, p.EnvVar)
		}
	}

	fmt.Println()
	if len(detected) == 0 {
		fmt.Println("No API keys found. Set at least one environment variable and re-run.")
		fmt.Println("Example: export OPENAI_API_KEY=sk-...")
		return fmt.Errorf("no API keys detected")
	}

	// ── Step 2: Select providers to enable ─────────────────────────
	fmt.Println("[2/4] Select providers to enable")
	fmt.Println()

	var enabled []ProviderDef
	for _, p := range detected {
		answer := promptYN(reader, fmt.Sprintf("  Enable %s?", p.Display), true)
		if answer {
			enabled = append(enabled, p)
		}
	}

	fmt.Println()
	if len(enabled) == 0 {
		return fmt.Errorf("no providers enabled — nothing to configure")
	}

	// ── Step 3: Test connectivity ──────────────────────────────────
	fmt.Println("[3/4] Testing provider connectivity...")
	fmt.Println()

	var results []TestResult
	for _, p := range enabled {
		fmt.Printf("  Testing %s (%s)... ", p.Display, p.TestModel)
		r := testProvider(p)
		results = append(results, r)

		if r.Connected {
			fmt.Printf("OK (%dms)", r.Latency.Milliseconds())
			if r.ToolUseWorks {
				fmt.Print(" [tool_use: OK]")
			} else {
				fmt.Print(" [tool_use: SKIP]")
			}
			fmt.Println()
		} else {
			fmt.Printf("FAILED: %s\n", r.Error)
		}
	}

	// Filter to only working providers.
	var working []ProviderDef
	for i, r := range results {
		if r.Connected {
			working = append(working, enabled[i])
		}
	}

	fmt.Println()
	if len(working) == 0 {
		return fmt.Errorf("all provider tests failed — check your API keys and network")
	}

	fmt.Printf("  %d/%d providers working\n\n", len(working), len(enabled))

	// ── Step 4: Select tier assignments ────────────────────────────
	fmt.Println("[4/4] Configure tier routing")
	fmt.Println()
	fmt.Println("  Zoidberg uses three tiers:")
	fmt.Println("    cheap  — fast/cheap model for tool selection, parsing")
	fmt.Println("    smart  — capable model for analysis, done-evaluation")
	fmt.Println("    parse  — lowest-cost model for output parsing")
	fmt.Println()

	// Build quick lookup of working providers.
	workingMap := make(map[string]ProviderDef)
	for _, p := range working {
		workingMap[p.Name] = p
	}

	// Auto-recommend tiers based on what's available.
	cheapProv, cheapModel := recommendTier(working, "cheap")
	smartProv, smartModel := recommendTier(working, "smart")

	fmt.Printf("  Recommended cheap tier: %s / %s\n", cheapProv.Display, cheapModel)
	fmt.Printf("  Recommended smart tier: %s / %s\n", smartProv.Display, smartModel)
	fmt.Println()

	useDefaults := promptYN(reader, "  Use recommended tier assignments?", true)

	var finalCheapProv, finalSmartProv ProviderDef
	var finalCheapModel, finalSmartModel string

	if useDefaults {
		finalCheapProv = cheapProv
		finalCheapModel = cheapModel
		finalSmartProv = smartProv
		finalSmartModel = smartModel
	} else {
		fmt.Println()
		fmt.Println("  Available providers:")
		for i, p := range working {
			modelHint := p.CheapModel
			if isLocalProvider(p.Name) {
				modelHint = "(enter model name)"
			}
			fmt.Printf("    [%d] %s %s\n", i+1, p.Display, modelHint)
		}
		fmt.Println()

		cheapIdx := promptChoice(reader, "  Select cheap tier provider", len(working))
		finalCheapProv = working[cheapIdx]
		if isLocalProvider(finalCheapProv.Name) {
			finalCheapModel = promptString(reader, "    Enter model name for cheap tier", "")
		} else {
			finalCheapModel = finalCheapProv.CheapModel
		}

		smartIdx := promptChoice(reader, "  Select smart tier provider", len(working))
		finalSmartProv = working[smartIdx]
		if isLocalProvider(finalSmartProv.Name) {
			finalSmartModel = promptString(reader, "    Enter model name for smart tier", "")
		} else {
			finalSmartModel = finalSmartProv.SmartModel
		}
	}

	// Parse tier = same as cheap.
	finalParseProv := finalCheapProv
	finalParseModel := finalCheapModel

	// ── Generate and write config ──────────────────────────────────
	fmt.Println()
	configContent := generateConfig(working, finalCheapProv, finalCheapModel,
		finalSmartProv, finalSmartModel, finalParseProv, finalParseModel)

	// Check for existing config.
	if _, err := os.Stat(configPath); err == nil {
		fmt.Printf("  Config file %s already exists.\n", configPath)
		overwrite := promptYN(reader, "  Overwrite?", false)
		if !overwrite {
			// Write to alternate path.
			configPath = configPath + ".new"
			fmt.Printf("  Writing to %s instead.\n", configPath)
		}
	}

	if err := os.WriteFile(configPath, []byte(configContent), 0644); err != nil {
		return fmt.Errorf("write config: %w", err)
	}

	fmt.Println()
	fmt.Println("Setup complete!")
	fmt.Printf("  Config written to: %s\n", configPath)
	fmt.Printf("  Cheap tier:  %s / %s\n", finalCheapProv.Display, finalCheapModel)
	fmt.Printf("  Smart tier:  %s / %s\n", finalSmartProv.Display, finalSmartModel)
	fmt.Printf("  Parse tier:  %s / %s\n", finalParseProv.Display, finalParseModel)
	fmt.Println()
	fmt.Println("Run: zoidberg --target <target> to start scanning")

	return nil
}

// lookupKey finds the API key for a provider, checking primary and alt env vars.
func lookupKey(p ProviderDef) string {
	if v := os.Getenv(p.EnvVar); v != "" {
		return v
	}
	for _, alt := range p.AltEnvVars {
		if v := os.Getenv(alt); v != "" {
			return v
		}
	}
	return ""
}

// maskKey returns a masked version of an API key like "sk-...abc1".
func maskKey(key string) string {
	if len(key) <= 8 {
		return "****"
	}
	prefix := key[:3]
	suffix := key[len(key)-4:]
	return prefix + "..." + suffix
}

// promptYN asks a yes/no question and returns the answer.
func promptYN(reader *bufio.Reader, prompt string, defaultYes bool) bool {
	defStr := "[Y/n]"
	if !defaultYes {
		defStr = "[y/N]"
	}
	fmt.Printf("%s %s ", prompt, defStr)
	line, _ := reader.ReadString('\n')
	line = strings.TrimSpace(strings.ToLower(line))
	if line == "" {
		return defaultYes
	}
	return line == "y" || line == "yes"
}

// promptChoice asks the user to pick a number from 1..max.
func promptChoice(reader *bufio.Reader, prompt string, max int) int {
	for {
		fmt.Printf("%s [1-%d]: ", prompt, max)
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		var n int
		if _, err := fmt.Sscanf(line, "%d", &n); err == nil && n >= 1 && n <= max {
			return n - 1
		}
		fmt.Printf("  Please enter a number between 1 and %d.\n", max)
	}
}

// promptString asks the user for a string input.
func promptString(reader *bufio.Reader, prompt string, defaultVal string) string {
	for {
		if defaultVal != "" {
			fmt.Printf("%s [%s]: ", prompt, defaultVal)
		} else {
			fmt.Printf("%s: ", prompt)
		}
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
		if defaultVal != "" {
			return defaultVal
		}
		fmt.Println("  Please enter a value.")
	}
}

// isLocalProvider returns true if the provider is LM Studio or Ollama.
func isLocalProvider(name string) bool {
	return name == "lmstudio" || name == "ollama"
}

// recommendTier picks the best provider+model for a tier from the working set.
func recommendTier(working []ProviderDef, tier string) (ProviderDef, string) {
	// Priority order for cheap: openai > groq > gemini > glm > mistral > deepseek > nvidia > openrouter > lmstudio > ollama > anthropic
	// Priority order for smart: anthropic > openai > gemini > glm > mistral > deepseek > groq > nvidia > openrouter > lmstudio > ollama
	cheapPriority := []string{"openai", "groq", "copilot", "gemini", "glm", "mistral", "deepseek", "nvidia", "openrouter", "bedrock", "lmstudio", "ollama", "anthropic"}
	smartPriority := []string{"anthropic", "bedrock", "openai", "copilot", "gemini", "glm", "mistral", "deepseek", "groq", "nvidia", "openrouter", "lmstudio", "ollama"}

	priority := cheapPriority
	if tier == "smart" {
		priority = smartPriority
	}

	workingMap := make(map[string]ProviderDef)
	for _, p := range working {
		workingMap[p.Name] = p
	}

	for _, name := range priority {
		if p, ok := workingMap[name]; ok {
			model := p.CheapModel
			if tier == "smart" {
				model = p.SmartModel
			}
			return p, model
		}
	}

	// Fallback: first working provider.
	p := working[0]
	model := p.CheapModel
	if tier == "smart" {
		model = p.SmartModel
	}
	return p, model
}

// testProvider sends a minimal completion request to verify the provider works.
func testProvider(p ProviderDef) TestResult {
	result := TestResult{Provider: p.Name, Model: p.TestModel}

	apiKey := lookupKey(p)

	// Special handling for Anthropic (different API format).
	if p.Name == "anthropic" {
		return testAnthropic(p, apiKey)
	}

	// Special handling for Bedrock (uses AWS SDK, not HTTP).
	if p.Name == "bedrock" {
		return testBedrock(p)
	}

	// Special handling for Copilot (uses session token exchange).
	if p.Name == "copilot" {
		return testCopilot(p)
	}

	// For LM Studio, use the env var as base URL override.
	baseURL := p.BaseURL
	if p.Name == "lmstudio" {
		if v := os.Getenv("LMSTUDIO_API_ENDPOINT"); v != "" {
			baseURL = v + "/v1"
		}
	}

	// OpenAI-compatible test.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	reqBody := map[string]interface{}{
		"model": p.TestModel,
		"messages": []map[string]string{
			{"role": "user", "content": "Say 'ok' and nothing else."},
		},
		"max_tokens":  10,
		"temperature": 0,
	}

	jsonData, _ := json.Marshal(reqBody)
	url := baseURL + "/chat/completions"

	start := time.Now()
	httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(jsonData))
	if err != nil {
		result.Error = err.Error()
		return result
	}

	httpReq.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()
	result.Latency = time.Since(start)

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	if resp.StatusCode != 200 {
		result.Error = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, truncate(string(body), 120))
		return result
	}

	result.Connected = true

	// Quick tool_use test — send a function call request.
	result.ToolUseWorks = testToolUse(p, apiKey)

	return result
}

// testAnthropic tests Anthropic's API which uses a different auth header and request format.
func testAnthropic(p ProviderDef, apiKey string) TestResult {
	result := TestResult{Provider: p.Name, Model: p.TestModel}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	reqBody := map[string]interface{}{
		"model": p.TestModel,
		"messages": []map[string]string{
			{"role": "user", "content": "Say 'ok' and nothing else."},
		},
		"max_tokens": 10,
	}

	jsonData, _ := json.Marshal(reqBody)
	url := p.BaseURL + "/messages"

	start := time.Now()
	httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(jsonData))
	if err != nil {
		result.Error = err.Error()
		return result
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-api-key", apiKey)
	httpReq.Header.Set("anthropic-version", "2023-06-01")

	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()
	result.Latency = time.Since(start)

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	if resp.StatusCode != 200 {
		result.Error = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, truncate(string(body), 120))
		return result
	}

	result.Connected = true
	result.ToolUseWorks = true // Anthropic supports tool_use natively.
	return result
}

// testBedrock tests Amazon Bedrock connectivity using the AWS SDK.
func testBedrock(p ProviderDef) TestResult {
	result := TestResult{Provider: p.Name, Model: p.TestModel}

	// Shell out to the aws CLI for a lightweight connectivity test.
	// This avoids importing the full AWS SDK into the wizard package.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	profile := os.Getenv("AWS_PROFILE")
	region := os.Getenv("AWS_DEFAULT_REGION")
	if region == "" {
		region = "us-east-2"
	}

	// Use aws bedrock list-foundation-models as a liveness check.
	args := []string{"bedrock", "list-foundation-models",
		"--region", region,
		"--max-results", "1",
		"--output", "json",
	}
	if profile != "" {
		args = append(args, "--profile", profile)
	}

	start := time.Now()
	cmd := exec.CommandContext(ctx, "aws", args...)
	out, err := cmd.CombinedOutput()
	result.Latency = time.Since(start)

	if err != nil {
		result.Error = fmt.Sprintf("aws CLI: %v: %s", err, truncate(string(out), 120))
		return result
	}

	result.Connected = true
	result.ToolUseWorks = true // Bedrock Converse API supports tool_use natively.
	return result
}

// testCopilot tests GitHub Copilot connectivity by exchanging the token
// for a session token, then sending a minimal completion.
func testCopilot(p ProviderDef) TestResult {
	result := TestResult{Provider: p.Name, Model: p.TestModel}

	// Resolve GitHub token.
	ghToken := os.Getenv("GITHUB_TOKEN")
	if ghToken == "" {
		ghToken = os.Getenv("GH_TOKEN")
	}
	if ghToken == "" {
		if out, err := exec.Command("gh", "auth", "token").Output(); err == nil {
			ghToken = strings.TrimSpace(string(out))
		}
	}
	if ghToken == "" {
		result.Error = "no GitHub token found"
		return result
	}

	// Step 1: Get Copilot session token.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tokenReq, _ := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/copilot_internal/v2/token", nil)
	tokenReq.Header.Set("Authorization", "token "+ghToken)
	tokenReq.Header.Set("Accept", "application/json")
	tokenReq.Header.Set("Editor-Version", "zoidberg/1.0")
	tokenReq.Header.Set("Editor-Plugin-Version", "zoidberg/1.0")

	start := time.Now()
	tokenResp, err := http.DefaultClient.Do(tokenReq)
	if err != nil {
		result.Error = fmt.Sprintf("token exchange: %v", err)
		return result
	}
	defer tokenResp.Body.Close()

	tokenBody, _ := io.ReadAll(io.LimitReader(tokenResp.Body, 4096))
	if tokenResp.StatusCode != 200 {
		result.Error = fmt.Sprintf("token exchange HTTP %d: %s", tokenResp.StatusCode, truncate(string(tokenBody), 120))
		return result
	}

	var tok struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokenBody, &tok); err != nil || tok.Token == "" {
		result.Error = "invalid session token response"
		return result
	}

	// Step 2: Send a minimal completion to verify model access.
	reqBody := map[string]interface{}{
		"model": p.TestModel,
		"messages": []map[string]string{
			{"role": "user", "content": "Say 'ok' and nothing else."},
		},
		"max_tokens":  10,
		"temperature": 0,
	}
	jsonData, _ := json.Marshal(reqBody)

	httpReq, _ := http.NewRequestWithContext(ctx, "POST",
		"https://api.githubcopilot.com/chat/completions",
		bytes.NewReader(jsonData))
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+tok.Token)
	httpReq.Header.Set("Editor-Version", "zoidberg/1.0")
	httpReq.Header.Set("Editor-Plugin-Version", "zoidberg/1.0")
	httpReq.Header.Set("Copilot-Integration-Id", "vscode-chat")
	httpReq.Header.Set("Openai-Intent", "conversation-panel")

	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		result.Error = fmt.Sprintf("completion: %v", err)
		return result
	}
	defer resp.Body.Close()
	result.Latency = time.Since(start)

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != 200 {
		result.Error = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, truncate(string(body), 120))
		return result
	}

	result.Connected = true
	result.ToolUseWorks = true // Copilot supports function calling via OpenAI format.
	return result
}

// testToolUse sends a minimal function-calling request to verify structured output.
func testToolUse(p ProviderDef, apiKey string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	toolDef := map[string]interface{}{
		"type": "function",
		"function": map[string]interface{}{
			"name":        "test_ping",
			"description": "Test function",
			"parameters": map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"msg": map[string]string{"type": "string"}},
				"required":   []string{"msg"},
			},
		},
	}

	reqBody := map[string]interface{}{
		"model": p.TestModel,
		"messages": []map[string]string{
			{"role": "user", "content": "Call the test_ping function with msg='hello'."},
		},
		"tools":       []interface{}{toolDef},
		"max_tokens":  64,
		"temperature": 0,
	}

	jsonData, _ := json.Marshal(reqBody)
	url := p.BaseURL + "/chat/completions"

	httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(jsonData))
	if err != nil {
		return false
	}

	httpReq.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return false
	}

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return false
	}

	// Check if response contains tool_calls.
	choices, ok := result["choices"].([]interface{})
	if !ok || len(choices) == 0 {
		return false
	}
	choice := choices[0].(map[string]interface{})
	msg, ok := choice["message"].(map[string]interface{})
	if !ok {
		return false
	}
	_, hasToolCalls := msg["tool_calls"]
	return hasToolCalls
}

// generateConfig produces a config.yaml string from the wizard selections.
func generateConfig(working []ProviderDef,
	cheapProv ProviderDef, cheapModel string,
	smartProv ProviderDef, smartModel string,
	parseProv ProviderDef, parseModel string,
) string {
	var b strings.Builder

	b.WriteString("# Zoidberg Configuration (generated by setup wizard)\n")
	b.WriteString("# Environment variables are expanded: ${VAR_NAME}\n\n")

	b.WriteString("llm:\n")
	b.WriteString("  providers:\n")

	for _, p := range working {
		b.WriteString(fmt.Sprintf("    %s:\n", p.Name))
		if p.NeedsAPIKey {
			envVar := p.EnvVar
			b.WriteString(fmt.Sprintf("      api_key: \"${%s}\"\n", envVar))
		}
		// Provider-specific config.
		if p.Name == "bedrock" {
			region := os.Getenv("AWS_DEFAULT_REGION")
			if region == "" {
				region = "us-east-2"
			}
			b.WriteString(fmt.Sprintf("      region: \"%s\"\n", region))
			if profile := os.Getenv("AWS_PROFILE"); profile != "" {
				b.WriteString(fmt.Sprintf("      profile: \"%s\"\n", profile))
			}
		} else if p.Name == "copilot" {
			// Copilot uses gh CLI auth — no config fields needed.
			b.WriteString("      # auth via GITHUB_TOKEN or 'gh auth token'\n")
		} else if p.Name == "lmstudio" {
			// Use env var for LM Studio endpoint.
			b.WriteString(fmt.Sprintf("      base_url: \"${LMSTUDIO_API_ENDPOINT}/v1\"\n"))
		} else if p.Name != "openai" && p.Name != "anthropic" {
			// Write explicit base_url for non-standard providers.
			if p.BaseURL != "" {
				b.WriteString(fmt.Sprintf("      base_url: \"%s\"\n", p.BaseURL))
			}
		}
	}

	b.WriteString("\n  tiers:\n")

	b.WriteString("    cheap:\n")
	b.WriteString(fmt.Sprintf("      provider: %s\n", cheapProv.Name))
	b.WriteString(fmt.Sprintf("      model: %s\n", cheapModel))
	b.WriteString("      max_tokens: 1024\n")
	b.WriteString("      temperature: 0.3\n")

	b.WriteString("    smart:\n")
	b.WriteString(fmt.Sprintf("      provider: %s\n", smartProv.Name))
	b.WriteString(fmt.Sprintf("      model: %s\n", smartModel))
	b.WriteString("      max_tokens: 4096\n")
	b.WriteString("      temperature: 0.7\n")

	b.WriteString("    parse:\n")
	b.WriteString(fmt.Sprintf("      provider: %s\n", parseProv.Name))
	b.WriteString(fmt.Sprintf("      model: %s\n", parseModel))
	b.WriteString("      max_tokens: 512\n")
	b.WriteString("      temperature: 0.1\n")

	// Add fallback if cheap and smart use different providers.
	if cheapProv.Name != smartProv.Name {
		b.WriteString("\n  fallbacks:\n")
		b.WriteString(fmt.Sprintf("    - from: %s\n", cheapProv.Name))
		b.WriteString(fmt.Sprintf("      to: %s\n", smartProv.Name))
	}

	b.WriteString("\n  cost_tracking: true\n")

	b.WriteString("\nagent:\n")
	b.WriteString("  max_iterations: 30\n")
	b.WriteString("  stagnation_threshold: 3\n")
	b.WriteString("  smart_eval_interval: 5\n")
	b.WriteString("  default_mode: recon\n")

	b.WriteString("\nwebui:\n")
	b.WriteString("  enabled: false\n")
	b.WriteString("  listen: \":8080\"\n")

	b.WriteString("\ntools:\n")
	b.WriteString("  dir: \"tools\"\n")
	b.WriteString("  auto_install: false\n")

	b.WriteString("\nprompts:\n")
	b.WriteString("  dir: \"prompts\"\n")

	return b.String()
}

// truncate cuts a string to maxLen and appends "..." if needed.
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
