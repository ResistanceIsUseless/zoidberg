package config

import (
	"os"
	"path/filepath"
	"testing"
)

// helper writes a YAML string to a temp file and returns its path.
func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return path
}

// --- expandEnvVars ---

func TestExpandEnvVars_Resolves(t *testing.T) {
	t.Setenv("ZOIDBERG_TEST_KEY", "secret123")
	got := expandEnvVars("api_key: ${ZOIDBERG_TEST_KEY}")
	want := "api_key: secret123"
	if got != want {
		t.Errorf("expandEnvVars = %q, want %q", got, want)
	}
}

func TestExpandEnvVars_LeavesUnresolved(t *testing.T) {
	os.Unsetenv("ZOIDBERG_NONEXISTENT")
	got := expandEnvVars("api_key: ${ZOIDBERG_NONEXISTENT}")
	want := "api_key: ${ZOIDBERG_NONEXISTENT}"
	if got != want {
		t.Errorf("expandEnvVars = %q, want %q", got, want)
	}
}

func TestExpandEnvVars_MultipleVars(t *testing.T) {
	t.Setenv("ZOIDBERG_A", "alpha")
	t.Setenv("ZOIDBERG_B", "bravo")
	got := expandEnvVars("${ZOIDBERG_A}:${ZOIDBERG_B}")
	want := "alpha:bravo"
	if got != want {
		t.Errorf("expandEnvVars = %q, want %q", got, want)
	}
}

func TestExpandEnvVars_NoVars(t *testing.T) {
	got := expandEnvVars("plain string")
	want := "plain string"
	if got != want {
		t.Errorf("expandEnvVars = %q, want %q", got, want)
	}
}

// --- validate ---

func TestValidate_NoProviders(t *testing.T) {
	cfg := Config{}
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error for empty providers")
	}
	if got := err.Error(); got != "llm.providers: at least one provider required" {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_TierReferencesUnknownProvider(t *testing.T) {
	cfg := Config{
		LLM: LLMConfig{
			Providers: map[string]ProviderConfig{
				"openai": {APIKey: "sk-test", BaseURL: "https://api.openai.com/v1"},
			},
			Tiers: map[string]TierConfig{
				"cheap": {Provider: "anthropic", Model: "claude"},
			},
		},
	}
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error for unknown provider in tier")
	}
}

func TestValidate_TierMissingModel(t *testing.T) {
	cfg := Config{
		LLM: LLMConfig{
			Providers: map[string]ProviderConfig{
				"openai": {APIKey: "sk-test"},
			},
			Tiers: map[string]TierConfig{
				"cheap": {Provider: "openai", Model: ""},
			},
		},
	}
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error for missing model in tier")
	}
}

func TestValidate_FallbackUnknownProvider(t *testing.T) {
	cfg := Config{
		LLM: LLMConfig{
			Providers: map[string]ProviderConfig{
				"openai": {APIKey: "sk-test"},
			},
			Fallbacks: []FallbackConfig{{From: "openai", To: "ghost"}},
		},
	}
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error for unknown fallback provider")
	}
}

func TestValidate_UnresolvedEnvVar(t *testing.T) {
	// Provider with unresolved env var that IS referenced by a tier → hard error.
	cfg := Config{
		LLM: LLMConfig{
			Providers: map[string]ProviderConfig{
				"openai": {APIKey: "${UNSET_VAR}", BaseURL: "https://api.openai.com/v1"},
			},
			Tiers: map[string]TierConfig{
				"cheap": {Provider: "openai", Model: "gpt-4o-mini"},
			},
		},
	}
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error for unresolved env var in API key")
	}
}

func TestValidate_UnresolvedEnvVar_OptionalProvider(t *testing.T) {
	// Provider with unresolved env var that is NOT referenced by a tier → warn + remove (no error).
	cfg := Config{
		LLM: LLMConfig{
			Providers: map[string]ProviderConfig{
				"openai":   {APIKey: "sk-real-key", BaseURL: "https://api.openai.com/v1"},
				"fallback": {APIKey: "${MISSING_KEY}", BaseURL: "https://fallback.example.com"},
			},
			Tiers: map[string]TierConfig{
				"cheap": {Provider: "openai", Model: "gpt-4o-mini"},
			},
		},
	}
	err := cfg.validate()
	if err != nil {
		t.Fatalf("unexpected error for optional provider with unresolved env var: %v", err)
	}
	if _, ok := cfg.LLM.Providers["fallback"]; ok {
		t.Fatal("expected optional provider with unresolved key to be removed")
	}
}

func TestValidate_InvalidMode(t *testing.T) {
	cfg := Config{
		LLM: LLMConfig{
			Providers: map[string]ProviderConfig{
				"openai": {APIKey: "sk-test"},
			},
		},
		Agent: AgentConfig{DefaultMode: "yolo"},
	}
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error for invalid mode")
	}
}

func TestValidate_ValidModes(t *testing.T) {
	for _, mode := range []string{"bounty", "ctf", "pentest", "recon", "code_review"} {
		cfg := Config{
			LLM: LLMConfig{
				Providers: map[string]ProviderConfig{
					"openai": {APIKey: "sk-test"},
				},
			},
			Agent: AgentConfig{DefaultMode: mode},
		}
		if err := cfg.validate(); err != nil {
			t.Errorf("mode %q should be valid, got error: %v", mode, err)
		}
	}
}

func TestValidate_OK(t *testing.T) {
	cfg := Config{
		LLM: LLMConfig{
			Providers: map[string]ProviderConfig{
				"openai": {APIKey: "sk-test"},
			},
			Tiers: map[string]TierConfig{
				"cheap": {Provider: "openai", Model: "gpt-4o-mini"},
			},
		},
	}
	if err := cfg.validate(); err != nil {
		t.Errorf("expected no error, got: %v", err)
	}
}

// --- applyDefaults ---

func TestApplyDefaults(t *testing.T) {
	cfg := Config{
		LLM: LLMConfig{
			Providers: map[string]ProviderConfig{
				"openai":    {APIKey: "sk-test"},
				"anthropic": {APIKey: "ak-test"},
			},
		},
	}
	cfg.applyDefaults()

	if cfg.Agent.MaxIterations != 30 {
		t.Errorf("MaxIterations = %d, want 30", cfg.Agent.MaxIterations)
	}
	if cfg.Agent.StagnationThreshold != 3 {
		t.Errorf("StagnationThreshold = %d, want 3", cfg.Agent.StagnationThreshold)
	}
	if cfg.Agent.SmartEvalInterval != 5 {
		t.Errorf("SmartEvalInterval = %d, want 5", cfg.Agent.SmartEvalInterval)
	}
	if cfg.Agent.DefaultMode != "recon" {
		t.Errorf("DefaultMode = %q, want %q", cfg.Agent.DefaultMode, "recon")
	}
	if cfg.WebUI.Listen != ":8080" {
		t.Errorf("WebUI.Listen = %q, want %q", cfg.WebUI.Listen, ":8080")
	}
	if cfg.Tools.Dir != "tools" {
		t.Errorf("Tools.Dir = %q, want %q", cfg.Tools.Dir, "tools")
	}
	if cfg.Prompts.Dir != "prompts" {
		t.Errorf("Prompts.Dir = %q, want %q", cfg.Prompts.Dir, "prompts")
	}

	// Default base URLs.
	if cfg.LLM.Providers["openai"].BaseURL != "https://api.openai.com/v1" {
		t.Errorf("openai BaseURL = %q", cfg.LLM.Providers["openai"].BaseURL)
	}
	if cfg.LLM.Providers["anthropic"].BaseURL != "https://api.anthropic.com/v1" {
		t.Errorf("anthropic BaseURL = %q", cfg.LLM.Providers["anthropic"].BaseURL)
	}
}

func TestApplyDefaults_DoesNotOverride(t *testing.T) {
	cfg := Config{
		Agent: AgentConfig{
			MaxIterations:       50,
			StagnationThreshold: 10,
			SmartEvalInterval:   2,
			DefaultMode:         "bounty",
		},
		WebUI: WebUIConfig{Listen: ":9090"},
		Tools: ToolsConfig{Dir: "custom_tools"},
		LLM: LLMConfig{
			Providers: map[string]ProviderConfig{
				"openai": {APIKey: "sk-test", BaseURL: "https://custom.api.com"},
			},
		},
	}
	cfg.applyDefaults()

	if cfg.Agent.MaxIterations != 50 {
		t.Errorf("MaxIterations = %d, want 50", cfg.Agent.MaxIterations)
	}
	if cfg.Agent.DefaultMode != "bounty" {
		t.Errorf("DefaultMode = %q, want %q", cfg.Agent.DefaultMode, "bounty")
	}
	if cfg.WebUI.Listen != ":9090" {
		t.Errorf("WebUI.Listen = %q, want %q", cfg.WebUI.Listen, ":9090")
	}
	if cfg.LLM.Providers["openai"].BaseURL != "https://custom.api.com" {
		t.Errorf("openai BaseURL should not be overridden, got %q", cfg.LLM.Providers["openai"].BaseURL)
	}
}

// --- Load (integration) ---

func TestLoad_ValidConfig(t *testing.T) {
	t.Setenv("ZOIDBERG_TEST_APIKEY", "sk-fromenv")

	yaml := `
llm:
  providers:
    openai:
      api_key: "${ZOIDBERG_TEST_APIKEY}"
      base_url: "https://api.openai.com/v1"
  tiers:
    cheap:
      provider: openai
      model: gpt-4o-mini
      max_tokens: 500
      temperature: 0.1
agent:
  max_iterations: 10
  default_mode: recon
`
	path := writeTempConfig(t, yaml)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.LLM.Providers["openai"].APIKey != "sk-fromenv" {
		t.Errorf("API key not expanded from env, got %q", cfg.LLM.Providers["openai"].APIKey)
	}
	if cfg.Agent.MaxIterations != 10 {
		t.Errorf("MaxIterations = %d, want 10", cfg.Agent.MaxIterations)
	}
	// Defaults applied for unset fields.
	if cfg.Agent.StagnationThreshold != 3 {
		t.Errorf("StagnationThreshold = %d, want default 3", cfg.Agent.StagnationThreshold)
	}
}

func TestLoad_MissingFile(t *testing.T) {
	_, err := Load("/nonexistent/config.yaml")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoad_InvalidYAML(t *testing.T) {
	path := writeTempConfig(t, "{{invalid yaml}}")
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for invalid YAML")
	}
}

func TestLoad_ValidationFails_UnresolvedEnv(t *testing.T) {
	os.Unsetenv("ZOIDBERG_MISSING")
	// Provider with unresolved env var must be referenced by a tier to cause a hard error.
	yaml := `
llm:
  providers:
    openai:
      api_key: "${ZOIDBERG_MISSING}"
  tiers:
    cheap:
      provider: openai
      model: gpt-4o-mini
`
	path := writeTempConfig(t, yaml)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for unresolved env var")
	}
}

// --- GetTier / GetProvider / GetFallbackProvider ---

func TestGetTier(t *testing.T) {
	cfg := Config{
		LLM: LLMConfig{
			Tiers: map[string]TierConfig{
				"cheap": {Provider: "openai", Model: "gpt-4o-mini"},
			},
		},
	}
	tier, err := cfg.GetTier("cheap")
	if err != nil {
		t.Fatalf("GetTier: %v", err)
	}
	if tier.Model != "gpt-4o-mini" {
		t.Errorf("Model = %q, want %q", tier.Model, "gpt-4o-mini")
	}

	_, err = cfg.GetTier("nonexistent")
	if err == nil {
		t.Fatal("expected error for unknown tier")
	}
}

func TestGetProvider(t *testing.T) {
	cfg := Config{
		LLM: LLMConfig{
			Providers: map[string]ProviderConfig{
				"openai": {APIKey: "sk-test", BaseURL: "https://api.openai.com/v1"},
			},
		},
	}
	p, err := cfg.GetProvider("openai")
	if err != nil {
		t.Fatalf("GetProvider: %v", err)
	}
	if p.APIKey != "sk-test" {
		t.Errorf("APIKey = %q, want %q", p.APIKey, "sk-test")
	}

	_, err = cfg.GetProvider("ghost")
	if err == nil {
		t.Fatal("expected error for unknown provider")
	}
}

func TestGetFallbackProvider(t *testing.T) {
	cfg := Config{
		LLM: LLMConfig{
			Fallbacks: []FallbackConfig{
				{From: "anthropic", To: "openai"},
			},
		},
	}
	if got := cfg.GetFallbackProvider("anthropic"); got != "openai" {
		t.Errorf("fallback = %q, want %q", got, "openai")
	}
	if got := cfg.GetFallbackProvider("openai"); got != "" {
		t.Errorf("expected empty fallback for openai, got %q", got)
	}
	// Case-insensitive.
	if got := cfg.GetFallbackProvider("Anthropic"); got != "openai" {
		t.Errorf("case-insensitive fallback = %q, want %q", got, "openai")
	}
}
