package dispatcher

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
)

// TestBuildProposerUserPrompt locks in the on-wire shape the LLM
// sees. If we change the field names or order, the model's prompt
// changes — which we should do deliberately, not accidentally.
func TestBuildProposerUserPrompt(t *testing.T) {
	cat, err := LoadCatalog(chainsDir(t), "technique-")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	sigs := Signals{
		Target: "cbord.com",
		URLs: []URLSignal{
			{URL: "https://api.cbord.com/v1/users", Host: "api.cbord.com",
				PathHints: []string{"api"}, StatusCode: 200},
		},
		Services: []ServiceSignal{
			{FQDN: "ssh.cbord.com", Port: 22, Product: "OpenSSH", Version: "7.4"},
		},
	}
	out, err := buildProposerUserPrompt(sigs, cat)
	if err != nil {
		t.Fatalf("buildProposerUserPrompt: %v", err)
	}

	// Sanity: target leads the prompt so the model can't conflate
	// engagements when prompts get concatenated by a router.
	if !strings.HasPrefix(out, "Engagement target: cbord.com") {
		t.Errorf("prompt should start with engagement target line; got: %q", out[:80])
	}

	// The JSON block must contain both the signal we provided and
	// the chain catalog. Parse it back to verify shape rather than
	// substring-matching (less brittle).
	start := strings.Index(out, "{")
	end := strings.LastIndex(out, "}")
	if start < 0 || end <= start {
		t.Fatalf("no JSON block in prompt: %s", out)
	}
	var parsed struct {
		Signals struct {
			Target   string          `json:"Target"`
			URLs     []URLSignal     `json:"URLs"`
			Services []ServiceSignal `json:"Services"`
		} `json:"signals"`
		Catalog []struct {
			Name        string            `json:"name"`
			Description string            `json:"description"`
			Inputs      map[string]string `json:"inputs"`
		} `json:"catalog"`
	}
	if err := json.Unmarshal([]byte(out[start:end+1]), &parsed); err != nil {
		t.Fatalf("prompt JSON did not round-trip: %v\nblock:\n%s", err, out[start:end+1])
	}
	if parsed.Signals.Target != "cbord.com" {
		t.Errorf("signals.Target lost in marshal: %q", parsed.Signals.Target)
	}
	if len(parsed.Signals.URLs) != 1 || parsed.Signals.URLs[0].URL != "https://api.cbord.com/v1/users" {
		t.Errorf("URL not preserved: %v", parsed.Signals.URLs)
	}
	if len(parsed.Catalog) == 0 {
		t.Error("catalog empty in serialized prompt")
	}
	// Look for technique-jwt and check inputs survived.
	foundJWT := false
	for _, c := range parsed.Catalog {
		if c.Name == "technique-jwt" {
			foundJWT = true
			for _, key := range []string{"url", "token", "auth_header"} {
				if _, ok := c.Inputs[key]; !ok {
					t.Errorf("technique-jwt missing input %q in serialized catalog", key)
				}
			}
		}
	}
	if !foundJWT {
		t.Error("technique-jwt not in serialized catalog")
	}
}

// TestLLMProposer_RejectsNilRouter confirms the proposer fails
// fast when wired incorrectly rather than calling Complete on a
// nil receiver and panicking. Important because the wiring path
// in solverrunner is "if router nil, skip Tier-2" — we want the
// error path here to confirm that contract from the proposer
// side too.
func TestLLMProposer_RejectsNilRouter(t *testing.T) {
	fn := LLMProposer(nil, "skill body", "chat", nil)
	if fn == nil {
		t.Fatal("LLMProposer returned nil closure")
	}
	cat, err := LoadCatalog(chainsDir(t), "technique-")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	_, err = fn(context.Background(), Signals{Target: "x"}, cat)
	if err == nil || !strings.Contains(err.Error(), "router nil") {
		t.Errorf("expected router-nil error, got %v", err)
	}
}

// TestLLMProposer_RejectsEmptyCatalog covers the other defensive
// check — without a catalog the model has nothing to pick from, so
// asking it would burn tokens for guaranteed-empty output.
func TestLLMProposer_RejectsEmptyCatalog(t *testing.T) {
	// A zero-value Router is safe to pass because the catalog
	// check fires before any router method call. If proposer
	// ordering changes and this starts panicking, that's the
	// signal to update the guard order in the proposer (catalog
	// check must remain first).
	fn := LLMProposer(&llm.Router{}, "skill", "chat", nil)
	_, err := fn(context.Background(), Signals{Target: "x"}, Catalog{})
	if err == nil || !strings.Contains(err.Error(), "empty catalog") {
		t.Errorf("expected empty-catalog error, got %v", err)
	}
}

// TestCopyInputs is a one-liner but worth pinning: the proposer
// passes the LLM's map through copyInputs to defensively snapshot.
// A bug here (returning the original map) would let chain
// execution mutate the proposer-supplied inputs, breaking
// observability of what the proposer actually said.
func TestCopyInputs(t *testing.T) {
	orig := map[string]string{"url": "https://x", "token": "abc"}
	cp := copyInputs(orig)
	if &cp == &orig {
		t.Fatal("copyInputs returned same map (should be a copy)")
	}
	cp["url"] = "MUTATED"
	if orig["url"] == "MUTATED" {
		t.Error("copyInputs returned shallow ref — mutation leaked to original")
	}
	if copyInputs(nil) != nil {
		t.Error("copyInputs(nil) should return nil")
	}
}

// TestLoadProposerSkillBody covers the SkillRef adapter the
// solverrunner uses to feed skill content into the proposer.
// Empty-content case is rejected because a skill loaded without
// LoadBody would produce an empty system prompt — the model would
// have no procedure to follow and would propose chains arbitrarily.
func TestLoadProposerSkillBody(t *testing.T) {
	skills := []SkillRef{
		{Name: "other-skill", Content: "irrelevant"},
		{Name: "tech-stack-cve-lookup", Content: "# CVE Lookup\nstep 1..."},
	}
	body, err := LoadProposerSkillBody(skills, "tech-stack-cve-lookup")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(body, "CVE Lookup") {
		t.Errorf("body content not returned: %q", body)
	}

	if _, err := LoadProposerSkillBody(skills, "missing-skill"); err == nil {
		t.Error("expected error for missing skill")
	}

	emptyBody := []SkillRef{{Name: "tech-stack-cve-lookup", Content: ""}}
	if _, err := LoadProposerSkillBody(emptyBody, "tech-stack-cve-lookup"); err == nil {
		t.Error("expected error for empty content (LoadBody not called)")
	}
}
