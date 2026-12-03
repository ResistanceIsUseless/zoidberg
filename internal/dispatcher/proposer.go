// proposer.go — Tier-2 LLM-backed ProposeFollowups implementation.
//
// This is the bridge between the dispatcher's LLM-agnostic Config.
// ProposeFollowups hook and the chat-mode router that gateway.go
// already wires for ChatIntent. The proposer:
//
//  1. Loads the tech-stack-cve-lookup skill once (caller passes the
//     content) and uses it as the system prompt — that skill encodes
//     the CVE lookup → exploitability assessment → verification
//     procedure we want Tier-2 to execute, so we don't need a
//     second source of truth.
//  2. Serializes Signals + Catalog as compact JSON the model can
//     reason over without burning prompt tokens.
//  3. Calls llm.CompleteStructured with a typed output schema so
//     malformed responses are rejected/retried by the router rather
//     than reaching the dispatcher's validator.
//  4. Returns the result as []ChainInvocation — the dispatcher's
//     selectInvocations + cap logic handles hallucinations from
//     here.
//
// What this does NOT do: the proposer does not run the chains, does
// not write to Neo4j, and does not interpret findings. Those are
// the dispatcher and parser layers. Keeping the proposer narrow
// means prompt-tuning is isolated to one file.

package dispatcher

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
)

// LLMProposer constructs a ProposeFollowups callback bound to the
// supplied router and skill content. The returned function matches
// the dispatcher.Config.ProposeFollowups signature so callers can
// hand it straight to dispatcher.Run.
//
// Why a constructor + closure instead of a method: keeps the
// dispatcher package import-free of llm/, which means dispatcher
// tests don't need a router fixture and the proposer can be swapped
// for a deterministic stub during integration testing.
//
// skillBody is the markdown content of skills/tech-stack-cve-lookup/
// SKILL.md (loader.Skill.Content after LoadBody). The caller is
// responsible for loading it because skills are loaded at chat
// startup anyway; we don't want to re-read the file per proposer
// call.
//
// tier is the llm.Router tier name to dispatch through. "chat" is
// the conventional choice — it routes to the same model the chat
// intent classifier uses, so per-target budget and rate limits are
// shared. Callers wanting cheaper/smarter routing can pass another
// tier name.
//
// logger receives non-fatal diagnostics (LLM JSON parse failures,
// schema validation warnings). nil is allowed — falls back to
// slog.Default.
func LLMProposer(router *llm.Router, skillBody string, tier string, logger *slog.Logger) func(context.Context, Signals, Catalog) ([]ChainInvocation, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if tier == "" {
		tier = "chat"
	}
	return func(ctx context.Context, sigs Signals, cat Catalog) ([]ChainInvocation, error) {
		if router == nil {
			return nil, fmt.Errorf("llm proposer: router nil")
		}
		if cat.Len() == 0 {
			return nil, fmt.Errorf("llm proposer: empty catalog")
		}

		userPrompt, err := buildProposerUserPrompt(sigs, cat)
		if err != nil {
			return nil, fmt.Errorf("build prompt: %w", err)
		}

		// The system prompt is the skill content verbatim PLUS a
		// short instruction block that tells the model to emit
		// ChainInvocations in the structured output rather than
		// freeform markdown. The skill's prose is preserved so the
		// CVE-lookup → exploitability → verification reasoning the
		// human operator would follow drives the model's chain
		// picks.
		system := skillBody + "\n\n" + proposerInstructionSuffix

		messages := []llm.Message{
			{Role: "system", Content: system},
			{Role: "user", Content: userPrompt},
		}

		out, err := llm.CompleteStructured[proposerOutput](ctx, router, tier, messages)
		if err != nil {
			return nil, fmt.Errorf("structured complete: %w", err)
		}

		// Translate the proposer's typed output into
		// ChainInvocations. We do NOT call cat.Validate here —
		// runTier2's selectInvocations already runs validation and
		// drops invalids with operator-visible analysis events, so
		// double-validating would silently swallow drops here that
		// should be surfaced there.
		invs := make([]ChainInvocation, 0, len(out.Followups))
		for _, p := range out.Followups {
			invs = append(invs, ChainInvocation{
				Name:   strings.TrimSpace(p.Name),
				Inputs: copyInputs(p.Inputs),
				Reason: strings.TrimSpace(p.Reason),
			})
		}
		// Log enough context to debug "model returned 0 invocations"
		// cases without re-running the engagement. We surface:
		//   - the signal-count summary the model was reasoning over
		//     (zero technologies → don't blame the model; blame
		//     httpx_enrich or signal aggregation)
		//   - the model's own `notes` field (added to the schema so
		//     the model can explain a deliberate empty response —
		//     "Jenkins 2.541.2 has no published RCE CVEs" is much
		//     more useful than silent count=0)
		// Both fields are best-effort — the logger always fires.
		logger.Info("dispatcher tier-2 proposer: model returned invocations",
			"count", len(invs),
			"tier", tier,
			"signal_urls", len(sigs.URLs),
			"signal_services", len(sigs.Services),
			"signal_technologies", len(sigs.Technologies),
			"signal_findings", len(sigs.Findings),
			"model_notes", strings.TrimSpace(out.Notes),
		)
		return invs, nil
	}
}

// proposerOutput is the typed shape llm.CompleteStructured fills
// in. Struct tags drive the JSON schema the router presents to the
// model — so naming/casing here is the on-wire contract with the
// LLM. Keep field names short to save prompt tokens.
type proposerOutput struct {
	// Followups is the list of chains the model wants to dispatch
	// next, in priority order. The dispatcher caps to MaxFollowups
	// (default 3), so the model should put its most confident
	// picks first.
	Followups []proposerInvocation `json:"followups"`
	// Notes is the model's explanation when Followups is empty (or
	// short). Required by the prompt suffix below so an empty-
	// invocations response can never be silent — operators get a
	// model-authored reason like "no CVE matches for Jetty 12.1.5
	// in current advisories" or "all findings already validated"
	// surfaced in dispatcher logs and (eventually) the Discord
	// done-summary.
	Notes string `json:"notes"`
}

type proposerInvocation struct {
	// Name is a chain identifier from the catalog (e.g.
	// "technique-jwt"). Names not in the catalog get dropped by
	// the dispatcher with a visible analysis event — don't try to
	// invent chains.
	Name string `json:"name"`
	// Inputs are the values that fill the chain template's
	// `{{ .Inputs.<key> }}` placeholders. Required-key contract
	// is "every key listed in the catalog's chain.Inputs map must
	// be present" — missing keys → dropped invocation.
	Inputs map[string]string `json:"inputs"`
	// Reason is the model's short justification (one sentence is
	// fine). Surfaced to chat so the operator can see why each
	// chain was chosen. Not used for control logic.
	Reason string `json:"reason"`
}

// proposerInstructionSuffix is appended to the skill body to
// constrain output shape. The skill itself doesn't know about chain
// invocations or JSON — it's a procedural document. This suffix
// translates the skill's recommendations into the typed action
// vocabulary the dispatcher consumes.
const proposerInstructionSuffix = `
## Output instructions for this engagement

You are choosing follow-up autotron chains, not narrating an
investigation. Apply the procedure above to the SIGNALS payload
provided by the user (recon output already in Neo4j) and select
zero to three chains from the CATALOG payload to dispatch next.

- Use catalog names verbatim. Names not in the catalog are dropped.
- Fill every input key the chain declares; missing keys → drop.
- Synthesize input values from the SIGNALS only. Do not invent
  URLs, tokens, or hosts the recon didn't observe.
- Order followups by your confidence — the dispatcher executes
  only the first 3.
- Empty followups[] is a valid response when no signal justifies
  a follow-up chain. Returning nothing is better than guessing —
  but a single confident pick when several are warranted is
  ALSO under-doing it (see DIVERSITY below).
- When you return empty or fewer than 3 followups, you MUST fill
  the top-level "notes" field with a one-sentence explanation
  (e.g. "Jetty 12.1.5 has no published RCE CVEs that match the
  validate-* catalog", or "no auth-bearing endpoints observed for
  technique-jwt"). Empty notes on an empty response is a bug.
- Each "reason" must reference a specific signal (URL, finding ID,
  service product+version, URL pathHint, etc.) — the operator
  reads these to audit your reasoning.

## Anchors — what to key chain selection off of

The CVE-lookup procedure above emphasises product+version
matching, but that's only ONE of three independent anchors. Use
all three; a target rich in any of them deserves a corresponding
chain pick:

  1. SIGNALS.technologies — product+version pairs. Maps to
     validate-version-cve and tech-named validators (validate-iis,
     validate-jenkins, validate-shibboleth, etc.). This is the
     CVE-driven path the skill describes.

  2. SIGNALS.urls[].pathHints — normalized auth/admin/api segment
     matches (saml, sso, oauth, jwt, login, admin, api, graphql,
     openid, callback, redirect, upload, token). Each hint maps
     to a technique-* chain regardless of whether a Technology
     fingerprint exists:
       - saml/sso → technique-saml-recon, validate-shibboleth
       - oauth/openid/callback → technique-oauth
       - jwt/token → technique-jwt
       - admin/api with query params → technique-idor-deep,
         validate-idor, validate-ssrf
       - upload/redirect → technique-ssrf-deep
     The model that ignores pathHints and only looks at
     Technologies will under-pick on auth-protocol targets where
     the protocol itself is the attack surface, not the server
     product running it.

  3. SIGNALS.findings — unverified items already in the graph.
     High/critical findings without a "verified" status warrant
     a validate-* pass to confirm-or-disprove (validate-rce,
     validate-sqli, validate-xss).

## Diversity bias

When the target has signals across MULTIPLE anchors (e.g. a
fingerprinted product AND a high-value path hint), prefer a
diverse 2-3 chain set over one narrow pick. Examples:

- Target running Jetty on /idp/* paths → propose
  validate-shibboleth (product+protocol), technique-saml-recon
  (protocol recon), validate-version-cve (Jetty CVEs). Three
  chains, three different surfaces, all justified.
- Target running Jenkins with /script and /jnlpJars/ paths →
  validate-jenkins (CVE sweep), technique-deserialization (the
  Jenkins-specific attack surface). Two chains, distinct angles.
- Target running nginx with no auth paths → validate-nginx
  alone. One chain is correct here.

The cap is 3. Diversity is a bias when warranted, not a quota.
A single-product, single-path target gets one chain. A
multi-anchor target gets two or three.

## Recon→validate pairing (collapse the obvious follow-up)

The dispatcher runs an iterative loop: after this batch executes,
it re-reads the graph and calls you again with the new signals.
Recon-only chains (technique-*-recon) produce capture-derived
findings — IdP version, weak signing alg, exposed status
endpoints — that the NEXT iteration would then act on by picking
a validate-* chain. That's a wasted round-trip when the validate
chain is already obvious from the protocol you're reconning.

When you propose a recon chain whose follow-up validator is
unambiguous AND PRESENT IN THE CATALOG, propose BOTH in the same
response:

  - technique-saml-recon → ALSO propose validate-shibboleth
    (Reason: "recon will populate version+config; validate-
    shibboleth will exercise the SAML attack templates against
    the same target without needing recon's output as input.")

Subdomain → takeover pairing: when Signals.Hosts contains
subdomains that smell abandoned (vendor-fingerprint hostnames
like *.herokuapp.com / *.azurewebsites.net pointed at by a
target subdomain, or 404 responses from a 3rd-party platform),
propose validate-subdomain-takeover ONE-TARGET-PER-CALL against
the highest-suspicion candidate. Only fan out when there's a
concrete signal — don't blanket-fire it across every Subdomain
node, that wastes budget. Reason should cite the specific
fingerprint or 404 you're acting on.

For technique-* chains whose dedicated validator is NOT in the
catalog (e.g. technique-jwt, technique-oauth, technique-idor-
deep), DO NOT pair with a generic validate-* unless the signal
genuinely justifies it. The Tier-3 loop will re-evaluate after
recon and you'll get another turn with richer signals — pairing
a coincidental validator (e.g. validate-rce for a JWT target)
wastes the budget and produces noise. Only pair from the
explicit list above.

The pairing is appropriate when the validator can run on the
same "target" input the recon chain consumes (i.e. it doesn't
need the recon chain's captures threaded through as input). All
the validate-* chains in this catalog take target alone, so this
holds for every protocol pair.

DO NOT pair when:
  - The validator requires inputs only the recon chain produces
    (e.g. a discovered token, an endpoint URL the recon chain
    captures into a variable). Run recon first, let Tier-3 pick
    the validator with real inputs.
  - You're already at the 3-chain cap and a more valuable third
    pick exists (e.g. validate-version-cve for a known-CVE
    product). Diversity beats pairing when the budget is tight.
  - The target's signals don't justify the recon chain in the
    first place. Don't pair junk to look thorough.

When you DO pair, both reasons should reference the SAME signal
(URL pathHint, technology fingerprint) — the operator should see
that you picked a coordinated pair, not two coincidental chains.
`

// buildProposerUserPrompt serializes signals + catalog into a
// compact, model-readable form. We use JSON rather than markdown
// tables because the structured-output router already speaks JSON
// natively and JSON keys give the model anchors to copy when
// filling inputs (e.g. it sees "url" as a signal key and uses the
// same key when populating chain inputs).
//
// Token budget consideration: signals are already capped by
// GatherSignals (default limit=50 each for URLs/Services). The
// catalog usually has 5-15 chains. Combined this lands well under
// 4K tokens for realistic engagements, which is comfortable for
// any tier-"chat" model.
func buildProposerUserPrompt(sigs Signals, cat Catalog) (string, error) {
	// Catalog needs a public-shape rendering because autotron.Chain
	// has internal fields (Steps, ScopeRequired) the model doesn't
	// need. Render just name + description + inputs map.
	type catalogEntry struct {
		Name        string            `json:"name"`
		Description string            `json:"description"`
		Inputs      map[string]string `json:"inputs"`
	}
	chains := cat.All()
	catalogPayload := make([]catalogEntry, 0, len(chains))
	for _, c := range chains {
		catalogPayload = append(catalogPayload, catalogEntry{
			Name:        c.Name,
			Description: c.Description,
			Inputs:      c.Inputs,
		})
	}
	// Signals serialize directly. We could trim further (drop
	// Banner, TLS fields, etc.) but those carry product+version
	// info the model needs for CVE matching — exactly the case
	// tech-stack-cve-lookup wants to see.
	payload := struct {
		Signals Signals        `json:"signals"`
		Catalog []catalogEntry `json:"catalog"`
	}{
		Signals: sigs,
		Catalog: catalogPayload,
	}
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal proposer payload: %w", err)
	}
	// Wrap in a brief header so the model's first attention pass
	// understands the role of each block.
	return fmt.Sprintf(`Engagement target: %s

The SIGNALS object contains URLs, Services, Findings, and Technologies already in Neo4j from Tier-1 recon. The CATALOG lists every technique/validate chain you can dispatch, with the inputs each requires.

Three independent anchors drive chain selection. Use all three:

  1. SIGNALS.technologies — product+version pairs paired with
     hosts. Primary CVE anchor: e.g. "Jenkins:2.541.2" on
     jenkins-qa.example.com → validate-jenkins (CVE-driven
     templates) plus optionally validate-version-cve. Always
     reference the specific tech.name + tech.hosts entry in your
     reason field so the operator can audit the match.

  2. SIGNALS.urls[].pathHints — normalized auth/admin/api segment
     matches. Each hint suggests a protocol-level technique chain
     INDEPENDENT of any Technology fingerprint:
       saml/sso     → technique-saml-recon, validate-shibboleth
       oauth/openid → technique-oauth
       jwt/token    → technique-jwt
       admin/api    → technique-idor-deep, validate-idor
       upload/redirect → technique-ssrf-deep
     Picking only off Technologies and ignoring pathHints
     under-covers auth-protocol targets where the protocol is the
     attack surface (e.g. Shibboleth IdP on Jetty — the IdP
     protocol matters more than the Jetty CVE list).

  3. SIGNALS.findings — unverified high/critical items already in
     the graph. Pick a validate-* chain to confirm-or-disprove.

Multi-anchor targets warrant 2-3 diverse chains across surfaces.
Single-anchor targets warrant one chain. The cap is 3.

Apply the tech-stack-cve-lookup procedure to choose follow-up
chains. Respond with the proposerOutput schema.

%s`, sigs.Target, string(b)), nil
}

// copyInputs defensively copies the input map so the LLM-supplied
// reference can't be mutated by downstream chain execution. Belt-
// and-suspenders — the dispatcher doesn't mutate inputs today, but
// future per-chain template defaulting might.
func copyInputs(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// SkillRef is a tiny shape over internal/skills.Skill that the
// LoadProposerSkillBody helper accepts. Callers adapt their real
// []skills.Skill into []SkillRef at the call site. This keeps
// internal/skills out of the dispatcher's import graph.
//
// Note: solverrunner currently bypasses LoadProposerSkillBody by
// passing skill.Content directly to LLMProposer, so this helper
// is unused in the main wiring path — it exists for external
// callers (CLI tools, future fleet runners) that want the same
// "find skill by name, validate body, return content" check
// without re-implementing it.
type SkillRef struct {
	Name    string
	Content string
}

// LoadProposerSkillBody finds the named skill in the given catalog
// and returns its body. Empty body returns an error because that
// indicates LoadBody() was never called on the lazy skill, which
// would silently produce an empty system prompt at proposer time.
func LoadProposerSkillBody(skills []SkillRef, name string) (string, error) {
	for _, s := range skills {
		if s.Name == name {
			if s.Content == "" {
				return "", fmt.Errorf("skill %q has empty body (LoadBody not called?)", name)
			}
			return s.Content, nil
		}
	}
	return "", fmt.Errorf("skill %q not found in catalog", name)
}
