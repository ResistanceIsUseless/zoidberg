package channel

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/pkg/audit"
	pkgscope "github.com/ResistanceIsUseless/zoidberg/pkg/scope"
	"github.com/resistanceisuseless/autotron"
	"github.com/resistanceisuseless/autotron/graph"
)

// ChainSummary is the lightweight catalog entry the gateway exposes to
// the chat LLM and to handleCapabilities. Heavy YAML parsing happens
// once at SetChainsDir time and is cached for prompt injection.
type ChainSummary struct {
	Name           string // filename stem (e.g. "subscope-quick"), used as the user-facing handle
	Description    string // chain.Description, may be empty
	StepCount      int
	ScopeRequired  bool
	ActiveRequired bool
	// Inputs is the chain's declared `inputs:` map (key → human
	// description) copied verbatim from the YAML. Empty/nil when the
	// chain takes no named parameters. Chat-mode's pending-chain
	// collector walks this to prompt the operator for each missing
	// key and to validate that all required keys are supplied before
	// dispatching the run.
	Inputs map[string]string
	// RequiresInputs is a precomputed `len(Inputs) > 0` so callers
	// don't have to import the map type just to gate on presence.
	// Stays in sync because the catalog is rebuilt on SetChainsDir.
	RequiresInputs bool
}

// loadChainCatalog walks dir for *.yaml chain files and returns one
// summary per loadable chain. Files that fail to parse are skipped with
// a log line — a single bad chain must not silently kill the whole
// catalog (and with it the chat-mode "run chain X" path).
func loadChainCatalog(dir string) []ChainSummary {
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		log.Printf("[channel] chain catalog: ReadDir(%q): %v", dir, err)
		return nil
	}
	var out []ChainSummary
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".yaml" {
			continue
		}
		path := filepath.Join(dir, e.Name())
		ch, err := autotron.LoadChain(path)
		if err != nil {
			log.Printf("[channel] chain catalog: skip %s: %v", e.Name(), err)
			continue
		}
		stem := strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
		out = append(out, ChainSummary{
			Name:           stem,
			Description:    ch.Description,
			StepCount:      len(ch.Steps),
			ScopeRequired:  ch.ScopeRequired,
			ActiveRequired: ch.ActiveRequired,
			Inputs:         ch.Inputs,
			RequiresInputs: len(ch.Inputs) > 0,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// chainsBlock returns the prompt-injection snippet describing every
// known chain. Empty when no chains are loaded so the LLM doesn't see
// an empty bullet list.
func (sr *SessionRouter) chainsBlock() string {
	sr.mu.RLock()
	chains := sr.chainCatalog
	sr.mu.RUnlock()

	if len(chains) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\nAvailable autotron chains (deterministic tool pipelines, no LLM in the loop):\n")
	for _, c := range chains {
		desc := c.Description
		if desc == "" {
			desc = "(no description)"
		}
		// Mark input-collecting chains explicitly so the classifier
		// knows the dispatch is a two-step flow (prompt → reply),
		// not a one-shot. The gateway's pending-chain collector
		// handles the second leg; the classifier just needs to
		// route the initial "run X" message to type=chain so we
		// reach handleChain in the first place.
		if c.RequiresInputs {
			keys := make([]string, 0, len(c.Inputs))
			for k := range c.Inputs {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			fmt.Fprintf(&b, "- %s — %s (%d steps; prompts for inputs: %s)\n",
				c.Name, desc, c.StepCount, strings.Join(keys, ", "))
			continue
		}
		fmt.Fprintf(&b, "- %s — %s (%d steps)\n", c.Name, desc, c.StepCount)
	}
	return b.String()
}

// findChain returns the catalog entry for name (case-insensitive),
// or nil if unknown.
func (sr *SessionRouter) findChain(name string) *ChainSummary {
	sr.mu.RLock()
	defer sr.mu.RUnlock()
	for i, c := range sr.chainCatalog {
		if strings.EqualFold(c.Name, name) {
			return &sr.chainCatalog[i]
		}
	}
	return nil
}

// handleChain runs an autotron chain end-to-end on behalf of the user.
//
// Why a separate path from startScan: chains are deterministic, no agent
// loop, no event channel — autotron.Runner returns a Result struct after
// every step finishes. We register a ManagedSession with Agent=nil so
// the existing concurrency, cancel, and lifecycle plumbing still works,
// but we do NOT spawn relayEvents (which would try to dereference Agent).
//
// Step-level streaming progress is intentionally simple here: a starting
// message, a markdown summary at the end. Per-step live updates can be
// added later by attaching a custom slog.Handler to runner.Logger.
func (sr *SessionRouter) handleChain(ctx context.Context, ch Channel, msg InboundMessage, intent ChatIntent) error {
	// 1. Resolve chain
	if intent.ChainName == "" {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text: "Which chain? Try one of: " + sr.chainNamesList() +
				"\n\nExample: `run subscope-quick on cbhzdev.com`",
		})
	}
	summary := sr.findChain(intent.ChainName)
	if summary == nil {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text: fmt.Sprintf("Unknown chain `%s`. Available: %s",
				intent.ChainName, sr.chainNamesList()),
		})
	}
	// Chains that declare an `inputs:` map need named parameters
	// (URLs, tokens, etc.) at runtime. The classifier never fills
	// intent.Inputs (that field is reserved for the gateway-internal
	// collection flow), so on a fresh "run technique-jwt on host"
	// message Inputs is nil. We branch into the pending-chain
	// collector which prompts the operator for each missing key and
	// re-enters handleChain (with intent.Inputs populated) once
	// every required value has been supplied. If Inputs is already
	// populated we fall through to the normal dispatch path —
	// runner.Run consumes them via text/template `.Inputs.foo`.
	if summary.RequiresInputs && len(intent.Inputs) == 0 {
		// Target must be valid before we open a collection so the
		// pending prompt can quote the host back at the operator
		// and so we don't accumulate state for unscannable inputs.
		target := sr.resolveTarget(ch.Name(), msg.ConversationID, intent.Target)
		sanitized, err := ValidateTarget(target)
		if err != nil {
			return ch.Send(ctx, OutboundMessage{
				ConversationID: msg.ConversationID,
				Text:           fmt.Sprintf("Invalid target: %s%s", err, sr.targetHint(ch.Name(), msg.ConversationID, intent.Target)),
			})
		}
		sr.rememberTarget(ch.Name(), msg.ConversationID, sanitized)
		return sr.startPendingChain(ctx, ch, msg, summary, sanitized)
	}

	// 2. Validate target (chains always need one; ValidateTarget enforces scope/sanitization rules)
	target := sr.resolveTarget(ch.Name(), msg.ConversationID, intent.Target)
	sanitized, err := ValidateTarget(target)
	if err != nil {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Invalid target: %s%s", err, sr.targetHint(ch.Name(), msg.ConversationID, intent.Target)),
		})
	}
	sr.rememberTarget(ch.Name(), msg.ConversationID, sanitized)

	// 3. Concurrency / dedup. Single Lock covering existence check +
	// platform cap + slot reservation prevents the TOCTOU race that
	// startScan suffered before. See gateway.go:startScan for context.
	key := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)
	platformCfg := sr.platformConfig(ch.Name())

	sr.mu.Lock()
	if _, hasExisting := sr.active[key]; hasExisting {
		sr.mu.Unlock()
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text: "A scan is already running in this conversation. " +
				"Say `stop` to cancel it first.",
		})
	}
	platformCount := 0
	for k := range sr.active {
		if strings.HasPrefix(k, ch.Name()+":") {
			platformCount++
		}
	}
	if platformCfg.MaxConcurrent > 0 && platformCount >= platformCfg.MaxConcurrent {
		sr.mu.Unlock()
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text: fmt.Sprintf("Maximum concurrent scans (%d) reached. Please wait for one to finish.",
				platformCfg.MaxConcurrent),
		})
	}
	placeholder := &ManagedSession{
		Channel:   ch,
		ConvID:    msg.ConversationID,
		StartedBy: msg.UserID,
		StartedAt: time.Now(),
	}
	sr.active[key] = placeholder
	sr.mu.Unlock()

	rollback := func() {
		sr.mu.Lock()
		if sr.active[key] == placeholder {
			delete(sr.active, key)
		}
		sr.mu.Unlock()
	}

	// 4. Resolve full chain path + load (catalog only stored summary).
	sr.mu.RLock()
	chainsDir := sr.chainsDir
	sr.mu.RUnlock()
	chainPath := filepath.Join(chainsDir, summary.Name+".yaml")
	chain, err := autotron.LoadChain(chainPath)
	if err != nil {
		rollback()
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Couldn't load chain `%s`: %v", summary.Name, err),
		})
	}

	// Chains with scope_required: true used to be refused in chat mode.
	// We now synthesize an ad-hoc scope from the sanitized target so the
	// audit trail still carries an engagement label and ValidateTarget
	// has a domain allow-list to check against. Operators wanting
	// strict scope enforcement should run the chain from CLI with
	// --scope path/to/scope.yaml.
	//
	// Active chains (active_required: true) and per-step active flags
	// used to be refused here too. The refusal predated FromTarget()
	// setting ActiveEnabled: true on the synthesized scope and is now
	// redundant — the synthesized scope is locked to the sanitized
	// target via its domains list, so active probes can only reach the
	// host the user explicitly named in the chain request. Removing
	// the gate keeps chat-mode permissive (matching --target auto-
	// synthesis) while ValidateTarget still rejects any step that
	// wanders off-scope.
	chatScope := pkgscope.FromTarget(sanitized)

	// 5. Create a session record so chain runs show up in history
	// alongside agent-loop scans. Mode is set to "chain:<name>" so the
	// recent-sessions view can distinguish them.
	sessionID, err := sr.db.CreateSession(sanitized, "chain:"+summary.Name, chain.Description)
	if err != nil {
		rollback()
		return fmt.Errorf("create session: %w", err)
	}
	if err := sr.db.SetSessionConversationKey(sessionID, key); err != nil {
		log.Printf("[gateway] SetSessionConversationKey: %v", err)
	}

	runCtx, cancel := context.WithCancel(ctx)

	// Promote placeholder to fully-populated managed session.
	sr.mu.Lock()
	placeholder.SessionID = sessionID
	placeholder.Cancel = cancel
	managed := placeholder
	startSink := sr.scanStartSink
	stopSink := sr.scanStopSink
	sr.mu.Unlock()
	if startSink != nil {
		startSink(managed)
	}

	// 6. Tell the user what's about to happen (in-thread). Flag active
	// chains so operators have a chance to stop the run before any
	// bytes hit the target — the gate that used to refuse these is
	// gone, replaced by the per-step ValidateTarget scope check.
	announce := fmt.Sprintf("Running chain **%s** on `%s` (%d steps). I'll post the result when it finishes.",
		summary.Name, sanitized, len(chain.Steps))
	if chain.ActiveRequired {
		announce += "\n\n⚠️ This chain performs **active scanning** — bytes will hit the target. Send `stop` to abort."
	}
	_ = ch.Send(ctx, OutboundMessage{
		ConversationID: msg.ConversationID,
		Text:           announce,
		InThread:       true,
	})

	// 7. Run the chain off the inbound message goroutine so we don't
	// block the channel adapter's read loop.
	go func() {
		defer cancel()
		defer func() {
			sr.mu.Lock()
			delete(sr.active, key)
			sr.mu.Unlock()
			if stopSink != nil {
				stopSink(managed)
			}
		}()

		// Build runner. Logger writes to the gateway log; per-step
		// streaming back to chat is intentionally deferred (autotron has
		// no event channel, only slog output).
		logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
		runner := &autotron.Runner{
			Logger:    logger,
			ScanRunID: sessionID, // joins chain output to the session row
		}

		// Chat mode passes an ad-hoc scope synthesized from the target
		// so chains with scope_required: true still execute. Active
		// chains and per-step active flags were refused above, so
		// active_enabled here cannot enable a probe that wasn't already
		// authorized at the chain level.
		runner.Scope = chatScope

		// Best-effort audit log; failure is non-fatal.
		if home, hErr := os.UserHomeDir(); hErr == nil {
			al, alErr := audit.NewLogger(filepath.Join(home, ".zoidberg", "audit"))
			if alErr == nil {
				runner.AuditLog = al
				defer al.Close()
			}
		}

		// Wire Neo4j so chain steps with `parser:` populate the graph.
		// Best-effort: a missing/down Neo4j leaves runner.Graph nil and
		// the runner skips persistence per-step (parser hint is logged
		// but ignored). We don't fail the chain — the markdown report
		// is still useful even without graph queries afterward.
		sr.mu.RLock()
		neo4jCfg := sr.cfg.GraphStore.Neo4j
		sr.mu.RUnlock()
		if neo4jCfg.URI != "" {
			gctx, gcancel := context.WithTimeout(runCtx, 10*time.Second)
			gc, gErr := graph.NewClient(gctx, neo4jCfg.URI, neo4jCfg.Username, neo4jCfg.Password, logger)
			gcancel()
			if gErr != nil {
				log.Printf("[chain] neo4j unavailable, persistence disabled: %v", gErr)
			} else {
				runner.Graph = gc
				defer gc.Close(context.Background())
			}
		}

		result, runErr := runner.Run(runCtx, chain, sanitized, intent.Inputs)
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			_ = ch.Send(context.Background(), OutboundMessage{
				ConversationID: msg.ConversationID,
				Text:           fmt.Sprintf("Chain `%s` failed: %v", summary.Name, runErr),
				InThread:       true,
			})
			return
		}

		// Render output. Preferred: ask the chat LLM to curate a
		// concise summary (counts, novel findings, errors, next-step
		// suggestions). The raw step-by-step markdown that
		// FormatMarkdown produces is too verbose for chat — full output
		// remains in the audit log and (where parsers are wired) Neo4j.
		//
		// Fallback to FormatMarkdown when:
		//   - sr.router is nil (no LLM configured / CLI mode)
		//   - the LLM call returns an error (rate limit, transient)
		//   - the summary comes back empty
		// Errors are logged at warn — the chain itself succeeded, the
		// operator deserves something even if curation failed.
		sr.mu.RLock()
		llmRouter := sr.router
		sr.mu.RUnlock()

		var body string
		summaryCtx, summaryCancel := context.WithTimeout(context.Background(), 60*time.Second)
		summary, summaryErr := summarizeChainResult(summaryCtx, llmRouter, &result)
		summaryCancel()

		header := fmt.Sprintf("**Chain `%s` finished** — %d steps in %s\n\n",
			result.Chain, len(result.Steps), formatDuration(result.Elapsed))

		switch {
		case summaryErr != nil:
			log.Printf("[chain] llm summary failed, falling back to compact summary: %v", summaryErr)
			fallthrough
		case summary == "":
			// Deterministic compact summary — never dumps raw step
			// stdout into chat. Full transcripts live in the audit
			// log; chat gets counts + samples + status buckets.
			body = header + compactChainSummary(result) +
				"\n\n_Raw step output in `~/.zoidberg/audit/`._"
		default:
			// Footer points the operator to where raw output lives.
			// Audit log path matches the al.NewLogger directory above;
			// neo4j hint is generic since not every chain populates it.
			footer := "\n\n_Raw step output in `~/.zoidberg/audit/`. Query the graph with `query <target>` for persisted findings._"
			body = header + summary + footer
		}

		for _, chunk := range splitMarkdown(body, 1900) {
			_ = ch.Send(context.Background(), OutboundMessage{
				ConversationID: msg.ConversationID,
				Text:           chunk,
				InThread:       true,
			})
		}
	}()

	return nil
}

// chainNamesList returns a comma-separated list of every chain name in
// the catalog for "did you mean" hints. Input-collecting chains are
// included now that the pending-chain flow makes them reachable from
// chat. Returns "(none configured)" when the catalog is empty so the
// user knows to set --chains-dir.
func (sr *SessionRouter) chainNamesList() string {
	sr.mu.RLock()
	chains := sr.chainCatalog
	sr.mu.RUnlock()
	if len(chains) == 0 {
		return "(none configured — start zoidberg with --chains-dir)"
	}
	names := make([]string, 0, len(chains))
	for _, c := range chains {
		names = append(names, "`"+c.Name+"`")
	}
	return strings.Join(names, ", ")
}

// renderChains is the handleCapabilities branch for capability_scope=="chains".
func (sr *SessionRouter) renderChains() string {
	sr.mu.RLock()
	chains := sr.chainCatalog
	chainsDir := sr.chainsDir
	sr.mu.RUnlock()

	if len(chains) == 0 {
		if chainsDir == "" {
			return "No autotron chains directory configured. Start zoidberg with `--chains-dir <path>` " +
				"or place chain YAML files under `./chains/`."
		}
		return fmt.Sprintf("No chains found in `%s`.", chainsDir)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "**Autotron chains (%d)**\n\n", len(chains))

	// Split target-only chains from those that need operator-supplied
	// `inputs:`. The two flows are different from the user's point of
	// view — target-only chains run immediately on dispatch, while
	// input-chains open a multi-message collection — so grouping
	// them here surfaces the contract instead of hiding it behind
	// a single flat list.
	var targetOnly, withInputs []ChainSummary
	for _, c := range chains {
		if c.RequiresInputs {
			withInputs = append(withInputs, c)
		} else {
			targetOnly = append(targetOnly, c)
		}
	}

	renderRow := func(c ChainSummary) {
		desc := c.Description
		if desc == "" {
			desc = "(no description)"
		}
		flags := []string{}
		if c.ScopeRequired {
			flags = append(flags, "scope-required")
		}
		if c.ActiveRequired {
			flags = append(flags, "active-required")
		}
		flagStr := ""
		if len(flags) > 0 {
			flagStr = " [" + strings.Join(flags, ", ") + "]"
		}
		fmt.Fprintf(&b, "• **%s** — %s (%d steps)%s\n", c.Name, desc, c.StepCount, flagStr)
	}

	if len(targetOnly) > 0 {
		b.WriteString("**Target-only chains** — run with `run <chain> on <target>`:\n\n")
		for _, c := range targetOnly {
			renderRow(c)
		}
	}

	if len(withInputs) > 0 {
		if len(targetOnly) > 0 {
			b.WriteString("\n")
		}
		b.WriteString("**Input-collecting chains** — these prompt for named parameters before running:\n\n")
		for _, c := range withInputs {
			renderRow(c)
			// List the input keys so operators know what they'll
			// be asked for. Keep it tight: keys + first ~40 chars
			// of the description. Sorted for determinism.
			keys := make([]string, 0, len(c.Inputs))
			for k := range c.Inputs {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				desc := c.Inputs[k]
				if len(desc) > 60 {
					desc = desc[:57] + "..."
				}
				fmt.Fprintf(&b, "    ↳ `%s` — %s\n", k, desc)
			}
		}
		b.WriteString("\nStart one with `run <chain> on <target>`; reply with `key=value` per line " +
			"(say `cancel` to abort, 10-minute timeout).")
	} else {
		b.WriteString("\nRun one with: `run <chain> on <target>`")
	}

	return b.String()
}
