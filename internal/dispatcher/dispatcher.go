// Package dispatcher runs autotron chain compositions against a target
// as the deterministic core of chat-mode "scan" / "pentest" engagements.
//
// Why this exists: the legacy chat-mode path spawns a Claude Code
// subprocess with the pentest-investigation-playbook skill (see
// solverrunner.go). Claude drives fieldkit-mcp tools freeform and
// writes findings to a JSONL file that bypasses autotron's parsers,
// scope gates, and graph persistence. Every finding ends up untyped,
// untagged, and unvalidated — the system that autotron was built to
// produce (graph.Finding nodes with severity/parent/dedup wired into
// Neo4j) is unused.
//
// The dispatcher is the replacement entry point. It mirrors
// internal/channel/chains.go::handleChain's Runner setup (Neo4j
// client + audit log + ad-hoc scope from target) but selects the
// chain by mode rather than by user input. Phase 1 is deterministic
// Tier-1 only: pentest → recon-and-scan, recon → recon-basic,
// scan → scan-nuclei. Tier-2 LLM-guided technique/validate chain
// selection ships in a follow-up.
//
// Callers thread events through an OnEvent callback so the dispatcher
// stays decoupled from agent.Event channel ownership; solverrunner
// pumps these into its existing events channel and relayEvents
// surfaces them to chat unchanged.
package dispatcher

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/pkg/audit"
	pkgscope "github.com/ResistanceIsUseless/zoidberg/pkg/scope"
	"github.com/resistanceisuseless/autotron"
	"github.com/resistanceisuseless/autotron/graph"
	"golang.org/x/sync/errgroup"
)

// Config is the dispatcher input. All fields are required except
// Logger (defaults to slog.Default) and OnEvent (defaults to no-op).
type Config struct {
	// Target is the engagement target (host/domain). Used both for
	// chain Run() and to synthesize an ad-hoc scope when no scope
	// file is provided.
	Target string

	// Mode picks the chain composition: "pentest" → recon-and-scan,
	// "recon" → recon-basic, "scan" → scan-nuclei. Anything else
	// falls back to recon-basic with a warning logged.
	Mode string

	// SessionID is propagated to autotron.Runner.ScanRunID so every
	// node and finding written to Neo4j carries the originating
	// zoidberg session for downstream join/query.
	SessionID string

	// ChainsDir is the directory containing chain YAML files
	// (typically autotron/chains). Empty → dispatcher returns an
	// error rather than guessing.
	ChainsDir string

	// AuditDir receives autotron's hash-chained audit log. Empty
	// disables auditing (chain still runs).
	AuditDir string

	// Neo4j carries the bolt URI + creds for graph persistence.
	// When URI is empty or the dial fails, the dispatcher runs the
	// chain without graph persistence (matching handleChain's
	// fail-open behaviour). Operators see a degraded-mode log line.
	Neo4j config.Neo4jConfig

	// ProposeFollowups is the Tier-2 proposer hook. When non-nil
	// and Tier-1 succeeded with a live Neo4j client, the dispatcher
	// gathers Signals from the graph and asks this callback what to
	// run next. The catalog argument is restricted to technique-*
	// and validate-* chains so the proposer can't re-fire Tier-1
	// chains. Returning nil/empty short-circuits Tier 2 cleanly.
	//
	// Implementation contract: this is where solverrunner wires an
	// LLM router. The dispatcher stays LLM-agnostic so unit tests
	// can supply a deterministic stub and integration tests can
	// exercise the executor without burning model tokens.
	ProposeFollowups func(ctx context.Context, signals Signals, catalog Catalog) ([]ChainInvocation, error)

	// MaxFollowups caps the number of Tier-2 chains the executor
	// will run per session. Zero or negative falls back to
	// defaultMaxFollowups (3). The cap protects wall time and
	// budget — without it a chatty proposer could fire every
	// technique chain in the catalog.
	MaxFollowups int

	// MaxTierIterations bounds the LLM-guided follow-up loop. The
	// dispatcher re-gathers signals after each Tier-2 batch
	// completes — capture-derived findings, parser-emitted
	// findings, freshly discovered URLs — and re-invokes the
	// proposer so it can react to evidence the previous iteration
	// produced (e.g. recon → SAML weak-crypto finding → propose
	// validate-shibboleth in the next round).
	//
	// Iteration 1 is "Tier-2", iteration 2 is "Tier-3", etc. We
	// don't expose tier numbers in chain names because the catalog
	// is the same; what differs is the signals snapshot driving
	// each round.
	//
	// Zero or negative falls back to defaultMaxTierIterations (3),
	// which empirically covers the recon → technique → validate →
	// re-validate flow without spiraling. The loop also early-exits
	// when (a) the proposer returns nothing, (b) every proposal is
	// a chain we already ran, or (c) the signals digest didn't
	// change since the prior iteration — that last guard protects
	// against a proposer that stubbornly repeats itself when the
	// graph hasn't grown.
	MaxTierIterations int

	// ApproveFollowups is the optional human-in-the-loop hook that
	// runs between Tier-2 invocation validation and execution. When
	// non-nil, the dispatcher posts the validated picks (with the
	// proposer's reasons) and waits for the callback to return the
	// approved subset by chain name. nil → auto-approve everything
	// (preserves the original fire-and-forget behaviour).
	//
	// Returning an empty slice cleanly skips Tier-2 execution. An
	// error short-circuits Tier-2 with the same non-fatal semantics
	// as a proposer failure: Tier-1 output is preserved, the run is
	// marked successful, and the operator sees the cause as an
	// analysis event.
	//
	// Wired in production by gateway.go to a closure that posts a
	// numbered prompt to the conversation and blocks on the user's
	// next reply (yes/no/index list). Channels without interactive
	// support leave this nil.
	ApproveFollowups func(ctx context.Context, target string, invs []ChainInvocation) ([]string, error)

	// OnEvent receives lifecycle events the dispatcher generates.
	// The caller (e.g. solverrunner) is responsible for pushing
	// these to whatever consumer (agent events channel, websocket,
	// stdout). Called synchronously; do not block here.
	OnEvent func(agent.Event)

	// Logger captures structured progress + errors. Defaults to
	// slog.Default. The autotron Runner uses the same logger so
	// per-step lifecycle (step start, exit, duration) lands in
	// the same stream as dispatcher-level events.
	Logger *slog.Logger
}

// defaultMaxFollowups bounds Tier-2 chain count when the caller
// doesn't override. Three is enough for a typical engagement
// (e.g. jwt + oauth + ssrf-deep against an auth-heavy target)
// without ballooning into a tool-firehose. Adjust via Config.
const defaultMaxFollowups = 3

// defaultMaxTierIterations caps the follow-up re-eval loop when
// Config.MaxTierIterations isn't set. Three iterations is enough
// for the canonical recon → technique → validate → re-validate
// progression without runaway loops. Each iteration also enforces
// MaxFollowups, so the worst-case chain count is
// MaxTierIterations * MaxFollowups (default 3*3=9 follow-up chains)
// per session.
const defaultMaxTierIterations = 3

// Run executes the chain composition selected by cfg.Mode against
// cfg.Target with autotron's Graph (Neo4j) wired for persistence.
// Multiple chains run in parallel via errgroup — every chain shares
// the same Neo4j client, audit log, and session ID, so their outputs
// merge in the graph and downstream queries see one unified picture
// of the engagement.
//
// Blocking semantics: Run blocks until all chains in the composition
// finish or ctx is cancelled. The first error from any chain cancels
// the rest and is returned; remaining chains' partial output is
// preserved in Neo4j (parsers upsert per-step, not per-chain).
//
// Persistence behaviour: when cfg.Neo4j.URI is non-empty and reachable,
// every step with `parser:` set has its stdout fed through the named
// parser and the resulting graph.Finding / nodes / edges are upserted
// into Neo4j tagged with cfg.SessionID. When Neo4j is unreachable,
// chain steps still execute (so the operator gets stdout / audit-log
// evidence) but persistence is skipped — the same fail-open behaviour
// the handleChain path already implements.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Target == "" {
		return fmt.Errorf("dispatcher: target required")
	}
	if cfg.ChainsDir == "" {
		return fmt.Errorf("dispatcher: chains dir required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	emit := cfg.OnEvent
	if emit == nil {
		emit = func(agent.Event) {}
	}

	chainNames := chainsForMode(cfg.Mode, logger)
	if len(chainNames) == 0 {
		return fmt.Errorf("dispatcher: no chains mapped for mode %q", cfg.Mode)
	}

	// Load every Tier-1 chain up-front so a missing/malformed YAML
	// fails fast before we open Neo4j or fire a single byte at the
	// target.
	tier1Chains := make([]invocation, 0, len(chainNames))
	for _, name := range chainNames {
		c, err := autotron.LoadChain(filepath.Join(cfg.ChainsDir, name+".yaml"))
		if err != nil {
			emit(agent.Event{
				Type:      "error",
				Timestamp: time.Now(),
				Data: agent.EventError{
					Message: fmt.Sprintf("dispatcher: load chain %s: %v", name, err),
				},
			})
			return fmt.Errorf("load chain %s: %w", name, err)
		}
		tier1Chains = append(tier1Chains, invocation{name: name, chain: c})
	}

	// Synthesize an ad-hoc scope locked to the target. Same approach
	// as handleChain — chains with scope_required: true execute, and
	// every chain step still runs ValidateTarget against this scope
	// so a misbehaving template can't wander off the host the user
	// named.
	chatScope := pkgscope.FromTarget(cfg.Target)

	// Build ONE shared audit logger and ONE shared graph client used
	// by every chain in the composition (Tier-1 and Tier-2). Sharing
	// the graph client means parser output from parallel chains
	// coalesces into the same Neo4j session — duplicate UpsertFinding
	// calls dedup on finding ID (proven by autotron's integration
	// test).
	var sharedAudit *audit.Logger
	if cfg.AuditDir != "" {
		al, alErr := audit.NewLogger(cfg.AuditDir)
		if alErr == nil {
			sharedAudit = al
			defer al.Close()
		} else {
			logger.Warn("dispatcher: audit logger init failed (non-fatal)", "err", alErr)
		}
	}

	var sharedGraph *graph.Client
	if cfg.Neo4j.URI != "" {
		gctx, gcancel := context.WithTimeout(ctx, 10*time.Second)
		gc, gErr := graph.NewClient(gctx, cfg.Neo4j.URI, cfg.Neo4j.Username, cfg.Neo4j.Password, logger)
		gcancel()
		if gErr != nil {
			logger.Warn("dispatcher: neo4j unavailable, persistence disabled",
				"uri", cfg.Neo4j.URI, "err", gErr)
			emit(agent.Event{
				Type:      "analysis",
				Timestamp: time.Now(),
				Data: agent.EventAnalysis{
					Reason: fmt.Sprintf("dispatcher: neo4j unreachable (%s) — running chains without graph persistence", gErr),
				},
			})
		} else {
			sharedGraph = gc
			defer gc.Close(context.Background())
		}
	}

	// emit is called from multiple goroutines (one per parallel
	// chain). The agent.Event channel sink in solverrunner is
	// already concurrency-safe (non-blocking select + drop), but
	// the test-side OnEvent callbacks here are typically not. Wrap
	// with a mutex so callers get sequential delivery and don't
	// have to repeat the synchronization themselves.
	var emitMu sync.Mutex
	safeEmit := func(ev agent.Event) {
		emitMu.Lock()
		defer emitMu.Unlock()
		emit(ev)
	}

	planNames := make([]string, len(tier1Chains))
	for i, c := range tier1Chains {
		planNames[i] = c.name
	}
	safeEmit(agent.Event{
		Type:      "analysis",
		Timestamp: time.Now(),
		Data: agent.EventAnalysis{
			Reason: fmt.Sprintf("dispatcher tier-1: running %d chains in parallel against %s — %s",
				len(tier1Chains), cfg.Target, strings.Join(planNames, ", ")),
		},
	})

	// === Tier 1: deterministic chain composition ===
	tier1Start := time.Now()
	tier1Err := runChainSet(ctx, tier1Chains, sharedScope{
		scope:     chatScope,
		audit:     sharedAudit,
		graph:     sharedGraph,
		sessionID: cfg.SessionID,
		target:    cfg.Target,
		logger:    logger,
		emit:      safeEmit,
	})
	tier1Elapsed := time.Since(tier1Start)

	if tier1Err != nil {
		safeEmit(agent.Event{
			Type:      "error",
			Timestamp: time.Now(),
			Data: agent.EventError{
				Message: fmt.Sprintf("dispatcher tier-1: composition failed after %s — %v",
					tier1Elapsed.Round(time.Second), tier1Err),
			},
		})
		return tier1Err
	}

	// === Tier 2: LLM-guided technique/validate dispatch ===
	tier2Names, tier2Err := runTier2(ctx, cfg, sharedScope{
		scope:     chatScope,
		audit:     sharedAudit,
		graph:     sharedGraph,
		sessionID: cfg.SessionID,
		target:    cfg.Target,
		logger:    logger,
		emit:      safeEmit,
	})
	// Tier-2 errors are non-fatal: Tier-1 already succeeded and its
	// data is in the graph. We surface the error as an event so the
	// operator sees what happened, but Run still returns success.
	// This keeps the rollout safe — a broken proposer or missing
	// chain catalog doesn't regress to "no scan happened".
	if tier2Err != nil {
		safeEmit(agent.Event{
			Type:      "analysis",
			Timestamp: time.Now(),
			Data: agent.EventAnalysis{
				Reason: fmt.Sprintf("dispatcher tier-2: skipped — %v", tier2Err),
			},
		})
	}

	totalElapsed := time.Since(tier1Start)
	allNames := append(planNames, tier2Names...)
	safeEmit(agent.Event{
		Type:      "session_done",
		Timestamp: time.Now(),
		Data: agent.EventDone{
			Reason: fmt.Sprintf("composition completed in %s (%d chains, graph_persisted=%t): %s",
				totalElapsed.Round(time.Second), len(allNames), sharedGraph != nil, strings.Join(allNames, ", ")),
		},
	})
	return nil
}

// invocation is the internal pairing of chain name + loaded chain
// the executor walks over. ChainInvocation (with Inputs + Reason)
// is the proposer-facing form; we widen here to keep Tier-1 simple
// (no LLM inputs to thread through).
type invocation struct {
	name   string
	chain  autotron.Chain
	inputs map[string]string // Tier-2 only; nil for Tier-1
	reason string            // Tier-2 only; nil for Tier-1
}

// sharedScope bundles the per-Run state every chain executor needs.
// Passing this around instead of 7 args keeps signatures short and
// makes adding new shared fields (e.g. a fleet client) a one-line
// change.
type sharedScope struct {
	scope     *pkgscope.Scope
	audit     *audit.Logger
	graph     *graph.Client
	sessionID string
	target    string
	logger    *slog.Logger
	emit      func(agent.Event)
}

// runChainSet executes a set of chains in parallel with shared
// audit/graph state. Used by both Tier-1 (deterministic composition)
// and Tier-2 (LLM-proposed follow-ups) so behaviour around
// per-step events, scope enforcement, and error aggregation stays
// identical across tiers.
func runChainSet(ctx context.Context, invs []invocation, s sharedScope) error {
	if len(invs) == 0 {
		return nil
	}
	g, gctx := errgroup.WithContext(ctx)
	type chainOutcome struct {
		name string
		err  error
	}
	outcomes := make([]chainOutcome, len(invs))

	for i, inv := range invs {
		i, inv := i, inv
		g.Go(func() error {
			runner := &autotron.Runner{
				Logger:     s.logger.With("chain", inv.name),
				Scope:      s.scope,
				ScanRunID:  s.sessionID,
				AuditLog:   s.audit,
				Graph:      s.graph,
				ApprovalFn: autotron.AutoApproveAll(),
			}
			result, err := runner.Run(gctx, inv.chain, s.target, inv.inputs)
			outcomes[i] = chainOutcome{name: inv.name, err: err}
			for _, sr := range result.Steps {
				if sr.Skipped {
					continue
				}
				s.emit(agent.Event{
					Type:      "tool_started",
					Timestamp: time.Now(),
					Data: agent.EventToolSelected{
						Tool:   sr.Tool,
						Reason: fmt.Sprintf("chain:%s step:%s exit:%d (%s)", inv.name, sr.StepID, sr.ExitCode, sr.Duration.Round(time.Millisecond)),
					},
				})
			}
			return err
		})
	}
	if err := g.Wait(); err != nil {
		var parts []string
		for _, o := range outcomes {
			status := "ok"
			if o.err != nil {
				status = fmt.Sprintf("err=%v", o.err)
			}
			parts = append(parts, fmt.Sprintf("%s:%s", o.name, status))
		}
		return fmt.Errorf("chain set failed — %s", strings.Join(parts, " | "))
	}
	return nil
}

// runTier2 drives the LLM-guided follow-up loop. Iteration 1 is the
// classic "Tier-2" pass: gather signals → propose → validate →
// approve → execute. Subsequent iterations re-read the graph
// (which now contains capture- and parser-derived findings the
// previous iteration produced) and ask the proposer what to do
// next. The loop terminates when any of the early-exit conditions
// fires (see runFollowupIteration's nil-names returns) or when
// the iteration count reaches Config.MaxTierIterations.
//
// Returns the cumulative list of chain names executed across all
// iterations (for the session_done summary) plus the LAST iteration
// error — earlier-iteration errors are surfaced as analysis events
// inline. We keep the return shape unchanged so the call site in
// Run() doesn't have to learn about the loop.
//
// Why Tier-3+ is still a single error return: each iteration is
// independently non-fatal (a proposer hiccup in iteration 2
// shouldn't void iteration 1's chains, which already wrote
// findings to Neo4j). The loop logs every iteration's outcome and
// returns the most recent failure as a summary cause; the
// session_done event surfaces all chains that DID run.
func runTier2(ctx context.Context, cfg Config, s sharedScope) ([]string, error) {
	maxIters := cfg.MaxTierIterations
	if maxIters <= 0 {
		maxIters = defaultMaxTierIterations
	}

	executed := make(map[string]struct{})
	var allNames []string
	var lastErr error
	var prevSignalsHash string

	for iter := 1; iter <= maxIters; iter++ {
		names, sigsHash, stopReason, err := runFollowupIteration(ctx, cfg, s, iter, executed, prevSignalsHash)
		if err != nil {
			// Surface mid-loop failures as analysis events so the
			// operator sees per-iteration causes; keep going only
			// if we haven't recorded any successful iteration yet
			// (i.e. iter 1 failed → no point retrying with the
			// same signals on iter 2). After at least one
			// successful iteration we also stop, because re-
			// hitting the proposer with a known-broken state
			// produces noise rather than findings.
			lastErr = err
			s.emit(agent.Event{
				Type:      "analysis",
				Timestamp: time.Now(),
				Data: agent.EventAnalysis{
					Reason: fmt.Sprintf("dispatcher tier-%d: skipped — %v", iter+1, err),
				},
			})
			break
		}
		allNames = append(allNames, names...)
		for _, n := range names {
			executed[n] = struct{}{}
		}
		if stopReason != "" {
			// Successful exit — the iteration declined to propose
			// (or all proposals were dupes / unchanged signals).
			// Surface the reason for transparency but don't treat
			// it as an error.
			if iter > 1 {
				s.emit(agent.Event{
					Type:      "analysis",
					Timestamp: time.Now(),
					Data: agent.EventAnalysis{
						Reason: fmt.Sprintf("dispatcher tier-%d: loop terminated — %s", iter+1, stopReason),
					},
				})
			}
			break
		}
		prevSignalsHash = sigsHash
	}

	return allNames, lastErr
}

// runFollowupIteration is one pass of the LLM-guided dispatch:
// gather signals → propose → validate → approve → execute. Returns:
//
//   - names:       chains that ran in this iteration (may be empty
//                  even on success when the proposer chose nothing
//                  or every pick was already executed).
//   - sigsHash:    digest of the pre-iteration signals snapshot,
//                  used by the loop driver to detect "graph hasn't
//                  changed since last round, proposer would just
//                  repeat itself" and stop early.
//   - stopReason:  non-empty when the iteration completed cleanly
//                  but the loop should NOT continue (e.g. proposer
//                  empty, all picks were dupes, signals digest
//                  unchanged). Non-error early-exit signal.
//   - err:         iteration-level failure (catalog load, proposer
//                  failure, approval error, or chain execution
//                  failure). The loop driver surfaces these as
//                  analysis events and stops.
//
// `executed` is the set of chain names already run in prior
// iterations of the same Run(). We pre-filter the proposer's
// output against it: re-proposing a chain we already executed is
// almost never useful (re-running validate-shibboleth against the
// same target produces the same finding), and silently dropping
// dupes keeps the operator-visible plan honest.
//
// `prevSigsHash` is the digest from the previous iteration. When
// equal to this iteration's hash, we early-exit because the graph
// hasn't grown — see the loop driver for rationale.
func runFollowupIteration(
	ctx context.Context,
	cfg Config,
	s sharedScope,
	iter int,
	executed map[string]struct{},
	prevSigsHash string,
) (names []string, sigsHash string, stopReason string, err error) {
	if cfg.ProposeFollowups == nil {
		return nil, "", "proposer not wired", nil
	}
	if s.graph == nil {
		return nil, "", "", fmt.Errorf("neo4j unavailable, signals empty")
	}

	cat, err := LoadCatalog(cfg.ChainsDir, "technique-", "validate-")
	if err != nil {
		return nil, "", "", fmt.Errorf("load tier-2 catalog: %w", err)
	}
	if cat.Len() == 0 {
		return nil, "", "", fmt.Errorf("tier-2 catalog empty in %s", cfg.ChainsDir)
	}

	sigCtx, sigCancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	sigs, sigErr := GatherSignals(sigCtx, s.graph, s.target, 50)
	sigCancel()
	if sigErr != nil {
		s.logger.Warn("dispatcher tier-2: partial signals", "iter", iter, "err", sigErr)
	}

	sigsHash = signalsDigest(sigs)
	if iter > 1 && prevSigsHash != "" && sigsHash == prevSigsHash {
		// Graph state identical to last iteration — the proposer
		// would just re-suggest. Stop the loop cleanly.
		return nil, sigsHash, "signals unchanged since previous iteration", nil
	}

	propCtx, propCancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	proposed, perr := cfg.ProposeFollowups(propCtx, sigs, cat)
	propCancel()
	if perr != nil {
		return nil, sigsHash, "", fmt.Errorf("proposer: %w", perr)
	}
	if len(proposed) == 0 {
		return nil, sigsHash, "proposer chose nothing", nil
	}

	// Filter out chains we've already executed in earlier
	// iterations. Note we do this BEFORE selectInvocations so the
	// "dropped" event log distinguishes catalog-validation drops
	// from dedup drops.
	if len(executed) > 0 {
		filtered := proposed[:0]
		for _, p := range proposed {
			if _, dup := executed[p.Name]; dup {
				s.emit(agent.Event{
					Type:      "analysis",
					Timestamp: time.Now(),
					Data: agent.EventAnalysis{
						Reason: fmt.Sprintf("dispatcher tier-%d: skipped duplicate proposal %q (already ran)", iter+1, p.Name),
					},
				})
				continue
			}
			filtered = append(filtered, p)
		}
		proposed = filtered
		if len(proposed) == 0 {
			return nil, sigsHash, "all proposals were duplicates of prior iterations", nil
		}
	}

	maxF := cfg.MaxFollowups
	if maxF <= 0 {
		maxF = defaultMaxFollowups
	}

	invs, dropped := selectInvocations(cat, proposed, maxF)
	for _, d := range dropped {
		s.emit(agent.Event{
			Type:      "analysis",
			Timestamp: time.Now(),
			Data: agent.EventAnalysis{
				Reason: fmt.Sprintf("dispatcher tier-%d: dropped %q — %s", iter+1, d.name, d.reason),
			},
		})
	}
	if len(invs) == 0 {
		return nil, sigsHash, "", fmt.Errorf("all proposed invocations failed validation")
	}

	if cfg.ApproveFollowups != nil {
		viewInvs := make([]ChainInvocation, len(invs))
		for i, inv := range invs {
			viewInvs[i] = ChainInvocation{
				Name:   inv.name,
				Inputs: inv.inputs,
				Reason: inv.reason,
			}
		}
		apprCtx := context.WithoutCancel(ctx)
		approved, aerr := cfg.ApproveFollowups(apprCtx, s.target, viewInvs)
		if aerr != nil {
			return nil, sigsHash, "", fmt.Errorf("approval: %w", aerr)
		}
		approvedSet := make(map[string]struct{}, len(approved))
		for _, n := range approved {
			approvedSet[n] = struct{}{}
		}
		filtered := invs[:0]
		var skippedNames []string
		for _, inv := range invs {
			if _, ok := approvedSet[inv.name]; ok {
				filtered = append(filtered, inv)
			} else {
				skippedNames = append(skippedNames, inv.name)
			}
		}
		invs = filtered
		if len(skippedNames) > 0 {
			s.emit(agent.Event{
				Type:      "analysis",
				Timestamp: time.Now(),
				Data: agent.EventAnalysis{
					Reason: fmt.Sprintf("dispatcher tier-%d: operator declined %d chains — %s",
						iter+1, len(skippedNames), strings.Join(skippedNames, ", ")),
				},
			})
		}
		if len(invs) == 0 {
			return nil, sigsHash, "operator declined all picks", nil
		}
	}

	names = make([]string, len(invs))
	for i, inv := range invs {
		names[i] = inv.name
	}
	planMsg := fmt.Sprintf("dispatcher tier-%d: running %d follow-up chains against %s — %s",
		iter+1, len(invs), s.target, strings.Join(names, ", "))
	s.emit(agent.Event{
		Type:      "analysis",
		Timestamp: time.Now(),
		Data:      agent.EventAnalysis{Reason: planMsg},
	})
	for _, inv := range invs {
		if inv.reason == "" {
			continue
		}
		s.emit(agent.Event{
			Type:      "analysis",
			Timestamp: time.Now(),
			Data: agent.EventAnalysis{
				Reason: fmt.Sprintf("tier-%d reason for %s: %s", iter+1, inv.name, inv.reason),
			},
		})
	}

	if execErr := runChainSet(ctx, invs, s); execErr != nil {
		return names, sigsHash, "", fmt.Errorf("tier-%d execution: %w", iter+1, execErr)
	}
	return names, sigsHash, "", nil
}

// chainsForMode picks the Tier-1 chain composition for the engagement
// mode. Multiple chains run in parallel; their output coalesces in
// the shared Neo4j graph keyed by session ID. The mapping reflects
// the chains currently shipped in autotron/chains:
//
//	pentest      → [recon-and-scan, scan-portscan, recon-urlfinder, recon-uncover]
//	                  recon-and-scan:   subfinder → httpx → katana →
//	                    nuclei (HTTP surface + low+ severity templates)
//	                  scan-portscan:    naabu TCP scan (services beyond
//	                    80/443, fed into future technique chains)
//	                  recon-urlfinder:  passive URL discovery from
//	                    Wayback/CommonCrawl/OTX. URL nodes feed
//	                    Tier-2 Signals.URLs.
//	                  recon-uncover:    Shodan host search via
//	                    projectdiscovery's uncover. Service nodes
//	                    merge with naabu-discovered ones, exposing
//	                    services we couldn't reach but Shodan saw.
//	                    Requires SHODAN_API_KEY in env; degrades
//	                    gracefully (no-op) when unset.
//	pentest-deep → [pentest set] + [recon-deep, recon-deep-crawl]
//	                  recon-deep:       multi-source subdomain
//	                    enumeration (subfinder -all + amass +
//	                    assetfinder), DNS resolution, HTTP probe,
//	                    subscope DNS-takeover candidate detection.
//	                    Catches subdomains the default subfinder
//	                    sources miss.
//	                  recon-deep-crawl: katana depth-3 with JS +
//	                    known-file fuzzing + form extraction
//	                    against the root host. Catches deep-link
//	                    endpoints (/v3/api, /admin/users/{id})
//	                    that depth-2 from recon-and-scan misses.
//	                    Higher wall-time cost; only justified for
//	                    long engagements where Tier-2 budget is
//	                    high enough to fan out on the extra
//	                    discovered URLs.
//	scan         → [scan-nuclei]      (active nuclei only)
//	recon        → [recon-basic]      (passive recon: subfinder → dnsx → httpx)
//
// Why parallel: portscan, urlfinder, uncover, and the recon/scan
// pipeline don't depend on each other's output; running them
// serially multiplies wall time for no benefit. They all write
// into Neo4j tagged with the same session ID, so downstream
// queries see one merged picture of the host's surface.
//
// Anything else falls back to [recon-basic] and logs a warning.
// Tier-2 (LLM-guided technique-* / validate-* dispatch) ships in a
// follow-up turn.
func chainsForMode(mode string, logger *slog.Logger) []string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "pentest":
		return []string{"recon-and-scan", "scan-portscan", "recon-urlfinder", "recon-uncover"}
	case "pentest-deep":
		// Superset of pentest: adds deeper subdomain enumeration
		// (recon-deep) and depth-3 crawl (recon-deep-crawl). All
		// chains parallelize and merge in Neo4j by session ID, so
		// the extra chains don't serialize wall time — they extend
		// it by max(deep-chain runtime) instead of summing.
		return []string{
			"recon-and-scan",
			"scan-portscan",
			"recon-urlfinder",
			"recon-uncover",
			"recon-deep",
			"recon-deep-crawl",
		}
	case "scan":
		return []string{"scan-nuclei"}
	case "recon", "":
		return []string{"recon-basic"}
	case "code_review":
		// code_review uses the solver path (Claude Code + security-audit skill).
		// solverrunner bypasses the dispatcher for this mode, so this case
		// should not be reached in normal operation.
		logger.Warn("dispatcher: code_review reached chain dispatcher unexpectedly — use solver path instead", "mode", mode)
		return []string{}
	default:
		logger.Warn("dispatcher: unknown mode, defaulting to recon-basic", "mode", mode)
		return []string{"recon-basic"}
	}
}

// chainForMode is preserved for backwards compatibility with the
// initial single-chain dispatcher API and test surface. It returns
// the first chain that chainsForMode would emit. New callers should
// use chainsForMode directly.
func chainForMode(mode string, logger *slog.Logger) string {
	names := chainsForMode(mode, logger)
	if len(names) == 0 {
		return "recon-basic"
	}
	return names[0]
}

// envEnabled returns true when ZOIDBERG_DISPATCHER is set to a truthy
// value (1, true, yes). The dispatcher is gated behind this env so
// the freeform-Claude path stays the default during rollout — flip
// the env, restart the bot, run a pentest, compare results, commit
// once we're confident the dispatcher matches or exceeds. Default-off
// also keeps existing operators on the path they know while we
// stabilize the chain dispatcher.
func envEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ZOIDBERG_DISPATCHER"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Enabled is the public form of envEnabled. Callers (solverrunner)
// check this once per Run() to decide whether to delegate here or
// fall through to the Claude Code subprocess.
func Enabled() bool { return envEnabled() }

// droppedInvocation records a proposer-supplied invocation that
// didn't survive validation. Surfaced to the operator via analysis
// events so a flaky proposer is visible (without breaking Tier-2).
type droppedInvocation struct {
	name   string
	reason string
}

// selectInvocations validates each proposed invocation against the
// catalog and applies the per-session cap. Returns the accepted
// invocations in proposer-supplied order plus a parallel list of
// drops with reasons. Extracted from runTier2 so the validation
// rules are unit-testable without a live Neo4j client.
//
// Behaviour:
//   - Unknown chains are dropped with reason "unknown chain".
//   - Missing required inputs are dropped with the validator's
//     own error message.
//   - Empty Name is dropped pre-validate so the catalog lookup
//     doesn't blame "chain not in catalog" for a clearly bad
//     proposer response.
//   - The cap is applied after validation, not before, so a
//     proposer that lists 5 invocations with the first 2 invalid
//     still gets the next 3 valid ones (up to max).
func selectInvocations(cat Catalog, proposed []ChainInvocation, max int) ([]invocation, []droppedInvocation) {
	if max <= 0 {
		max = defaultMaxFollowups
	}
	var (
		accepted []invocation
		dropped  []droppedInvocation
	)
	for _, p := range proposed {
		if len(accepted) >= max {
			break
		}
		if strings.TrimSpace(p.Name) == "" {
			dropped = append(dropped, droppedInvocation{
				name: "<empty>", reason: "empty chain name",
			})
			continue
		}
		if err := cat.Validate(p); err != nil {
			dropped = append(dropped, droppedInvocation{
				name: p.Name, reason: err.Error(),
			})
			continue
		}
		chain, _ := cat.Get(p.Name)
		accepted = append(accepted, invocation{
			name:   p.Name,
			chain:  chain,
			inputs: p.Inputs,
			reason: p.Reason,
		})
	}
	return accepted, dropped
}
