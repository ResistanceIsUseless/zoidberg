package channel

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/health"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/skills"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ── Errors ─────────────────────────────────────────────────────────────────

var (
	ErrChannelNotAllowed = errors.New("channel not in allowlist")
	ErrUserNotAllowed    = errors.New("user not in allowlist")
)

// ── Channel interface ───────────────────────────────────────────────────────

// Channel represents a messaging platform connection.
// Each adapter (Discord, Slack, etc.) implements this interface.
type Channel interface {
	// Name returns the platform identifier ("discord", "slack").
	Name() string

	// Connect authenticates and establishes the platform connection.
	// Blocks until ctx is cancelled or an unrecoverable error occurs.
	// Calls handler for every inbound message.
	Connect(ctx context.Context, handler MessageHandler) error

	// Send delivers a message to the specified conversation.
	Send(ctx context.Context, msg OutboundMessage) error

	// SendTyping shows a typing indicator in the conversation.
	// Returns a cancel function to stop the indicator.
	SendTyping(ctx context.Context, conversationID string) (cancel func())
}

// MessageHandler is called by a Channel adapter for each inbound message.
type MessageHandler func(ctx context.Context, msg InboundMessage)

// ── Message types ───────────────────────────────────────────────────────────

// InboundMessage is the platform-normalized representation of a user message.
type InboundMessage struct {
	Platform        string
	ConversationID  string
	UserID          string
	UserDisplay     string
	Text            string
	IsDirectMessage bool
	ReplyTo         string
}

// OutboundMessage is what the gateway sends back to the platform.
type OutboundMessage struct {
	ConversationID string
	Text           string
	// Blocks is platform-specific rich content (Discord embeds, Slack blocks).
	// If nil, the adapter uses Text as a plain message.
	Blocks   interface{}
	InThread bool
}

// ── Intent classification ───────────────────────────────────────────────────

// ChatIntent represents the conversation LLM's classification of user intent.
type ChatIntent struct {
	// Type classifies the intent. The enum tag constrains the LLM to
	// these exact strings via structured-output schema; anything else
	// triggers a re-prompt or a hard rejection rather than a silent
	// fallthrough to Route's default case.
	Type string `json:"type" enum:"scan,chain,query,control,explain,capabilities,general"`

	// Scan fields
	Target    string `json:"target,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Objective string `json:"objective,omitempty"`

	// Query fields
	QueryType  string `json:"query_type,omitempty"`  // "findings", "status", "cost", "history"
	EntityType string `json:"entity_type,omitempty"` // filter entity type

	// Control fields
	Action string `json:"action,omitempty"` // "pause", "resume", "stop"

	// Explain fields
	FindingRef string `json:"finding_ref,omitempty"`

	// Capabilities fields — narrows what handleCapabilities returns:
	//   "skills"   — list skill catalog (name + description)
	//   "modes"    — list scan modes (bounty/recon/pentest/ctf/code_review)
	//   "doctor"   — full health report (LLM/tools/channels/db)
	//   "sessions" — recent sessions across all conversations
	//   "chains"   — list available autotron chains (deterministic pipelines)
	//   "all"      — short overview of every above category
	// Empty defaults to "all".
	CapabilityScope string `json:"capability_scope,omitempty"`

	// Chain fields — the user wants to run a deterministic autotron
	// pipeline (no agent loop) by name. ChainName is the filename stem
	// of a chain YAML in the configured chains-dir. Target is reused
	// from the scan fields above.
	ChainName string `json:"chain_name,omitempty"`

	// Inputs carries chain-level named parameters collected from the
	// operator via the pending-chain prompt flow (see pending_chain.go).
	// Never populated by the LLM classifier — the json:"-" tag keeps
	// it out of the structured-output schema. Synthesized inside the
	// gateway when a follow-up message completes input collection,
	// then passed into runner.Run as the inputs map.
	Inputs map[string]string `json:"-"`

	// General fields — direct reply for non-scan requests
	Response string `json:"response,omitempty"`
}

// ── Session management ──────────────────────────────────────────────────────

// ManagedSession wraps a running agent with chat-specific state.
type ManagedSession struct {
	SessionID string
	Agent     agent.Runner
	Channel   Channel
	ConvID    string
	Cancel    context.CancelFunc
	StartedBy string
	StartedAt time.Time
}

// ── SessionRouter ───────────────────────────────────────────────────────────

// EventSink receives agent events from channel-triggered scans.
// Used by the webui to display live scan activity from Discord/Slack/iMessage.
type EventSink func(ev agent.Event, sessionID string)

// ScanLifecycleSink receives notifications when channel scans start/stop.
type ScanLifecycleSink func(ms *ManagedSession)

// SessionRouter maps platform conversations to Zoidberg agent sessions.
type SessionRouter struct {
	db       *store.Store
	writer   *store.Writer
	registry *tools.Registry
	runner   *tools.Runner
	parser   *tools.ParserEngine
	router   *llm.Router
	cfg      *config.Config

	mu        sync.RWMutex
	active    map[string]*ManagedSession // key: "platform:conversationID"
	// lastTargetByConv remembers the last sanitized target used in
	// each conversation so follow-up messages like "continue with the
	// vuln testing" can re-use it without the operator re-typing the
	// hostname. Key matches sr.active ("platform:conversationID").
	// Populated on every successful Validate in startScan/handleChain;
	// never expired (memory is tiny — one string per channel).
	lastTargetByConv map[string]string
	// pendingChains holds in-flight chain-input-collection state per
	// conversation. When `handleChain` is called for a chain with
	// declared Inputs and none provided, we register an entry here,
	// prompt the operator for the required keys, and route subsequent
	// inbound messages from the same conversation into a parser that
	// fills the missing values. Once complete (or cancelled), the
	// entry is removed. Same key format as sr.active.
	pendingChains map[string]*pendingChainState

	// pendingApprovals holds in-flight Tier-2 approval prompts per
	// conversation. Registered by buildApprovalCallback (solverrunner
	// glue) when the dispatcher reaches its post-validation gate, and
	// consumed by tryConsumePendingApproval on the next inbound
	// message from the same conversation. Same key format as
	// sr.active and sr.pendingChains.
	//
	// Keyed separately from pendingChains because a conversation can
	// theoretically have one of each in flight (chain awaiting inputs
	// + a different scan awaiting Tier-2 approval), though in practice
	// the gateway serializes per-conversation work.
	pendingApprovals map[string]*pendingApprovalState
	eventSink     EventSink         // optional: receives copies of agent events
	scanStartSink ScanLifecycleSink // optional: called when a scan starts
	scanStopSink  ScanLifecycleSink // optional: called when a scan completes

	// skills is the loaded skill catalog. Populated via SetSkills() at
	// agent-mode startup. The chat handler injects this list into the
	// classifyIntent system prompt so the LLM knows what's available,
	// and renders it on demand via handleCapabilities.
	//
	// Only frontmatter (name+description) is held here; full skill
	// bodies are loaded lazily by skills.Skill.LoadBody() when a skill
	// is actually executed. This keeps the chat-mode prompt budget
	// constant regardless of how many skills are installed.
	skills []skills.Skill

	// dbPath is needed by the doctor handler to open the DB read-only.
	// Set via SetDBPath(); empty falls back to the default path inside
	// health.Check.
	dbPath string

	// version is the zoidberg build version string used by renderDoctor.
	// Set via SetVersion(); empty renders as "unknown". Sourced from
	// `const version` in cmd/zoidberg/main.go so chat-mode and CLI
	// doctor agree on the build identity.
	version string

	// chainsDir is the directory autotron chain YAML files live in.
	// Set via SetChainsDir(); empty disables the "run <chain>" intent
	// (the classifier won't see any chains in its prompt and the chain
	// handler will refuse to dispatch). The directory itself is also
	// referenced by handleChain when loading the full chain definition
	// from disk.
	chainsDir string

	// chainCatalog is the cached list of chain summaries built from
	// chainsDir at SetChainsDir time. We parse YAML headers once at
	// startup so the per-message classifier prompt and the
	// handleCapabilities renderer can both read it without re-scanning
	// the filesystem on every Discord message.
	chainCatalog []ChainSummary
}

// NewSessionRouter creates a SessionRouter with all dependencies wired.
func NewSessionRouter(
	db *store.Store,
	writer *store.Writer,
	registry *tools.Registry,
	runner *tools.Runner,
	parser *tools.ParserEngine,
	router *llm.Router,
	cfg *config.Config,
) *SessionRouter {
	return &SessionRouter{
		db:       db,
		writer:   writer,
		registry: registry,
		runner:   runner,
		parser:   parser,
		router:   router,
		cfg:      cfg,
		active:   make(map[string]*ManagedSession),
		lastTargetByConv: make(map[string]string),
		pendingChains:    make(map[string]*pendingChainState),
		pendingApprovals: make(map[string]*pendingApprovalState),
	}
}

// SetEventSink sets a callback that receives copies of all agent events from
// channel-triggered scans. Used to bridge events to the webui dashboard.
func (sr *SessionRouter) SetEventSink(sink EventSink) {
	sr.mu.Lock()
	defer sr.mu.Unlock()
	sr.eventSink = sink
}

// SetScanLifecycleSinks sets callbacks for scan start/stop events.
// Used by the webui to track active channel scans on the dashboard.
func (sr *SessionRouter) SetScanLifecycleSinks(onStart, onStop ScanLifecycleSink) {
	sr.mu.Lock()
	defer sr.mu.Unlock()
	sr.scanStartSink = onStart
	sr.scanStopSink = onStop
}

// SetSkills installs the loaded skill catalog. Call this once at agent-
// mode startup, after skills.LoadSkills() returns. The catalog is used
// by classifyIntent (to inform the LLM what's available) and by
// handleCapabilities (to render the skills list on demand).
//
// Safe to call before or after Connect(); takes effect immediately.
func (sr *SessionRouter) SetSkills(loaded []skills.Skill) {
	sr.mu.Lock()
	defer sr.mu.Unlock()
	sr.skills = loaded
}

// SetDBPath records the database path so the chat-mode doctor handler
// can open the DB read-only for its database section. Optional — if
// empty, health.Check uses its default ("zoidberg.db").
func (sr *SessionRouter) SetDBPath(path string) {
	sr.mu.Lock()
	defer sr.mu.Unlock()
	sr.dbPath = path
}

// SetVersion records the zoidberg build version for renderDoctor. Call
// once at startup with the same `const version` the CLI uses so the
// chat-mode doctor reports the live build, not a hardcoded constant.
func (sr *SessionRouter) SetVersion(v string) {
	sr.mu.Lock()
	defer sr.mu.Unlock()
	sr.version = v
}

// SetChainsDir installs the autotron chains directory and rebuilds the
// chain catalog. Pass the empty string to clear it (chains intent will
// refuse to dispatch). Catalog parsing failures are logged inside
// loadChainCatalog and never returned — a single bad chain file must
// not break chat-mode startup.
//
// Call once at agent-mode startup, after resolveAutotronChainsDir.
func (sr *SessionRouter) SetChainsDir(dir string) {
	catalog := loadChainCatalog(dir)
	sr.mu.Lock()
	defer sr.mu.Unlock()
	sr.chainsDir = dir
	sr.chainCatalog = catalog
}

// ChainCatalog returns a snapshot of the current chain catalog. Used by
// tests and by the doctor renderer.
func (sr *SessionRouter) ChainCatalog() []ChainSummary {
	sr.mu.RLock()
	defer sr.mu.RUnlock()
	out := make([]ChainSummary, len(sr.chainCatalog))
	copy(out, sr.chainCatalog)
	return out
}

// ActiveSessions returns a snapshot of currently running channel-triggered scans.
func (sr *SessionRouter) ActiveSessions() []*ManagedSession {
	sr.mu.RLock()
	defer sr.mu.RUnlock()
	sessions := make([]*ManagedSession, 0, len(sr.active))
	for _, ms := range sr.active {
		sessions = append(sessions, ms)
	}
	return sessions
}

// Route handles an inbound message: authorize → classify intent → dispatch.
func (sr *SessionRouter) Route(ctx context.Context, ch Channel, msg InboundMessage) {
	if err := sr.authorize(ch, msg); err != nil {
		log.Printf("[channel] Unauthorized message from %s in %s: %v", msg.UserID, msg.ConversationID, err)
		return
	}

	// Tier-2 approval prompts take precedence over both pending
	// chain-input collection and intent classification: the operator
	// is replying to a "approve these follow-ups?" question we just
	// posted, not starting a new chain. Auto-decline on TTL is
	// handled inside the dispatcher's ApproveFollowups goroutine,
	// not here.
	if sr.tryConsumePendingApproval(ctx, ch, msg) {
		return
	}

	// If this conversation has a pending chain-input collection,
	// route the message into the collector first. It consumes
	// key=value replies, handles "cancel", and re-enters handleChain
	// once the required inputs are filled. Returning true means the
	// message was handled — skip the normal classifier so a partial
	// "url=https://…" line doesn't get LLM-classified as "general".
	if sr.tryConsumePendingChain(ctx, ch, msg) {
		return
	}

	stopTyping := ch.SendTyping(ctx, msg.ConversationID)
	intent, err := sr.classifyIntent(ctx, ch, msg)
	stopTyping()
	if err != nil {
		log.Printf("[channel] Intent classification failed: %v", err)
		_ = ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           sr.helpText(),
		})
		return
	}

	switch intent.Type {
	case "scan":
		if err := sr.startScan(ctx, ch, msg, *intent); err != nil {
			log.Printf("[channel] startScan failed: %v", err)
		}
	case "chain":
		if err := sr.handleChain(ctx, ch, msg, *intent); err != nil {
			log.Printf("[channel] handleChain failed: %v", err)
		}
	case "query":
		if err := sr.handleQuery(ctx, ch, msg, *intent); err != nil {
			log.Printf("[channel] handleQuery failed: %v", err)
		}
	case "control":
		if err := sr.handleControl(ctx, ch, msg, *intent); err != nil {
			log.Printf("[channel] handleControl failed: %v", err)
		}
	case "capabilities":
		if err := sr.handleCapabilities(ctx, ch, msg, *intent); err != nil {
			log.Printf("[channel] handleCapabilities failed: %v", err)
		}
	case "explain":
		if err := sr.handleExplain(ctx, ch, msg, *intent); err != nil {
			log.Printf("[channel] handleExplain failed: %v", err)
		}
	case "general":
		reply := intent.Response
		if reply == "" {
			// LLM didn't fill a response — fall back to the
			// capabilities overview so users always learn something
			// instead of a "try scan" dead-end.
			reply = sr.helpText()
		}
		_ = ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           reply,
		})
	default:
		_ = ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           sr.helpText(),
		})
	}
}

// helpText returns a short capabilities overview used as a fallback
// whenever the router can't classify the user's intent. Replaces the
// previous "Try: scan example.com" message that hid every other
// capability behind a single example.
func (sr *SessionRouter) helpText() string {
	sr.mu.RLock()
	skillCount := len(sr.skills)
	chainCount := len(sr.chainCatalog)
	sr.mu.RUnlock()

	var b strings.Builder
	b.WriteString("Hi — I'm Zoidberg, an autonomous security recon agent. Here's what you can ask me:\n\n")
	b.WriteString("• **Run a scan** — e.g. `scan example.com for vulnerabilities` (modes: bounty, recon, pentest, pentest-deep, ctf, code_review)\n")
	if chainCount > 0 {
		fmt.Fprintf(&b, "• **Run a chain** — e.g. `portscan 10.0.0.0/24`, `recon example.com`, `run scan-nuclei on https://x.com` (%d chains available; ask `what chains do you have`)\n", chainCount)
	}
	b.WriteString("• **Check status** — `status`, `cost`, or `findings` for the active scan\n")
	b.WriteString("• **Control a scan** — `pause` or `stop`\n")
	if skillCount > 0 {
		fmt.Fprintf(&b, "• **List skills** — `what skills do you have` (%d installed)\n", skillCount)
	} else {
		b.WriteString("• **List skills** — `what skills do you have` (none installed)\n")
	}
	b.WriteString("• **List modes** — `what modes do you support`\n")
	b.WriteString("• **Health check** — `doctor`, `are you healthy`, or `what's broken`\n")
	b.WriteString("• **LLM probe** — `probe llm`, `test the providers`, or `are LLMs working` (live API calls)\n")
	b.WriteString("• **Recent sessions** — `list recent scans` or `show history`\n")
	return b.String()
}

// resolveTarget returns intentTarget when the classifier extracted
// one; otherwise it falls back to the last target used in this
// conversation. Lets follow-ups like "continue with vuln scanning"
// work without forcing the operator to re-type the host every
// message. Returns "" if neither is set.
func (sr *SessionRouter) resolveTarget(platform, conv, intentTarget string) string {
	if strings.TrimSpace(intentTarget) != "" {
		return intentTarget
	}
	sr.mu.RLock()
	defer sr.mu.RUnlock()
	return sr.lastTargetByConv[platform+":"+conv]
}

// rememberTarget caches the sanitized target so the next message in
// this conversation can re-use it via resolveTarget. No-op for blank.
func (sr *SessionRouter) rememberTarget(platform, conv, sanitized string) {
	if strings.TrimSpace(sanitized) == "" {
		return
	}
	sr.mu.Lock()
	sr.lastTargetByConv[platform+":"+conv] = sanitized
	sr.mu.Unlock()
}

// targetHint extends an "Invalid target" message with a contextual
// hint when nothing was extracted AND nothing was previously cached.
// Prevents the silent "empty target" UX where the operator can't
// tell whether the bot forgot context or never had it.
func (sr *SessionRouter) targetHint(platform, conv, intentTarget string) string {
	if strings.TrimSpace(intentTarget) != "" {
		return ""
	}
	sr.mu.RLock()
	prev := sr.lastTargetByConv[platform+":"+conv]
	sr.mu.RUnlock()
	if prev != "" {
		return ""
	}
	return " — try `scan example.com` to set a target for this conversation."
}

// startScan validates the target, creates a session, spawns the agent loop,
// and starts the event relay goroutine.
func (sr *SessionRouter) startScan(ctx context.Context, ch Channel, msg InboundMessage, intent ChatIntent) error {
	target := sr.resolveTarget(ch.Name(), msg.ConversationID, intent.Target)
	sanitized, err := ValidateTarget(target)
	if err != nil {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Invalid target: %s%s", err, sr.targetHint(ch.Name(), msg.ConversationID, intent.Target)),
		})
	}
	sr.rememberTarget(ch.Name(), msg.ConversationID, sanitized)

	mode := intent.Mode
	if mode == "" {
		mode = sr.cfg.Agent.DefaultMode
	}
	objective := intent.Objective
	if objective == "" {
		objective = fmt.Sprintf("comprehensive %s analysis of %s", mode, sanitized)
	}

	key := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)

	// Single-lock dedup + concurrency check. The previous RLock-then-Lock
	// split was a TOCTOU race: two concurrent inbound messages could both
	// pass the existence check, both create a session, and the second
	// goroutine's managed entry would overwrite the first — leaking the
	// first scan's lifecycle (no stop sink, untrackable). We hold the
	// write lock for the whole reservation so concurrent dupes serialize.
	sr.mu.Lock()
	if existing, hasExisting := sr.active[key]; hasExisting {
		sr.mu.Unlock()
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text: fmt.Sprintf("A scan is already running in this conversation (session `%s`). "+
				"Say `stop` to cancel it first, or wait for it to complete.", shortID(existing.SessionID, 8)),
		})
	}
	platformCfg := sr.platformConfig(ch.Name())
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
			Text:           fmt.Sprintf("Maximum concurrent scans (%d) reached. Please wait for one to finish.", platformCfg.MaxConcurrent),
		})
	}

	// Reserve the slot before any DB / agent setup so a slow CreateSession
	// can't admit a second concurrent dupe through the door we just locked.
	// We use a placeholder ManagedSession that the goroutine fills in.
	placeholder := &ManagedSession{
		Channel:   ch,
		ConvID:    msg.ConversationID,
		StartedBy: msg.UserID,
		StartedAt: time.Now(),
	}
	sr.active[key] = placeholder
	sr.mu.Unlock()

	// Create session in store.
	sessionID, err := sr.db.CreateSession(sanitized, mode, objective)
	if err != nil {
		// Roll back the placeholder reservation on failure.
		sr.mu.Lock()
		if sr.active[key] == placeholder {
			delete(sr.active, key)
		}
		sr.mu.Unlock()
		return fmt.Errorf("create session: %w", err)
	}

	// Tag the session with its conversation key so renderRecentSessions
	// can scope history per-channel and avoid cross-conversation leaks.
	if err := sr.db.SetSessionConversationKey(sessionID, key); err != nil {
		// Non-fatal: history will fall back to global view for this session.
		log.Printf("[gateway] SetSessionConversationKey: %v", err)
	}

	// Chat-mode scans run through the solver (Claude Code with bash +
	// skills + fieldkit-mcp), wrapped in an agent.Runner adapter so the
	// rest of this function — relayEvents, lifecycle hooks, done summary
	// — keeps working without changes. The legacy agent loop is still
	// reachable from CLI via `zoidberg run`; chat-mode no longer touches
	// it. See docs/INVESTIGATION_MODE_DESIGN_2026-05.md for the why.
	sr.mu.RLock()
	skillCatalog := sr.skills
	sr.mu.RUnlock()
	auditDir := defaultAuditDir() // resolves to ~/.zoidberg/audit
	// chainsDir feeds preflight (recon-basic). Empty disables; the
	// solverrunner treats empty as "cold start" via preflight.Prepare.
	sr.mu.RLock()
	chainsDir := sr.chainsDir
	sr.mu.RUnlock()
	ag := newSolverRunner(sanitized, mode, objective, sr.cfg,
		skillCatalog, auditDir, chainsDir, sr.router, nil /* default slog */)

	// Wire the Tier-2 human-in-the-loop approval gate when the
	// engagement mode + env policy say to ask. Default-on for
	// `pentest`; `recon` stays autonomous (passive, low-cost).
	// `ZOIDBERG_INTERACTIVE=0` forces off; `=1` forces on for any
	// mode. Setting nil leaves the dispatcher in legacy
	// auto-approve behaviour for non-Discord/iMessage channels and
	// for tests.
	if shouldAskApproval(mode) {
		ag.SetApproveFn(sr.buildApprovalCallback(ch, msg.ConversationID))
	}

	runCtx, cancel := context.WithCancel(ctx)

	// Promote placeholder to fully-populated managed session.
	sr.mu.Lock()
	placeholder.SessionID = sessionID
	placeholder.Agent = ag
	placeholder.Cancel = cancel
	managed := placeholder
	startSink := sr.scanStartSink
	stopSink := sr.scanStopSink
	sr.mu.Unlock()

	// Notify scan lifecycle sink (webui active-scans tracking).
	if startSink != nil {
		startSink(managed)
	}

	// Spawn event relay.
	go sr.relayEvents(runCtx, managed)

	// Spawn agent loop.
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

		if runErr := ag.Run(runCtx, sessionID); runErr != nil {
			if !errors.Is(runErr, context.Canceled) {
				log.Printf("[channel] Agent loop error for session %s: %v", shortID(sessionID, 8), runErr)
			}
		}

		// Send done summary.
		session, dbErr := sr.db.GetSession(sessionID)
		if dbErr != nil {
			return
		}
		counts, _ := sr.db.GetEntityCounts(sessionID)
		findings, _ := sr.db.GetAllFindings(sessionID)
		elapsed := time.Since(managed.StartedAt)
		summary := FormatDoneSummary(session, findings, counts, elapsed, sr.cfg.GraphStore.Neo4j)
		_ = ch.Send(context.Background(), OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           summary,
			InThread:       true,
		})
	}()

	return ch.Send(ctx, OutboundMessage{
		ConversationID: msg.ConversationID,
		Text: fmt.Sprintf("Starting **%s** scan on `%s`. I'll post updates here as findings come in.",
			mode, sanitized),
		InThread: true,
	})
}

// relayEvents reads from the agent Events channel and forwards significant
// events to the messaging platform. findings_new events are batched over 5s.
func (sr *SessionRouter) relayEvents(ctx context.Context, ms *ManagedSession) {
	var (
		batchTimer *time.Timer
		batchCount int
		batchStart time.Time
		batchTypes = make(map[string]int)
	)

	flushBatch := func() {
		if batchCount == 0 {
			return
		}
		parts := make([]string, 0, len(batchTypes))
		for t, c := range batchTypes {
			parts = append(parts, fmt.Sprintf("%d %s", c, t))
		}
		// Pull the actual finding rows inserted during this batch
		// window so the Discord/Slack message carries something
		// actionable instead of "Found 1 new findings: 1 vuln".
		// We filter by CreatedAt >= batchStart so we don't replay
		// the full session history every time a batch fires.
		header := fmt.Sprintf("Found %d new finding(s): %s", batchCount, strings.Join(parts, ", "))
		body := formatBatchedFindings(sr.db, ms.SessionID, batchStart)
		text := header
		if body != "" {
			text = header + "\n" + body
		}
		_ = ms.Channel.Send(ctx, OutboundMessage{
			ConversationID: ms.ConvID,
			Text:           text,
			InThread:       true,
		})
		batchCount = 0
		batchTypes = make(map[string]int)
		batchStart = time.Time{}
	}

	for {
		select {
		case <-ctx.Done():
			if batchTimer != nil {
				batchTimer.Stop()
			}
			flushBatch()
			return

		case ev, ok := <-ms.Agent.EventsChan():
			if !ok {
				flushBatch()
				return
			}

			// Forward to event sink (webui) if configured.
			sr.mu.RLock()
			sink := sr.eventSink
			sr.mu.RUnlock()
			if sink != nil {
				sink(ev, ms.SessionID)
			}

			if ev.Type == "findings_new" {
				d, ok := ev.Data.(agent.EventFindingsNew)
				if ok && d.Count > 0 {
					batchCount += d.Count
					for t, c := range d.Types {
						batchTypes[t] += c
					}
					if batchTimer == nil {
						// Anchor batchStart slightly in the past so
						// findings inserted concurrently with the
						// event delivery (clock skew, DB commit lag)
						// still get picked up by the time-window
						// filter in flushBatch.
						batchStart = time.Now().Add(-2 * time.Second)
						batchTimer = time.AfterFunc(5*time.Second, func() {
							flushBatch()
							batchTimer = nil
						})
					}
				}
				continue
			}

			outMsg := FormatEvent(ev, ms.ConvID)
			if outMsg == nil {
				continue
			}
			if sendErr := ms.Channel.Send(ctx, *outMsg); sendErr != nil {
				log.Printf("[channel] Send failed for event %s: %v", ev.Type, sendErr)
			}
		}
	}
}

// handleQuery answers questions about findings from an active or past
// session. If a scan is currently running in this conversation, that
// session is used. Otherwise we fall back to the most recent session
// recorded for the same conversation_key — so users can still ask
// "show findings" / "what was the cost" / "list subdomains" after a
// scan has completed. Cross-conversation isolation is preserved
// because ListSessionsByConversation filters by the same
// "platform:conversationID" key the live map is indexed on.
func (sr *SessionRouter) handleQuery(ctx context.Context, ch Channel, msg InboundMessage, intent ChatIntent) error {
	key := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)
	sr.mu.RLock()
	managed, live := sr.active[key]
	sr.mu.RUnlock()

	var (
		session *store.Session
		banner  string
	)

	if live {
		s, err := sr.db.GetSession(managed.SessionID)
		if err != nil {
			return ch.Send(ctx, OutboundMessage{
				ConversationID: msg.ConversationID,
				Text:           "Could not retrieve session data.",
			})
		}
		session = s
	} else {
		// No live scan — look up the most recent past session in this
		// conversation so the user can still ask about it.
		sessions, err := sr.db.ListSessionsByConversation(key, 1)
		if err != nil {
			return ch.Send(ctx, OutboundMessage{
				ConversationID: msg.ConversationID,
				Text:           fmt.Sprintf("Could not look up past scans: %v", err),
			})
		}
		if len(sessions) == 0 {
			return ch.Send(ctx, OutboundMessage{
				ConversationID: msg.ConversationID,
				Text:           "No scans in this conversation yet. Start one with: `scan example.com for vulnerabilities`",
			})
		}
		session = &sessions[0]
		banner = fmt.Sprintf("*(showing results from your last scan: `%s`, %s %s ago)*\n\n",
			session.Target, pastScanVerb(session.Status), formatDuration(time.Since(session.UpdatedAt)))
	}

	switch intent.QueryType {
	case "status":
		if live {
			elapsed := time.Since(managed.StartedAt)
			return ch.Send(ctx, OutboundMessage{
				ConversationID: msg.ConversationID,
				Text: fmt.Sprintf("Session `%s`: target=%s, mode=%s, iteration=%d, elapsed=%s, cost=$%.4f",
					shortID(session.ID, 8), session.Target, session.Mode, session.Iteration,
					formatDuration(elapsed), session.TotalCost),
			})
		}
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text: fmt.Sprintf("Session `%s`: target=%s, mode=%s, status=%s, iterations=%d, finished %s ago, cost=$%.4f",
				shortID(session.ID, 8), session.Target, session.Mode, session.Status, session.Iteration,
				formatDuration(time.Since(session.UpdatedAt)), session.TotalCost),
		})

	case "cost":
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           banner + fmt.Sprintf("Session cost: $%.4f (%d tokens)", session.TotalCost, session.TotalTokens),
		})

	default: // "findings", "history", or unspecified
		// If the user asked for a specific entity type ("show me only
		// the subdomains"), show the values directly instead of the
		// per-type count summary. The classifier sets EntityType to
		// the canonical entity name (subdomain, ip, url, …).
		if intent.EntityType != "" {
			values, err := sr.db.GetFindingValues(session.ID, intent.EntityType, 50)
			if err != nil {
				return ch.Send(ctx, OutboundMessage{
					ConversationID: msg.ConversationID,
					Text:           fmt.Sprintf("Couldn't list %s findings: %v", intent.EntityType, err),
				})
			}
			if len(values) == 0 {
				return ch.Send(ctx, OutboundMessage{
					ConversationID: msg.ConversationID,
					Text:           banner + fmt.Sprintf("No %s findings recorded for `%s`.", intent.EntityType, session.Target),
				})
			}
			var sb strings.Builder
			sb.WriteString(banner)
			fmt.Fprintf(&sb, "**%d %s findings for `%s`** (showing up to 50):\n```\n",
				len(values), intent.EntityType, session.Target)
			for _, v := range values {
				sb.WriteString(v)
				sb.WriteString("\n")
			}
			sb.WriteString("```")
			return ch.Send(ctx, OutboundMessage{
				ConversationID: msg.ConversationID,
				Text:           sb.String(),
			})
		}

		counts, err := sr.db.GetEntityCounts(session.ID)
		if err != nil || len(counts) == 0 {
			// DB path yielded nothing. Precedence is now:
			//   Neo4j (autotron graph) → findings.jsonl (legacy playbook path).
			// The dispatcher path writes structured findings to the
			// autotron graph via parsers; the legacy Claude Code
			// playbook path writes to $AUDIT_DIR/findings.jsonl.
			// Both need to render here so "show findings" works
			// regardless of which engagement path produced the data.
			// We prefer the graph because it carries structured
			// severity / confidence / tool / asset linkage; the JSONL
			// fallback only has what the playbook serialized.
			neo4jFindings := readFindingsFromNeo4j(ctx, sr.cfg.GraphStore.Neo4j, session.Target, 25)
			source := "neo4j (autotron graph)"
			findings := neo4jFindings
			if len(findings) == 0 {
				findings = readFindingsJSONLForTarget(defaultAuditDir(), session.Target, session.ID)
				source = "findings.jsonl (legacy playbook)"
			}
			if len(findings) > 0 {
				sortBySeverity(findings)
				var sb strings.Builder
				sb.WriteString(banner)
				fmt.Fprintf(&sb, "**%d finding(s) for `%s`** (source: %s):\n",
					len(findings), session.Target, source)
				const maxShown = 12
				for i, f := range findings {
					if i >= maxShown {
						fmt.Fprintf(&sb, "…and %d more\n", len(findings)-maxShown)
						break
					}
					sb.WriteString(formatFindingLine(f))
					sb.WriteString("\n")
				}
				return ch.Send(ctx, OutboundMessage{
					ConversationID: msg.ConversationID,
					Text:           sb.String(),
				})
			}
			emptyMsg := "No findings recorded for this scan."
			if live {
				emptyMsg = "No findings yet — scan is still running."
			}
			return ch.Send(ctx, OutboundMessage{
				ConversationID: msg.ConversationID,
				Text:           banner + emptyMsg,
			})
		}

		// Pull the actual finding rows so the renderer can include
		// sample values (top secrets, top misconfigs, top subdomains)
		// instead of just per-type counts. Best-effort — if the load
		// fails, the renderer falls back to a count-only view.
		findings, _ := sr.db.GetAllFindings(session.ID)
		body := renderFindingsSummary(session, findings, counts)
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           banner + body,
		})
	}
}

// pastScanVerb maps a session's terminal status to a past-tense verb
// for the fallback banner ("completed 2h ago", "cancelled 5m ago").
// Unknown/in-flight statuses fall through to "ended" so we never
// produce empty strings.
func pastScanVerb(status string) string {
	switch status {
	case "done", "completed", "succeeded":
		return "completed"
	case "cancelled", "canceled":
		return "cancelled"
	case "failed", "error":
		return "failed"
	case "stopped":
		return "stopped"
	default:
		return "ended"
	}
}

// handleCapabilities answers "what can you do?" questions. Switches on
// CapabilityScope to render skills, modes, doctor, sessions, or an
// overview. All output is markdown formatted for Discord/Slack.
//
// This is the chat-mode equivalent of the CLI `doctor` and `run --help`
// — without it, users had no way to discover what skills were installed
// or what modes the agent supports beyond "scan".
func (sr *SessionRouter) handleCapabilities(ctx context.Context, ch Channel, msg InboundMessage, intent ChatIntent) error {
	scope := intent.CapabilityScope
	if scope == "" {
		scope = "all"
	}

	var text string
	switch scope {
	case "skills":
		text = sr.renderSkills()
	case "modes":
		text = renderModes()
	case "doctor":
		text = sr.renderDoctor()
	case "llm":
		text = sr.renderLLMProbe(ctx)
	case "sessions":
		text = sr.renderRecentSessions(fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID))
	case "chains":
		text = sr.renderChains()
	case "all":
		// Compact overview — section headings only, no full doctor probe
		// (which hits the network). Users can drill in afterwards.
		var b strings.Builder
		b.WriteString(sr.helpText())
		b.WriteString("\n")
		b.WriteString(sr.renderSkillsCompact())
		text = b.String()
	default:
		text = fmt.Sprintf("Unknown capability scope: %q. Try one of: skills, modes, doctor, llm, sessions, chains, all.", scope)
	}

	return ch.Send(ctx, OutboundMessage{
		ConversationID: msg.ConversationID,
		Text:           text,
	})
}

// renderSkills returns a markdown-formatted skill catalog.
func (sr *SessionRouter) renderSkills() string {
	sr.mu.RLock()
	loaded := sr.skills
	sr.mu.RUnlock()

	if len(loaded) == 0 {
		return "No skills are currently installed. Skills live in `skills/<name>/SKILL.md` and are loaded at startup."
	}

	var b strings.Builder
	fmt.Fprintf(&b, "**Installed skills (%d)**\n\n", len(loaded))
	for _, s := range loaded {
		desc := s.Description
		if desc == "" {
			desc = "(no description)"
		}
		fmt.Fprintf(&b, "• **%s** — %s\n", s.Name, desc)
	}
	b.WriteString("\n_Skills are guidance docs the agent consults during scans — they are not directly invokable from chat. " +
		"To run a skill standalone, use `zoidberg run <skill>` from a shell._\n")
	return b.String()
}

// renderSkillsCompact returns a one-line-per-skill summary, used in the
// "all" overview where space is tight. Truncates long descriptions.
func (sr *SessionRouter) renderSkillsCompact() string {
	sr.mu.RLock()
	loaded := sr.skills
	sr.mu.RUnlock()

	if len(loaded) == 0 {
		return ""
	}

	var b strings.Builder
	fmt.Fprintf(&b, "**Skills available** (%d): ", len(loaded))
	names := make([]string, 0, len(loaded))
	for _, s := range loaded {
		names = append(names, fmt.Sprintf("`%s`", s.Name))
	}
	b.WriteString(strings.Join(names, ", "))
	b.WriteString("\n")
	return b.String()
}

// renderModes lists the supported scan modes with short descriptions.
// Modes are hardcoded to match the validModes set in classifyIntent.
func renderModes() string {
	return "**Scan modes**\n\n" +
		"• **recon** — passive reconnaissance and attack-surface mapping (default)\n" +
		"• **bounty** — bug-bounty oriented; aggressive recon plus light vuln checks\n" +
		"• **pentest** — full active scanning (requires `active_enabled: true` in scope)\n" +
		"• **ctf** — challenge-style; assumes a single in-scope target with a known goal\n" +
		"• **code_review** — static analysis of a code repo (target must be a repo URL)\n"
}

// renderDoctor runs the health probe and returns a markdown report.
// Skips the network LLM probe so the response stays under a few seconds.
// Users who want the full probe can run `zoidberg doctor` from the CLI.
func (sr *SessionRouter) renderDoctor() string {
	sr.mu.RLock()
	cfg := sr.cfg
	dbPath := sr.dbPath
	version := sr.version
	sr.mu.RUnlock()

	if version == "" {
		// Caller forgot to wire SetVersion — degrade gracefully rather
		// than silently report a stale version.
		version = "unknown"
	}
	report := health.Check(cfg, dbPath, version, health.CheckOptions{
		SkipLLMProbe: true, // chat-mode keeps it fast; CLI does the full probe
	})
	return report.Markdown() +
		"\n\n_LLM provider live-probe was skipped for speed — say `probe llm` (or run `zoidberg doctor` in a shell) for the full check._"
}

// renderLLMProbe sends a minimal completion to every configured LLM
// provider in parallel and reports per-provider OK/error status with
// latencies, plus the post-probe effective tier assignments. This is
// the chat-mode equivalent of `zoidberg doctor` — useful when the
// operator suspects an API key has rotated, a provider is down, or
// fallbacks aren't kicking in. Slower than renderDoctor (15s timeout
// per provider, parallel) so it lives behind capability_scope="llm"
// rather than being part of the default doctor output.
func (sr *SessionRouter) renderLLMProbe(ctx context.Context) string {
	sr.mu.RLock()
	router := sr.router
	sr.mu.RUnlock()

	if router == nil {
		return "LLM router not configured. (This zoidberg build was started without --agent, or the operator wired chat without an LLM router.)"
	}

	// ProbeProviders is synchronous and can take up to 15s per
	// provider (parallel). Bound the wait with the request's context
	// so a slow provider doesn't hold the chat handler indefinitely.
	type result struct {
		probes []llm.ProbeResult
		tiers  []llm.TierInfo
	}
	resCh := make(chan result, 1)
	go func() {
		probes := router.ProbeProviders()
		tiers := router.GetEffectiveTierInfo()
		resCh <- result{probes: probes, tiers: tiers}
	}()

	// Cap the wait at 30s — generous enough for parallel 15s probes
	// to all complete, tight enough to avoid a wedged chat handler.
	wait := 30 * time.Second
	timer := time.NewTimer(wait)
	defer timer.Stop()

	var res result
	select {
	case res = <-resCh:
	case <-timer.C:
		return "LLM probe timed out after 30s. At least one provider is unreachable or extremely slow; run `zoidberg doctor` from the CLI for a more detailed view."
	case <-ctx.Done():
		return fmt.Sprintf("LLM probe cancelled: %v", ctx.Err())
	}

	var b strings.Builder
	b.WriteString("**LLM provider probe** — live API calls, parallel\n\n")

	if len(res.probes) == 0 {
		b.WriteString("_No providers configured._\n")
		return b.String()
	}

	// Per-provider results. Sort by provider name for stable output
	// (ProbeProviders iterates a map internally and order can drift).
	probes := make([]llm.ProbeResult, len(res.probes))
	copy(probes, res.probes)
	sort.Slice(probes, func(i, j int) bool { return probes[i].Provider < probes[j].Provider })

	okCount := 0
	for _, p := range probes {
		latency := p.Latency.Round(time.Millisecond)
		if p.OK {
			fmt.Fprintf(&b, "• ✅ `%s` (%s) — %s\n", p.Provider, p.Model, latency)
			okCount++
			continue
		}
		errMsg := "no error captured"
		if p.Error != nil {
			errMsg = p.Error.Error()
		}
		fmt.Fprintf(&b, "• ❌ `%s` (%s) — %s\n    └─ %s\n",
			p.Provider, p.Model, latency, truncate(errMsg, 200))
	}
	fmt.Fprintf(&b, "\n_%d/%d providers healthy._\n", okCount, len(probes))

	// Effective tier assignments — shows which provider/model each
	// tier is *actually* using post-probe (failed providers get
	// promoted via the fallback chain, so the assignment can differ
	// from the static config when a probe fails).
	if len(res.tiers) > 0 {
		b.WriteString("\n**Effective tier assignments** (post-probe)\n")
		tiers := make([]llm.TierInfo, len(res.tiers))
		copy(tiers, res.tiers)
		sort.Slice(tiers, func(i, j int) bool { return tiers[i].Tier < tiers[j].Tier })
		for _, t := range tiers {
			fallbackTag := ""
			if t.Fallback {
				fallbackTag = " _(fallback)_"
			}
			fmt.Fprintf(&b, "• **%s** → `%s` / %s%s\n",
				t.Tier, t.Provider, t.Model, fallbackTag)
		}
	}

	return b.String()
}

// renderRecentSessions lists the most recent N sessions for the given
// conversation key (e.g., "discord:1234"). Sessions started in other
// channels/conversations are not visible here — this prevents the
// multi-tenant data leak that the global ListSessions view caused.
//
// If conversationKey is empty, falls back to the global view (CLI use).
func (sr *SessionRouter) renderRecentSessions(conversationKey string) string {
	const limit = 10
	var (
		sessions []store.Session
		err      error
	)
	if conversationKey != "" {
		sessions, err = sr.db.ListSessionsByConversation(conversationKey, limit)
	} else {
		sessions, err = sr.db.ListSessions("", limit)
	}
	if err != nil {
		return fmt.Sprintf("Could not list sessions: %v", err)
	}
	if len(sessions) == 0 {
		return "No sessions recorded in this conversation yet. Start one with: `scan example.com for vulnerabilities`"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "**Recent sessions in this conversation (last %d)**\n\n", len(sessions))
	for _, s := range sessions {
		age := formatAge(s.UpdatedAt)
		fmt.Fprintf(&b, "• `%s` — %s on `%s` — %s — %d iter — $%.4f — %s\n",
			shortID(s.ID, 8), s.Mode, s.Target, s.Status, s.Iteration, s.TotalCost, age)
	}
	return b.String()
}

// formatAge returns a coarse "Nh ago" / "Nd ago" string. Mirrors the
// format used elsewhere in the codebase for consistency.
func formatAge(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

// handleControl processes pause/resume/stop commands.
func (sr *SessionRouter) handleControl(ctx context.Context, ch Channel, msg InboundMessage, intent ChatIntent) error {
	key := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)
	sr.mu.RLock()
	managed, exists := sr.active[key]
	sr.mu.RUnlock()

	if !exists {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           "No active scan to control.",
		})
	}

	if managed.StartedBy != msg.UserID {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           "Only the user who started the scan can control it.",
		})
	}

	switch intent.Action {
	case "stop":
		managed.Cancel()
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Stopping scan `%s`…", shortID(managed.SessionID, 8)),
		})
	default:
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Unknown action: %q. Try: stop. (pause/resume are not supported — the agent loop is not resumable.)", intent.Action),
		})
	}
}

// handleExplain answers "why is this a finding" / "what does this mean"
// questions by looking up the actual finding row, the tool runs that
// found it, and asking the chat LLM to walk through them. The previous
// implementation just echoed `intent.Response`, which let the LLM
// hallucinate from prompt context with no access to the underlying data.
//
// Required: intent.FindingRef set to a numeric finding ID. If the user
// described the finding without an ID, the chat LLM should have asked
// for one before reaching this handler.
func (sr *SessionRouter) handleExplain(ctx context.Context, ch Channel, msg InboundMessage, intent ChatIntent) error {
	if intent.FindingRef == "" {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           "Which finding? Give me a finding ID (e.g. `explain finding 1234`) so I can pull the underlying tool output.",
		})
	}

	id, err := strconv.ParseInt(strings.TrimSpace(intent.FindingRef), 10, 64)
	if err != nil {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Couldn't parse finding ID %q. Use the numeric ID shown next to a finding.", intent.FindingRef),
		})
	}

	finding, err := sr.db.GetFindingByID(id)
	if err != nil {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Couldn't load finding %d: not found.", id),
		})
	}

	// Cross-conversation isolation: a finding can only be explained from
	// the conversation it was produced in. Without this check, any
	// authorized user in any channel could read findings from sessions
	// started by other users / other channels just by guessing IDs.
	requesterKey := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)
	owner, ownerErr := sr.db.GetSession(finding.SessionID)
	if ownerErr != nil || owner.ConversationKey == "" || owner.ConversationKey != requesterKey {
		// Same response as the not-found branch — don't disclose that
		// the ID exists in another scope.
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Couldn't load finding %d: not found.", id),
		})
	}

	// Pull every tool run for the finding's session so the LLM has
	// concrete evidence to point at. We don't filter by tool here — the
	// LLM can pick the relevant one(s) from the list.
	runs, err := sr.db.GetToolRuns(finding.SessionID)
	if err != nil {
		// Non-fatal: continue with finding-only context.
		log.Printf("[channel] handleExplain: GetToolRuns: %v", err)
	}

	// Keep the prompt budget bounded — at most 8 tool runs from the
	// session. Real recon sessions can produce 50+ runs and we don't
	// need them all to explain a single finding.
	const maxRuns = 8
	if len(runs) > maxRuns {
		runs = runs[len(runs)-maxRuns:]
	}

	var ev strings.Builder
	for _, r := range runs {
		fmt.Fprintf(&ev, "  - %s (run #%d): exit=%d, %d findings, %dms\n",
			r.Tool, r.ID, r.ExitCode, r.FindingsCount, r.DurationMs)
	}

	systemPrompt := `You are Zoidberg, a security agent explaining a finding to the user. ` +
		`Be concrete: name the tool that produced it, what the value means, why it's interesting, ` +
		`and what the user could do next. Keep it under 250 words. Plain markdown.`

	userPrompt := fmt.Sprintf(`Explain this finding:

  ID:          %d
  Type:        %s
  Value:       %s
  Source tool: %s
  Confidence:  %s
  Severity:    %s
  Session:     %s
  Created:     %s

Tool runs in this session (recent):
%s
Metadata: %s`,
		finding.ID, finding.EntityType, finding.Value, finding.SourceTool,
		finding.Confidence, finding.Severity, finding.SessionID,
		finding.CreatedAt.Format(time.RFC3339),
		ev.String(),
		truncate(finding.Metadata, 500),
	)

	resp, err := sr.router.Complete(ctx, "chat", []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: userPrompt},
	})
	if err != nil {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Couldn't generate an explanation right now: %v", err),
		})
	}

	return ch.Send(ctx, OutboundMessage{
		ConversationID: msg.ConversationID,
		Text:           resp.Content,
		InThread:       true,
	})
}

// classifyIntent calls the chat LLM to classify the user's message intent.
//
// The system prompt injects:
//   - the current session state (so query/control intents make sense)
//   - the installed skills catalog (name + description only; bodies are
//     lazy-loaded if/when a skill actually runs)
//   - explicit capability examples so questions like "what can you do"
//     route to the new "capabilities" intent instead of falling through
//     to "general" with a useless "Try: scan example.com" reply
func (sr *SessionRouter) classifyIntent(ctx context.Context, ch Channel, msg InboundMessage) (*ChatIntent, error) {
	key := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)
	sr.mu.RLock()
	managed, hasActive := sr.active[key]
	loadedSkills := sr.skills
	sr.mu.RUnlock()

	sessionState := "none"
	if hasActive {
		session, err := sr.db.GetSession(managed.SessionID)
		if err == nil {
			sessionState = fmt.Sprintf("active scan: target=%s mode=%s iteration=%d",
				session.Target, session.Mode, session.Iteration)
		}
	}

	// Build a compact skills index for prompt injection. We use the
	// loader's helper to stay consistent with how the solver path
	// presents skills. If no skills are installed we just omit the
	// section rather than confuse the LLM with an empty list.
	skillsBlock := ""
	if len(loadedSkills) > 0 {
		skillsBlock = "\n\n" + skills.SkillsIndex(loadedSkills)
	}
	chainsBlock := sr.chainsBlock()

	systemPrompt := fmt.Sprintf(`You are Zoidberg, an autonomous security reconnaissance agent. You run CLI security tools, parse their output, and chain them together to map attack surfaces and find vulnerabilities.

You are chatting with a user on %s. Classify the user's intent into one of these types and fill the matching fields:

1. "scan" — they describe a target to scan with the autonomous agent loop. Extract: target (domain, IP/CIDR, URL, or repo URL), mode (bounty/recon/pentest/pentest-deep/ctf/code_review; default "recon"; pentest-deep adds deeper subdomain enum + depth-3 crawl), objective.

2. "chain" — they want to run a specific named autotron chain (deterministic pipeline, no LLM in the loop) on a target. Extract: chain_name (the exact name from the catalog below) and target.

   Trigger phrases (any of these — be liberal):
     - explicit: "run <chain-name>", "use the <chain-name> chain", "kick off <name> on <target>"
     - action-verb describing what a chain does, when a matching chain exists in the catalog: "portscan <target>" → scan-portscan; "scan for vulns on <target>" → scan-nuclei; "enumerate subdomains of <target>" → recon-basic or recon-deep; "do a quick recon" → recon-basic; "do deep recon" → recon-deep; "test for XSS on <url>" → validate-xss; "check JWT" → technique-jwt; etc.
     - bare tool/action nouns paired with a target: "portscan 10.0.0.0/24", "subdomain scan example.com", "vuln scan https://x.com" — match these to whichever cataloged chain's name/description fits best.

   Rules:
     - Only classify as "chain" if you can pick a chain_name from the catalog below. If nothing matches, fall through to "scan" (solver-mode).
     - Prefer "chain" over "scan" when the user describes a single specific recon/scanning action that maps to a cataloged chain — solver-mode is for open-ended objectives that need an LLM in the loop, not for "run tool X against target Y".
     - If the user clearly wants a chain but you cannot pick one, set type="chain" with empty chain_name so the handler can list options.

3. "query" — they ask about findings, status, or cost of an active or past session. Set query_type to one of: findings, status, cost, history. If they ask for a specific kind of finding ("show me the subdomains", "list the IPs", "what URLs did you find"), also set entity_type to the singular canonical name (subdomain, ip, url, port, dns_record, etc.); leave empty for general "show findings" requests.

4. "control" — ONLY when there is an ACTIVE running scan in this conversation AND the user wants to halt it. Triggers: bare "stop", "cancel", "abort", "kill the scan". Do NOT classify as control if there is no active scan in the session state above. Do NOT classify as control just because the user said "run", "go", "start" — those are scan/chain/capabilities. Set action to "stop".

5. "explain" — they ask you to explain a specific finding. Set finding_ref to the numeric finding ID if the user mentions one (e.g. "explain finding 1234" → finding_ref="1234"). If they describe a finding without an ID, leave finding_ref empty; the handler will ask for the ID.

6. "capabilities" — they ask what you can do, what skills you have, what modes you support, what chains are available, whether you're healthy/working, or to list past sessions. Set capability_scope to one of:
     - "skills"   for "what skills do you have", "list your skills", "show me your abilities", "what tools can you use"
     - "modes"    for "what modes do you support", "what kinds of scans"
     - "chains"   for "what chains do you have", "list your pipelines", "what autotron chains are available"
     - "doctor"   for ANY meta-health/diagnostic question about zoidberg itself, including: "are you healthy", "are you working", "are you ok", "doctor", "healthcheck", "health check", "self test", "self-test", "self diagnostic", "self-diagnostic", "run diagnostics", "system check", "status check", "what's broken", "show your status", "are tools available", "are your providers up"
     - "llm"      for live LLM provider probe questions: "probe llm", "probe providers", "test llm", "test the llm", "check llm", "are LLMs working", "ping the providers", "live probe", "test claude", "test openai", "are my providers reachable", "llm health". This actually hits each provider's API (15s timeout each, parallel) and shows latency + tier assignments. Slower than "doctor" — only pick it when the user explicitly asks for a live test/probe of LLM providers.
     - "sessions" for "recent scans", "history", "what have you scanned", "list sessions"
     - "all"      for vague questions like "what can you do", "help", "hi", "what are you", "what tools do you have access to" (when asking about zoidberg's capabilities generally)

   IMPORTANT: any request to "run" or "do" a healthcheck/diagnostic/self-test on ZOIDBERG ITSELF is capabilities/doctor, NOT a scan and NOT control. The user is asking zoidberg to inspect itself, not to scan a target.

7. "general" — security discussion or off-topic. Answer briefly in the "response" field. ONLY use this if none of the above types fit; prefer "capabilities" for any meta-question about Zoidberg itself.

Current session state: %s%s%s

Respond as JSON matching the ChatIntent schema.`, ch.Name(), sessionState, skillsBlock, chainsBlock)

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: msg.Text},
	}

	intent, err := llm.CompleteStructured[ChatIntent](ctx, sr.router, "chat", messages)
	if err != nil {
		return nil, fmt.Errorf("chat LLM: %w", err)
	}

	validModes := map[string]bool{
		"bounty": true, "ctf": true, "pentest": true, "pentest-deep": true,
		"recon": true, "code_review": true,
	}
	if intent.Mode != "" && !validModes[intent.Mode] {
		intent.Mode = "recon"
	}

	// Normalize capability_scope so the handler switch is exhaustive.
	// Empty defaults to "all"; unknown values fall through to "all".
	validScopes := map[string]bool{
		"skills": true, "modes": true, "doctor": true, "llm": true,
		"sessions": true, "chains": true, "all": true,
	}
	if intent.Type == "capabilities" {
		if intent.CapabilityScope == "" || !validScopes[intent.CapabilityScope] {
			intent.CapabilityScope = "all"
		}
	}

	return &intent, nil
}

// authorize checks whether the message is from an allowed channel and user.
func (sr *SessionRouter) authorize(ch Channel, msg InboundMessage) error {
	cfg := sr.platformConfig(ch.Name())

	if len(cfg.AllowedChannels) > 0 && !msg.IsDirectMessage {
		if !containsString(cfg.AllowedChannels, msg.ConversationID) {
			return ErrChannelNotAllowed
		}
	}

	if len(cfg.AllowedUsers) > 0 {
		if !containsString(cfg.AllowedUsers, msg.UserID) {
			return ErrUserNotAllowed
		}
	}

	return nil
}

// platformChannelConfig holds per-platform authorization and limit settings.
type platformChannelConfig struct {
	AllowedChannels []string
	AllowedUsers    []string
	MaxConcurrent   int
}

func (sr *SessionRouter) platformConfig(name string) platformChannelConfig {
	switch name {
	case "discord":
		d := sr.cfg.Channels.Discord
		return platformChannelConfig{
			AllowedChannels: d.AllowedChannels,
			AllowedUsers:    d.AllowedUsers,
			MaxConcurrent:   d.MaxConcurrent,
		}
	case "slack":
		s := sr.cfg.Channels.Slack
		return platformChannelConfig{
			AllowedChannels: s.AllowedChannels,
			AllowedUsers:    s.AllowedUsers,
			MaxConcurrent:   s.MaxConcurrent,
		}
	case "imessage":
		im := sr.cfg.Channels.IMessage
		return platformChannelConfig{
			// iMessage uses AllowedHandles as both channel and user filter.
			// The adapter pre-filters by handle, but we expose it here for
			// the gateway-level authorize check via AllowedUsers.
			AllowedUsers:  im.AllowedHandles,
			MaxConcurrent: im.MaxConcurrent,
		}
	default:
		return platformChannelConfig{MaxConcurrent: 3}
	}
}

// ── Helpers ─────────────────────────────────────────────────────────────────

func containsString(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}
