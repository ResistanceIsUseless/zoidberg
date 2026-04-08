package channel

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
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
	// Type classifies the intent:
	//   "scan"    — start a security scan
	//   "query"   — ask about findings from current or past session
	//   "control" — pause, resume, or stop a running session
	//   "explain" — request deeper explanation of a specific finding
	//   "general" — security discussion, help, or off-topic
	Type string `json:"type"`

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

// SessionRouter maps platform conversations to Zoidberg agent sessions.
type SessionRouter struct {
	db       *store.Store
	writer   *store.Writer
	registry *tools.Registry
	runner   *tools.Runner
	parser   *tools.ParserEngine
	router   *llm.Router
	cfg      *config.Config

	mu     sync.RWMutex
	active map[string]*ManagedSession // key: "platform:conversationID"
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
	}
}

// Route handles an inbound message: authorize → classify intent → dispatch.
func (sr *SessionRouter) Route(ctx context.Context, ch Channel, msg InboundMessage) {
	if err := sr.authorize(ch, msg); err != nil {
		log.Printf("[channel] Unauthorized message from %s in %s: %v", msg.UserID, msg.ConversationID, err)
		return
	}

	stopTyping := ch.SendTyping(ctx, msg.ConversationID)
	intent, err := sr.classifyIntent(ctx, ch, msg)
	stopTyping()
	if err != nil {
		log.Printf("[channel] Intent classification failed: %v", err)
		_ = ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           "Sorry, I had trouble understanding that. Try: `scan example.com for vulnerabilities`",
		})
		return
	}

	switch intent.Type {
	case "scan":
		if err := sr.startScan(ctx, ch, msg, *intent); err != nil {
			log.Printf("[channel] startScan failed: %v", err)
		}
	case "query":
		if err := sr.handleQuery(ctx, ch, msg, *intent); err != nil {
			log.Printf("[channel] handleQuery failed: %v", err)
		}
	case "control":
		if err := sr.handleControl(ctx, ch, msg, *intent); err != nil {
			log.Printf("[channel] handleControl failed: %v", err)
		}
	case "explain", "general":
		reply := intent.Response
		if reply == "" {
			reply = "I'm Zoidberg, an autonomous security recon agent. Try: `scan example.com for vulnerabilities`"
		}
		_ = ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           reply,
		})
	default:
		_ = ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           "I didn't understand that. Try: `scan example.com for vulnerabilities`",
		})
	}
}

// startScan validates the target, creates a session, spawns the agent loop,
// and starts the event relay goroutine.
func (sr *SessionRouter) startScan(ctx context.Context, ch Channel, msg InboundMessage, intent ChatIntent) error {
	sanitized, err := ValidateTarget(intent.Target)
	if err != nil {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Invalid target: %s", err),
		})
	}

	mode := intent.Mode
	if mode == "" {
		mode = sr.cfg.Agent.DefaultMode
	}
	objective := intent.Objective
	if objective == "" {
		objective = fmt.Sprintf("comprehensive %s analysis of %s", mode, sanitized)
	}

	key := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)

	// Check for existing active session.
	sr.mu.RLock()
	existing, hasExisting := sr.active[key]
	sr.mu.RUnlock()

	if hasExisting {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text: fmt.Sprintf("A scan is already running in this conversation (session `%s`). "+
				"Say `stop` to cancel it first, or wait for it to complete.", existing.SessionID[:8]),
		})
	}

	// Check concurrent scan limit.
	platformCfg := sr.platformConfig(ch.Name())
	sr.mu.RLock()
	platformCount := 0
	for k := range sr.active {
		if strings.HasPrefix(k, ch.Name()+":") {
			platformCount++
		}
	}
	sr.mu.RUnlock()
	if platformCfg.MaxConcurrent > 0 && platformCount >= platformCfg.MaxConcurrent {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Maximum concurrent scans (%d) reached. Please wait for one to finish.", platformCfg.MaxConcurrent),
		})
	}

	// Create session in store.
	sessionID, err := sr.db.CreateSession(sanitized, mode, objective)
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}

	// Create a dedicated agent for this session.
	ag := agent.NewRunner(sr.router, sr.registry, sr.runner, sr.parser, sr.db, sr.writer, sr.cfg)

	runCtx, cancel := context.WithCancel(ctx)

	managed := &ManagedSession{
		SessionID: sessionID,
		Agent:     ag,
		Channel:   ch,
		ConvID:    msg.ConversationID,
		Cancel:    cancel,
		StartedBy: msg.UserID,
		StartedAt: time.Now(),
	}

	sr.mu.Lock()
	sr.active[key] = managed
	sr.mu.Unlock()

	// Spawn event relay.
	go sr.relayEvents(runCtx, managed)

	// Spawn agent loop.
	go func() {
		defer cancel()
		defer func() {
			sr.mu.Lock()
			delete(sr.active, key)
			sr.mu.Unlock()
		}()

		if runErr := ag.Run(runCtx, sessionID); runErr != nil {
			if !errors.Is(runErr, context.Canceled) {
				log.Printf("[channel] Agent loop error for session %s: %v", sessionID[:8], runErr)
			}
		}

		// Send done summary.
		session, dbErr := sr.db.GetSession(sessionID)
		if dbErr != nil {
			return
		}
		counts, _ := sr.db.GetEntityCounts(sessionID)
		elapsed := time.Since(managed.StartedAt)
		summary := FormatDoneSummary(session, counts, elapsed)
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
		_ = ms.Channel.Send(ctx, OutboundMessage{
			ConversationID: ms.ConvID,
			Text:           fmt.Sprintf("Found %d new findings: %s", batchCount, strings.Join(parts, ", ")),
			InThread:       true,
		})
		batchCount = 0
		batchTypes = make(map[string]int)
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

			if ev.Type == "findings_new" {
				d, ok := ev.Data.(agent.EventFindingsNew)
				if ok && d.Count > 0 {
					batchCount += d.Count
					for t, c := range d.Types {
						batchTypes[t] += c
					}
					if batchTimer == nil {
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

// handleQuery answers questions about findings from an active session.
func (sr *SessionRouter) handleQuery(ctx context.Context, ch Channel, msg InboundMessage, intent ChatIntent) error {
	key := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)
	sr.mu.RLock()
	managed, exists := sr.active[key]
	sr.mu.RUnlock()

	if !exists {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           "No active scan in this conversation. Start one with something like: `scan example.com for vulnerabilities`",
		})
	}

	session, err := sr.db.GetSession(managed.SessionID)
	if err != nil {
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           "Could not retrieve session data.",
		})
	}

	switch intent.QueryType {
	case "status":
		elapsed := time.Since(managed.StartedAt)
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text: fmt.Sprintf("Session `%s`: target=%s, mode=%s, iteration=%d, elapsed=%s, cost=$%.4f",
				session.ID[:8], session.Target, session.Mode, session.Iteration,
				formatDuration(elapsed), session.TotalCost),
		})

	case "cost":
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Session cost: $%.4f (%d tokens)", session.TotalCost, session.TotalTokens),
		})

	default: // "findings", "history", or unspecified
		counts, err := sr.db.GetEntityCounts(managed.SessionID)
		if err != nil || len(counts) == 0 {
			return ch.Send(ctx, OutboundMessage{
				ConversationID: msg.ConversationID,
				Text:           "No findings yet — scan is still running.",
			})
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("Findings for `%s` (iteration %d):\n", session.Target, session.Iteration))
		for _, c := range counts {
			sb.WriteString(fmt.Sprintf("  %d %s\n", c.Count, c.EntityType))
		}
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           sb.String(),
		})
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
	case "stop", "pause":
		managed.Cancel()
		verb := "Stopping"
		if intent.Action == "pause" {
			verb = "Pausing"
		}
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("%s scan `%s`…", verb, managed.SessionID[:8]),
		})
	default:
		return ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Unknown action: %q. Try: stop, pause.", intent.Action),
		})
	}
}

// classifyIntent calls the chat LLM to classify the user's message intent.
func (sr *SessionRouter) classifyIntent(ctx context.Context, ch Channel, msg InboundMessage) (*ChatIntent, error) {
	key := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)
	sr.mu.RLock()
	managed, hasActive := sr.active[key]
	sr.mu.RUnlock()

	sessionState := "none"
	if hasActive {
		session, err := sr.db.GetSession(managed.SessionID)
		if err == nil {
			sessionState = fmt.Sprintf("active scan: target=%s mode=%s iteration=%d",
				session.Target, session.Mode, session.Iteration)
		}
	}

	systemPrompt := fmt.Sprintf(`You are Zoidberg, an autonomous security reconnaissance agent. You run CLI security tools, parse their output, and chain them together to map attack surfaces and find vulnerabilities.

You are chatting with a user on %s. Your job:

1. If they describe a target to scan, extract: target (domain, IP/CIDR, URL, or repo URL), mode (bounty/recon/pentest/ctf/code_review), and objective. Default mode is "recon" if unclear.

2. If they ask about findings, status, or cost, classify as a query. Set query_type to one of: findings, status, cost, history.

3. If they say pause/stop/resume, classify as a control command with action set accordingly.

4. If they ask you to explain a finding, classify as an explain request.

5. For general security questions, answer briefly in the "response" field and offer to scan if relevant.

Current session state: %s

Respond as JSON matching the ChatIntent schema.`, ch.Name(), sessionState)

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: msg.Text},
	}

	intent, err := llm.CompleteStructured[ChatIntent](ctx, sr.router, "chat", messages)
	if err != nil {
		return nil, fmt.Errorf("chat LLM: %w", err)
	}

	validModes := map[string]bool{
		"bounty": true, "ctf": true, "pentest": true,
		"recon": true, "code_review": true,
	}
	if intent.Mode != "" && !validModes[intent.Mode] {
		intent.Mode = "recon"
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
