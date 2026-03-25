# Zoidberg — Agent Chat Mode Implementation Guide

**Document purpose:** Technical specification and implementation plan for adding a conversational agent mode to Zoidberg, enabling users to interact with the autonomous tool-chaining loop via Discord, Slack, and (later) Apple Messages.

**Audience:** Project maintainers and contributors.

**Date:** March 2026

---

## 1. Current state assessment

### What works well

Zoidberg's core architecture is solid. The dual-LLM tier routing (cheap for tool selection, smart for reasoning), the gap heuristic loop, YAML-driven tool manifests, context compression philosophy, and SQLite-backed session storage are all well-designed. The compound tool integration (subscope/webscope) shows a mature understanding of where agents waste tokens and iterations.

The dependency footprint is minimal and pure-Go — no CGO, no npm build chain, no framework bloat. The architecture doc is production-grade documentation that accurately describes the system's intent.

### What needs attention before adding features

**Implementation vs. documentation gap.** The architecture document specifies ~14 Go files across 6 packages. Before layering on a chat mode, verify that the core agent loop runs end-to-end against a real target. If it doesn't yet, completing Phase 3 (agent loop wiring) from the build plan should be the immediate priority — the chat mode depends on a working loop to wrap.

**Input sanitization in the tool runner.** The `runner.go` template variable substitution (`{target}`, `{depth:3}`) constructs shell commands from user-supplied strings. A target like `example.com; rm -rf /` would pass through to the subprocess. Before exposing this to chat platforms where arbitrary users can supply targets, add an input validation layer. At minimum:

- Strip shell metacharacters from target strings (`;`, `|`, `&`, `` ` ``, `$()`, `>`, `<`)
- Validate targets against expected formats (domain regex, CIDR notation, URL pattern, repo URL pattern)
- Pass arguments as separate `exec.Command` args rather than interpolating into a single shell string

**WebUI endpoint authentication.** The `PUT /api/config` and `PUT /api/tools/:name` endpoints write to disk. If the WebUI is ever bound to a non-localhost address, these become unauthenticated remote file write endpoints. Add at minimum:

- Default bind to `127.0.0.1` (not `0.0.0.0`)
- A bearer token check using a randomly generated token printed at startup
- Rate limiting on write endpoints

**Agentic patterns scope creep.** The `AGENTIC_PATTERNS_GUIDANCE.md` document lists seven enhancement patterns (reflection, planning, multi-agent, human-in-the-loop, semantic memory, exception handling, guardrails). Implementing these before the core loop is battle-tested will dilute focus. Recommended approach: defer all seven patterns. Ship the core loop working on one real target per mode, then layer in patterns one at a time based on what actually breaks in practice.

---

## 2. Agent chat mode — design philosophy

### Why build this

OpenClaw's explosive growth demonstrates that the messaging gateway pattern — same brain, multiple inboxes — is what makes an agent feel like an assistant rather than a CLI tool. Users want to message a target, get results back in a thread, and ask follow-up questions about findings. Zoidberg's existing WebUI serves the observability use case, but it doesn't serve the conversational use case.

### What NOT to build

Zoidberg is not a general-purpose personal assistant. It is a purpose-built autonomous tool-chainer for security workflows. The chat mode should be scoped accordingly:

- **Do not** build a skill/plugin registry (OpenClaw's ClawHub). Zoidberg's tools are YAML manifests, not installable packages.
- **Do not** build cross-session persistent memory or user preference learning. The session SQLite file is already the memory — it just needs a query interface.
- **Do not** build agent-to-agent messaging or multi-agent orchestration. One agent per session is sufficient.
- **Do not** build a general NLP layer that tries to handle arbitrary tasks. The conversation LLM's job is narrow: understand security intent, translate to session config, stream results, answer questions about findings.

### Core principle: wrap, don't replace

The chat gateway is an adapter layer around the existing agent loop. It translates human language into session configuration on the way in, and translates agent events into human-readable messages on the way out. The autonomous loop runs exactly as it does today — headlessly, iterating through gap → tool select → run → parse → evaluate. The chat layer observes the event stream and formats it for the platform.

---

## 3. Architecture

### High-level data flow

```
  Discord / Slack / iMessage
         │
         ▼
  ┌──────────────┐
  │   Channel     │   Platform-specific adapter
  │   Adapter     │   (discord.go, slack.go)
  └──────┬───────┘
         │  InboundMessage
         ▼
  ┌──────────────┐
  │   Session     │   Maps channel+user → Zoidberg session
  │   Router      │   Creates new or resumes existing
  └──────┬───────┘
         │
         ▼
  ┌──────────────┐
  │  Conversation │   Understands intent, dispatches actions:
  │  LLM         │   - "scan X" → spawn agent loop
  │  (chat tier) │   - "what did you find?" → query SQLite
  │              │   - "explain finding Y" → summarize from store
  └──────┬───────┘
         │
    ┌────┴────┐
    │         │
    ▼         ▼
  Agent     SQLite        ← Existing components, unchanged
  Loop      Query
    │
    │  Event stream (existing WebSocket events)
    ▼
  ┌──────────────┐
  │   Reply       │   Converts events to platform format
  │   Formatter   │   (embeds, blocks, markdown)
  └──────┬───────┘
         │
         ▼
  Discord / Slack / iMessage
```

### New package: `internal/channel/`

This is the only new package. It contains:

| File | Purpose |
|---|---|
| `gateway.go` | `Channel` interface, `InboundMessage`/`OutboundMessage` types, session router, conversation orchestrator |
| `discord.go` | Discord adapter using `discordgo` library |
| `slack.go` | Slack adapter using Socket Mode (no public URL) |
| `formatter.go` | Platform-agnostic event → message conversion, with platform-specific renderers |

**Total new files:** 4 Go files. The channel package depends on the existing `agent`, `store`, `llm`, and `config` packages. It does not modify them.

---

## 4. Interface definitions

### Channel interface

Every platform adapter implements this interface. The gateway doesn't know or care which platform it's talking to.

```go
// internal/channel/gateway.go

// Channel represents a messaging platform connection.
// Each adapter (Discord, Slack, etc.) implements this interface.
type Channel interface {
    // Name returns the platform identifier ("discord", "slack", "imessage").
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
```

### Message types

```go
// InboundMessage is the platform-normalized representation of a user message.
type InboundMessage struct {
    // Platform is the source channel name ("discord", "slack").
    Platform string

    // ConversationID is the platform-specific thread/channel/DM identifier.
    // For Discord: channel ID or thread ID.
    // For Slack: channel ID + thread timestamp.
    ConversationID string

    // UserID is the platform-specific user identifier.
    UserID string

    // UserDisplay is the human-readable username (for logging, not auth).
    UserDisplay string

    // Text is the message content, stripped of bot mentions.
    Text string

    // IsDirectMessage is true if this is a DM, false if in a channel/group.
    IsDirectMessage bool

    // ReplyTo is set if this message is a reply to a previous bot message.
    // Used for follow-up questions about specific findings.
    ReplyTo string
}

// OutboundMessage is what the gateway sends back to the platform.
type OutboundMessage struct {
    // ConversationID targets the reply to the correct thread/channel.
    ConversationID string

    // Text is the plain-text fallback content.
    Text string

    // Blocks is platform-specific rich content (Discord embeds, Slack blocks).
    // If nil, the adapter uses Text as a plain message.
    Blocks interface{}

    // InThread, when true, sends the reply in the thread rather than the channel.
    InThread bool
}
```

### Session router

```go
// SessionRouter maps platform conversations to Zoidberg agent sessions.
type SessionRouter struct {
    store    *store.Store
    agent    *agent.Agent
    router   *llm.Router
    config   *config.Config

    // active tracks running sessions by conversation ID.
    // Key: "platform:conversationID"
    // Protected by mu.
    mu       sync.RWMutex
    active   map[string]*ManagedSession
}

// ManagedSession wraps an agent.Session with chat-specific state.
type ManagedSession struct {
    Session   *agent.Session
    Channel   Channel
    ConvID    string
    Events    chan agent.Event  // Receives events from the agent loop
    Cancel    context.CancelFunc
    StartedBy string           // UserID of the user who started the session
}

// Route handles an inbound message by either:
// 1. Creating a new session (if the message contains a scan request)
// 2. Routing to an existing session (if one is active for this conversation)
// 3. Querying findings from a completed session (if asking about results)
func (sr *SessionRouter) Route(ctx context.Context, ch Channel, msg InboundMessage) error {
    // Implementation described in section 6.
    // STUB: Full implementation required.
    return nil
}
```

---

## 5. Conversation LLM — the chat tier

### Purpose

The conversation LLM sits between the user's natural language and the agent's structured session config. Its job is narrow and well-defined:

1. **Parse intent** from a message: is this a scan request, a question about findings, a session control command (pause/resume/stop), or general security discussion?
2. **Extract session parameters** from scan requests: target, mode, objective.
3. **Answer questions** by querying the session's SQLite store and summarizing findings.
4. **Format explanations** of findings for non-technical or semi-technical audiences.

### LLM tier configuration

Add a new `chat` tier to `config.yaml`:

```yaml
llm:
  tiers:
    cheap:
      provider: openai
      model: gpt-4o-mini
      max_tokens: 1024
      temperature: 0.3
    smart:
      provider: anthropic
      model: claude-sonnet-4-20250514
      max_tokens: 4096
      temperature: 0.7
    chat:
      provider: anthropic
      model: claude-sonnet-4-20250514
      max_tokens: 2048
      temperature: 0.5
```

The `chat` tier uses a capable model because it needs to understand nuanced instructions (e.g., "check that domain I was looking at yesterday but focus on the API this time" requires reasoning about prior sessions). However, it operates at lower `max_tokens` than `smart` because chat replies should be concise.

### Intent classification (structured output)

The conversation LLM returns a `ChatIntent` struct via the existing `CompleteStructured` generic function:

```go
// ChatIntent represents what the user wants to do.
type ChatIntent struct {
    // Type classifies the intent.
    //   "scan"     — start or resume a security scan
    //   "query"    — ask about findings from current or past session
    //   "control"  — pause, resume, or stop a running session
    //   "explain"  — request deeper explanation of a specific finding
    //   "general"  — security discussion, help, or off-topic
    Type string `json:"type"`

    // Scan fields (populated when Type == "scan")
    Target    string `json:"target,omitempty"`
    Mode      string `json:"mode,omitempty"`      // bounty, recon, pentest, ctf, code_review
    Objective string `json:"objective,omitempty"`

    // Query fields (populated when Type == "query")
    QueryType  string `json:"query_type,omitempty"`  // "findings", "status", "cost", "history"
    EntityType string `json:"entity_type,omitempty"` // filter: "domains", "vulns", "endpoints", etc.

    // Control fields (populated when Type == "control")
    Action string `json:"action,omitempty"` // "pause", "resume", "stop"

    // Explain fields (populated when Type == "explain")
    FindingRef string `json:"finding_ref,omitempty"` // finding ID or description

    // General fields
    Response string `json:"response,omitempty"` // direct reply for general questions
}
```

### System prompt for the chat tier

```markdown
You are Zoidberg, an autonomous security reconnaissance agent. You run
CLI security tools, parse their output, and chain them together to map
attack surfaces and find vulnerabilities.

You are chatting with a user on {platform}. Your job:

1. If they describe a target to scan, extract: target (domain, IP/CIDR,
   URL, or repo URL), mode (bounty/recon/pentest/ctf/code_review), and
   objective (what they want to find). Default mode is "recon" if unclear.

2. If they ask about findings, status, or cost, classify as a query.

3. If they say pause/stop/resume, classify as a control command.

4. If they ask you to explain a finding, classify as an explain request.

5. For general security questions, answer briefly and offer to scan if
   relevant.

Current session state:
{session_state_or_none}

Respond as JSON matching the ChatIntent schema.
```

---

## 6. Session lifecycle

### Starting a scan

When the conversation LLM returns `Type: "scan"`:

1. **Validate target** — apply input sanitization (see section 8).
2. **Check for active session** in this conversation. If one exists, ask the user whether to stop it and start a new one, or let it finish.
3. **Create a new `agent.Session`** via the existing session creation path.
4. **Spawn the agent loop** in a goroutine, passing a dedicated event channel.
5. **Start the event relay goroutine** that reads events and calls `formatter.FormatEvent()` → `channel.Send()`.
6. **Send a confirmation** to the user: "Starting recon on example.com. I'll update you as I go."

```go
func (sr *SessionRouter) startScan(ctx context.Context, ch Channel, msg InboundMessage, intent ChatIntent) error {
    // Validate target input
    sanitized, err := ValidateTarget(intent.Target)
    if err != nil {
        return ch.Send(ctx, OutboundMessage{
            ConversationID: msg.ConversationID,
            Text:           fmt.Sprintf("Invalid target: %s", err),
        })
    }

    // Create agent session
    session := &agent.Session{
        ID:        uuid.New().String(),
        Target:    sanitized,
        Mode:      intent.Mode,
        Objective: intent.Objective,
        Status:    "running",
    }

    // Set up event relay
    events := make(chan agent.Event, 64)
    runCtx, cancel := context.WithCancel(ctx)

    managed := &ManagedSession{
        Session:   session,
        Channel:   ch,
        ConvID:    msg.ConversationID,
        Events:    events,
        Cancel:    cancel,
        StartedBy: msg.UserID,
    }

    key := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)
    sr.mu.Lock()
    sr.active[key] = managed
    sr.mu.Unlock()

    // Spawn agent loop
    go func() {
        defer cancel()
        defer func() {
            sr.mu.Lock()
            delete(sr.active, key)
            sr.mu.Unlock()
        }()
        // STUB: Wire to actual agent.Run() once the core loop is complete.
        // sr.agent.Run(runCtx, session)
    }()

    // Spawn event relay
    go sr.relayEvents(runCtx, managed)

    // Confirm to user
    return ch.Send(ctx, OutboundMessage{
        ConversationID: msg.ConversationID,
        Text: fmt.Sprintf("Starting %s scan on `%s`. I'll post updates here as findings come in.",
            session.Mode, session.Target),
        InThread: true,
    })
}
```

### Event relay

The event relay reads from the agent's event channel and formats updates for the platform. Not every event gets a message — the relay batches and filters to avoid flooding the chat.

```go
func (sr *SessionRouter) relayEvents(ctx context.Context, ms *ManagedSession) {
    // STUB: This goroutine reads from ms.Events and calls
    // formatter.FormatEvent() for significant events, then
    // sends via ms.Channel.Send().
    //
    // Events to relay:
    //   - tool_selected: "Running httpx against 47 subdomains..."
    //   - findings_new:  "Found 12 new endpoints, 3 with interesting headers"
    //   - analysis:      Smart LLM's assessment (key insight from each eval)
    //   - done:          Final summary with finding counts and top items
    //   - error:         Tool failures worth reporting
    //
    // Events to suppress (too noisy for chat):
    //   - iteration_start
    //   - tool_running (progress ticks)
    //   - cost_update (unless user asked for cost tracking)
}
```

### Querying findings mid-scan

When the conversation LLM returns `Type: "query"`, the router queries SQLite directly using the existing store methods and sends a formatted summary. The agent loop continues running uninterrupted.

```go
func (sr *SessionRouter) handleQuery(ctx context.Context, ch Channel, msg InboundMessage, intent ChatIntent) error {
    key := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)
    sr.mu.RLock()
    managed, exists := sr.active[key]
    sr.mu.RUnlock()

    if !exists {
        // No active session — check for completed sessions in this conversation
        // STUB: Query store for most recent session associated with this conversation
        return ch.Send(ctx, OutboundMessage{
            ConversationID: msg.ConversationID,
            Text:           "No active scan. Start one with something like: `scan example.com for vulnerabilities`",
        })
    }

    switch intent.QueryType {
    case "findings":
        // STUB: Query store.GetFindings(managed.Session.ID, intent.EntityType)
        // Format as a summary using the chat LLM or a template
    case "status":
        // STUB: Query store for iteration count, tools run, elapsed time
    case "cost":
        // STUB: Query store for LLM call cost totals
    case "history":
        // STUB: Query store for tool run history
    }

    return nil
}
```

---

## 7. Platform adapters

### Discord (first priority)

**Why Discord first:** Best bot API, native thread support (each scan gets a thread), rich embeds for structured findings, the security community lives here, and the library ecosystem is mature.

**Library:** `github.com/bwmarrin/discordgo` — well-maintained, pure Go, stable API.

**Add to go.mod:**
```
require github.com/bwmarrin/discordgo v0.28.1
```

**Configuration:**
```yaml
channels:
  discord:
    enabled: true
    bot_token: "${DISCORD_BOT_TOKEN}"
    # Only respond in these channels (empty = DMs only)
    allowed_channels:
      - "1234567890"  # #security-scans channel ID
    # Only respond to these user IDs (empty = all users in allowed channels)
    allowed_users:
      - "9876543210"
    # Create threads for scan sessions
    use_threads: true
    # Max concurrent scans per server
    max_concurrent: 3
```

**Required bot permissions:**

| Permission | Why |
|---|---|
| Send Messages | Reply to users |
| Send Messages in Threads | Post updates in scan threads |
| Create Public Threads | Create per-scan threads |
| Embed Links | Rich finding embeds |
| Read Message History | Context for follow-up questions |
| Add Reactions | Acknowledge messages with status emoji |

**Adapter structure:**

```go
// internal/channel/discord.go

type DiscordAdapter struct {
    session *discordgo.Session
    config  *DiscordConfig
}

func NewDiscordAdapter(cfg *DiscordConfig) (*DiscordAdapter, error) {
    s, err := discordgo.New("Bot " + cfg.BotToken)
    if err != nil {
        return nil, fmt.Errorf("discord session: %w", err)
    }
    s.Identify.Intents = discordgo.IntentsGuildMessages |
        discordgo.IntentsDirectMessages |
        discordgo.IntentMessageContent
    return &DiscordAdapter{session: s, config: cfg}, nil
}

func (d *DiscordAdapter) Name() string { return "discord" }

func (d *DiscordAdapter) Connect(ctx context.Context, handler MessageHandler) error {
    d.session.AddHandler(func(s *discordgo.Session, m *discordgo.MessageCreate) {
        // Skip own messages
        if m.Author.ID == s.State.User.ID {
            return
        }
        // Check allowed channels/users
        if !d.isAllowed(m) {
            return
        }
        // Normalize to InboundMessage
        handler(ctx, InboundMessage{
            Platform:        "discord",
            ConversationID:  m.ChannelID,
            UserID:          m.Author.ID,
            UserDisplay:     m.Author.Username,
            Text:            stripMention(m.Content, s.State.User.ID),
            IsDirectMessage: m.GuildID == "",
            ReplyTo:         getReplyRef(m),
        })
    })
    if err := d.session.Open(); err != nil {
        return err
    }
    <-ctx.Done()
    return d.session.Close()
}

func (d *DiscordAdapter) Send(ctx context.Context, msg OutboundMessage) error {
    // If msg.Blocks is a *discordgo.MessageEmbed, send as embed
    // Otherwise send as plain text
    // If msg.InThread, create or use existing thread
    // STUB: Full implementation required.
    _, err := d.session.ChannelMessageSend(msg.ConversationID, msg.Text)
    return err
}

func (d *DiscordAdapter) SendTyping(ctx context.Context, conversationID string) func() {
    // Discord typing indicator lasts ~10 seconds; refresh in a goroutine.
    done := make(chan struct{})
    go func() {
        ticker := time.NewTicker(8 * time.Second)
        defer ticker.Stop()
        for {
            d.session.ChannelTyping(conversationID)
            select {
            case <-done:
                return
            case <-ticker.C:
            case <-ctx.Done():
                return
            }
        }
    }()
    return func() { close(done) }
}
```

**Thread management for scans:**

When `use_threads: true`, the adapter creates a Discord thread for each new scan session. The thread name follows the pattern: `scan-{target}-{short_id}` (e.g., `scan-example.com-a1b2`). All subsequent messages for that session — updates, findings, follow-up questions — go in the thread. This keeps the parent channel clean while preserving full context per-scan.

```go
func (d *DiscordAdapter) createScanThread(channelID, target, sessionID string) (string, error) {
    shortID := sessionID[:4]
    name := fmt.Sprintf("scan-%s-%s", sanitizeThreadName(target), shortID)
    thread, err := d.session.MessageThreadStartComplex(channelID, &discordgo.ThreadStart{
        Name:                name,
        AutoArchiveDuration: 1440, // 24 hours
        Type:                discordgo.ChannelTypeGuildPublicThread,
    })
    if err != nil {
        return "", err
    }
    return thread.ID, nil
}
```

**Finding embeds:**

Discord embeds are the natural way to present findings. Color-coded by severity, with fields for entity type, value, source tool, and metadata.

```go
func findingEmbed(f store.Finding) *discordgo.MessageEmbed {
    color := 0x5DC9A5 // teal — informational
    switch f.Confidence {
    case "high":
        color = 0xE24B4A // red — high confidence finding
    case "medium":
        color = 0xEF9F27 // amber — medium
    }
    return &discordgo.MessageEmbed{
        Title:       fmt.Sprintf("%s: %s", f.EntityType, truncate(f.Value, 80)),
        Description: f.Value,
        Color:       color,
        Fields: []*discordgo.MessageEmbedField{
            {Name: "Type", Value: f.EntityType, Inline: true},
            {Name: "Source", Value: f.SourceTool, Inline: true},
            {Name: "Confidence", Value: f.Confidence, Inline: true},
        },
        Timestamp: f.CreatedAt.Format(time.RFC3339),
    }
}
```

### Slack (second priority)

**Why Socket Mode:** No public URL required. The Zoidberg binary opens a WebSocket to Slack's API directly. This is important for a security tool — you don't want to expose an HTTP endpoint to receive webhooks.

**Library:** `github.com/slack-go/slack` — official-adjacent, pure Go, supports Socket Mode.

**Add to go.mod:**
```
require github.com/slack-go/slack v0.15.0
```

**Configuration:**
```yaml
channels:
  slack:
    enabled: true
    bot_token: "${SLACK_BOT_TOKEN}"
    app_token: "${SLACK_APP_TOKEN}"  # Required for Socket Mode (xapp-...)
    # Only respond in these channels (empty = DMs only)
    allowed_channels:
      - "C1234567890"
    allowed_users:
      - "U9876543210"
    use_threads: true
    max_concurrent: 3
```

**Required Slack scopes:**

| Scope | Why |
|---|---|
| `chat:write` | Send messages |
| `app_mentions:read` | Respond to @mentions |
| `im:history` | Read DM context |
| `channels:history` | Read channel context for follow-ups |
| `connections:write` | Socket Mode |

**Adapter structure follows the same `Channel` interface.** Key difference: Slack Socket Mode uses the `socketmode` package which handles reconnection automatically. Thread replies use the `thread_ts` parameter. Slack Block Kit replaces Discord embeds for rich content.

### Apple Messages / iMessage (deferred — phase 3)

**Why defer:** iMessage has no official bot API. The two viable approaches are:

1. **BlueBubbles** — requires a Mac running the BlueBubbles server, which bridges iMessage to an HTTP API. This is the approach OpenClaw uses. It works but requires dedicated macOS hardware.
2. **Beeper/Matrix bridge** — routes iMessage through a Matrix server. More complex setup, less reliable.

Both approaches are fragile compared to Discord and Slack's official APIs. The recommendation is to build the `Channel` interface, ship Discord + Slack, and add an iMessage adapter later when there's demand and the core is stable.

---

## 8. Security considerations

### Input validation

Every target string from a chat message passes through validation before reaching the tool runner. This is a new function in the channel package, not a modification to the existing runner.

```go
// internal/channel/validate.go

// ValidateTarget sanitizes and validates a target string from user chat input.
// Returns the cleaned target or an error if the input is invalid.
func ValidateTarget(raw string) (string, error) {
    raw = strings.TrimSpace(raw)
    if raw == "" {
        return "", fmt.Errorf("empty target")
    }

    // Strip shell metacharacters
    dangerous := []string{";", "|", "&", "`", "$(", ")", ">", "<", "\\", "'", "\""}
    for _, d := range dangerous {
        if strings.Contains(raw, d) {
            return "", fmt.Errorf("target contains disallowed character: %s", d)
        }
    }

    // Classify and validate format
    switch classifyTarget(raw) {
    case "domain":
        if !isValidDomain(raw) {
            return "", fmt.Errorf("invalid domain format")
        }
    case "cidr":
        if _, _, err := net.ParseCIDR(raw); err != nil {
            return "", fmt.Errorf("invalid CIDR: %w", err)
        }
    case "ip":
        if net.ParseIP(raw) == nil {
            return "", fmt.Errorf("invalid IP address")
        }
    case "url":
        u, err := url.Parse(raw)
        if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
            return "", fmt.Errorf("invalid URL (must be http or https)")
        }
    case "repo":
        // Allow github.com/org/repo and gitlab.com/org/repo patterns
        if !isValidRepoURL(raw) {
            return "", fmt.Errorf("invalid repository URL")
        }
    default:
        return "", fmt.Errorf("unrecognized target format")
    }

    return raw, nil
}
```

### Authorization model

The chat mode introduces multi-user access, which requires an authorization layer that doesn't exist in the CLI-only version.

**Per-platform allowlists** in config.yaml control who can interact with Zoidberg. An empty allowlist means the bot only responds in DMs (safest default). Channel allowlists control where the bot is active. User allowlists control who can start scans.

**Session ownership:** Only the user who started a scan can pause, resume, or stop it. Other allowed users can query findings but not control the session. This prevents a team member from accidentally stopping someone else's scan.

**Rate limiting:** The `max_concurrent` setting caps how many scans can run simultaneously per server/workspace. This prevents abuse and keeps LLM costs bounded.

```go
// Authorization check — runs before intent processing
func (sr *SessionRouter) authorize(ch Channel, msg InboundMessage) error {
    cfg := sr.config.Channels[ch.Name()]

    // Check channel allowlist
    if len(cfg.AllowedChannels) > 0 && !msg.IsDirectMessage {
        if !contains(cfg.AllowedChannels, msg.ConversationID) {
            return ErrChannelNotAllowed
        }
    }

    // Check user allowlist
    if len(cfg.AllowedUsers) > 0 {
        if !contains(cfg.AllowedUsers, msg.UserID) {
            return ErrUserNotAllowed
        }
    }

    return nil
}
```

### Secrets in transit

Bot tokens and API keys remain in environment variables or config.yaml on the local machine. The chat channel transmits only:

- Inbound: user messages (target strings, questions)
- Outbound: finding summaries, status updates

Raw tool output, full finding details with metadata, and API keys never leave the machine via the chat channel. If a user asks for raw nmap output, the bot summarizes rather than dumping.

---

## 9. Reply formatting

### Event-to-message mapping

Not every agent event warrants a chat message. The formatter filters and batches events to keep the conversation readable.

| Agent Event | Chat Message | Format |
|---|---|---|
| `tool_selected` | Yes — "Running {tool} against {count} targets..." | Plain text |
| `tool_running` | No — too noisy | Suppressed |
| `tool_complete` | Only if duration > 30s — "httpx finished in 45s" | Plain text |
| `findings_new` | Yes — summarize new findings by type | Embed/Block |
| `analysis` | Yes — smart LLM's key insight | Plain text (quoted) |
| `done` | Yes — final summary with counts + top findings | Rich embed/block |
| `error` | Yes — if tool failed | Plain text with error |
| `iteration_start` | No | Suppressed |
| `cost_update` | Only on request or at session end | Plain text |

### Batching

When the agent produces many findings in rapid succession (e.g., subscope returns 47 domains), the formatter batches them into a single message rather than flooding the thread. The batch window is 5 seconds: after the first new finding, wait 5 seconds, then send a summary of all findings received in that window.

### Done summary

The session completion message is the most important output. It should look like this in Discord:

```
─── Scan Complete ───────────────────
Target:     example.com
Mode:       bounty
Iterations: 14
Duration:   4m 32s
Cost:       $0.034

Findings:
  47 domains (subfinder, subscope)
  12 IPs (dnsx)
  23 live endpoints (httpx)
  156 open ports (nmap)
  14 technologies detected
  3 vulnerabilities (nuclei)
    ⚠ Medium: exposed .env on staging.example.com
    ⚠ Medium: directory listing on docs.example.com
    ⚠ Low: outdated Apache 2.4.29 on 3 hosts

Ask me anything about these findings, or start a new scan.
```

---

## 10. Configuration additions

### New config.yaml sections

```yaml
# Add to existing config.yaml

# Chat channel configuration
channels:
  discord:
    enabled: false
    bot_token: "${DISCORD_BOT_TOKEN}"
    allowed_channels: []
    allowed_users: []
    use_threads: true
    max_concurrent: 3

  slack:
    enabled: false
    bot_token: "${SLACK_BOT_TOKEN}"
    app_token: "${SLACK_APP_TOKEN}"
    allowed_channels: []
    allowed_users: []
    use_threads: true
    max_concurrent: 3

# LLM tier for chat (add to existing llm.tiers)
llm:
  tiers:
    chat:
      provider: anthropic
      model: claude-sonnet-4-20250514
      max_tokens: 2048
      temperature: 0.5
```

### CLI flags

```
# Start with Discord channel enabled
zoidberg --channel discord

# Start with Slack
zoidberg --channel slack

# Start with both channels + WebUI
zoidberg --channel discord --channel slack --webui :8080

# Agent mode only (no headless scan — just listen for chat commands)
zoidberg --agent
```

The `--agent` flag starts Zoidberg without a target. It connects to configured channels and waits for scan commands. The existing `--target` flag continues to work for headless CLI scans.

---

## 11. New dependencies

| Dependency | Purpose | Size impact |
|---|---|---|
| `github.com/bwmarrin/discordgo` | Discord bot API | ~2MB compiled |
| `github.com/slack-go/slack` | Slack Socket Mode + API | ~3MB compiled |

Both are pure Go, no CGO. The total binary size increase is modest. These can be build-tagged (`//go:build discord` / `//go:build slack`) so the binary can be compiled without either if unwanted.

---

## 12. Implementation order

### Phase 1: Channel interface + Discord adapter

**Prerequisites:** Core agent loop runs end-to-end on at least one target.

1. Add `channels` config section to `config.go` with validation
2. Create `internal/channel/gateway.go` — Channel interface, message types, SessionRouter skeleton
3. Create `internal/channel/validate.go` — target input validation
4. Create `internal/channel/discord.go` — Discord adapter with thread support
5. Create `internal/channel/formatter.go` — event-to-message conversion
6. Wire `--channel discord` and `--agent` flags in `main.go`
7. Add `chat` tier to LLM router
8. Implement conversation LLM intent parsing with structured output
9. Connect session router to agent loop + event stream

**Deliverable:** Send "scan example.com" in a Discord DM, get a thread with live updates and a final summary.

### Phase 2: Slack adapter

10. Create `internal/channel/slack.go` — Slack Socket Mode adapter
11. Add Slack Block Kit formatting to `formatter.go`
12. Wire `--channel slack` flag
13. Test with Slack workspace

**Deliverable:** Same experience in Slack as Discord.

### Phase 3: Hardening

14. Batching and rate limiting on outbound messages
15. Session resume from chat (user says "resume my last scan")
16. Concurrent scan limits enforcement
17. Graceful shutdown (drain running scans on SIGTERM)
18. Error recovery (LLM timeout, platform disconnect, tool crash)

### Phase 4: iMessage (optional, future)

19. BlueBubbles adapter (requires macOS host)
20. Simplified text-only formatting (no embeds)

---

## 13. What to explicitly NOT build (scope boundary)

These items will come up as tempting additions. Defer all of them until the core chat mode is stable and has real-world usage.

| Feature | Why defer |
|---|---|
| Skill/plugin registry | YAML manifests are the plugin system. No marketplace needed. |
| Cross-session memory | SQLite sessions are already persistent. Don't add semantic search until there's a real retrieval problem. |
| Agent-to-agent messaging | One scan per conversation is the right abstraction. Multi-agent adds complexity for no clear user benefit. |
| Voice input | Platform voice APIs are unstable. Text is the right interface for security commands. |
| Web dashboard chat | The WebUI already shows events. Adding a chat box to it duplicates the platform adapters without adding value. |
| Auto-remediation | Zoidberg finds things. It should not fix things autonomously. That's a fundamentally different risk profile. |
| Report generation | Worth building eventually, but it's a formatting problem, not a chat mode problem. Add it to the WebUI or CLI first. |

---

## 14. File summary

After implementation, the project adds these files:

```
zoidberg/
├── internal/
│   ├── channel/
│   │   ├── gateway.go       # Channel interface, message types, session router, orchestrator
│   │   ├── discord.go       # Discord adapter (discordgo)
│   │   ├── slack.go         # Slack adapter (Socket Mode)
│   │   ├── formatter.go     # Event → platform message conversion
│   │   └── validate.go      # Target input sanitization
```

**Total new Go files:** 5
**Total new dependencies:** 2 (both pure Go, both build-taggable)
**Modified files:** `config.go` (new channels section), `main.go` (new flags), `config.yaml` (new sections)

The existing agent loop, LLM router, tool system, parser, and store are unchanged.
