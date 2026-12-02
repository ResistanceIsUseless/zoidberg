package channel

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
	"github.com/bwmarrin/discordgo"
)

// DiscordAdapter implements Channel for Discord via the discordgo library.
type DiscordAdapter struct {
	session *discordgo.Session
	cfg     *config.DiscordConfig

	// threadIDs maps conversationID (channel ID) → thread ID for active scans.
	threadMu sync.RWMutex
	threadIDs map[string]string
}

// NewDiscordAdapter creates and validates a Discord adapter from config.
func NewDiscordAdapter(cfg *config.DiscordConfig) (*DiscordAdapter, error) {
	if cfg.BotToken == "" {
		return nil, fmt.Errorf("discord bot_token is required")
	}
	s, err := discordgo.New("Bot " + cfg.BotToken)
	if err != nil {
		return nil, fmt.Errorf("discord session: %w", err)
	}
	s.Identify.Intents = discordgo.IntentsGuildMessages |
		discordgo.IntentsDirectMessages |
		discordgo.IntentMessageContent |
		// Reaction intents enable the Phase-2 approval flow:
		// operators tap ✅/❌ on the proposer's prompt instead of
		// typing yes/no. Both guild + DM intents are required —
		// the same prompt can land in either context depending on
		// where the operator started the scan. Without these, the
		// MessageReactionAdd handler registered by OnReaction
		// silently never fires and the approval prompt looks
		// frozen from the operator's perspective.
		discordgo.IntentsGuildMessageReactions |
		discordgo.IntentsDirectMessageReactions

	return &DiscordAdapter{
		session:   s,
		cfg:       cfg,
		threadIDs: make(map[string]string),
	}, nil
}

func (d *DiscordAdapter) Name() string { return "discord" }

// Connect opens the Discord WebSocket and blocks until ctx is cancelled.
func (d *DiscordAdapter) Connect(ctx context.Context, handler MessageHandler) error {
	d.session.AddHandler(func(s *discordgo.Session, m *discordgo.MessageCreate) {
		if m.Author.ID == s.State.User.ID {
			return // skip own messages
		}
		if !d.isAllowed(m) {
			return
		}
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
		return fmt.Errorf("discord open: %w", err)
	}
	// discordgo populates session.State.User asynchronously from the
	// READY gateway event; Open() returns after the websocket handshake
	// but before READY is dispatched. Poll briefly (10×100ms) to avoid
	// a nil deref on first connect. If READY never arrives, just log
	// without the username — connection is still functional.
	username := "(unknown)"
	for i := 0; i < 10; i++ {
		if u := d.session.State.User; u != nil {
			username = u.Username
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	log.Printf("[discord] Connected as %s", username)

	<-ctx.Done()
	return d.session.Close()
}

// Send delivers a message to the specified conversation.
// If msg.InThread is true and a thread exists for the conversation, the
// message is sent there instead of the parent channel.
func (d *DiscordAdapter) Send(ctx context.Context, msg OutboundMessage) error {
	targetID := msg.ConversationID

	if msg.InThread && d.cfg.UseThreads {
		d.threadMu.RLock()
		if threadID, ok := d.threadIDs[msg.ConversationID]; ok {
			targetID = threadID
		}
		d.threadMu.RUnlock()
	}

	// Rich embed if Blocks is a *discordgo.MessageEmbed.
	if embed, ok := msg.Blocks.(*discordgo.MessageEmbed); ok && embed != nil {
		_, err := d.session.ChannelMessageSendEmbed(targetID, embed)
		return err
	}

	// Plain text message, split at Discord's 2000 char limit using a
	// markdown-aware splitter so we don't break code fences, lists, or
	// bold markers across chunks.
	for _, chunk := range splitMarkdown(msg.Text, 2000) {
		if chunk == "" {
			continue
		}
		if _, err := d.session.ChannelMessageSend(targetID, chunk); err != nil {
			return err
		}
	}
	return nil
}

// SendWithID is the SenderWithID-interface variant of Send: same
// delivery path, but returns the platform message ID of the LAST
// chunk written. Approval prompts fit in one chunk (well under
// Discord's 2000-char limit), so in practice this is the only
// chunk's ID. We deliberately don't return the slice of all
// chunk IDs — the approval flow only needs to attach reactions to
// the prompt's anchor, and that's the final chunk by convention
// (the seed reactions go on the LAST visible message so they
// appear adjacent to the call-to-action footer).
//
// On empty body (all whitespace), returns ("", nil): the caller
// is expected to fall back to a non-empty body. The text-reply
// approval path never produces empty bodies, but defending the
// invariant makes the contract explicit.
func (d *DiscordAdapter) SendWithID(ctx context.Context, msg OutboundMessage) (string, error) {
	targetID := msg.ConversationID
	if msg.InThread && d.cfg.UseThreads {
		d.threadMu.RLock()
		if threadID, ok := d.threadIDs[msg.ConversationID]; ok {
			targetID = threadID
		}
		d.threadMu.RUnlock()
	}

	if embed, ok := msg.Blocks.(*discordgo.MessageEmbed); ok && embed != nil {
		sent, err := d.session.ChannelMessageSendEmbed(targetID, embed)
		if err != nil {
			return "", err
		}
		return sent.ID, nil
	}

	var lastID string
	for _, chunk := range splitMarkdown(msg.Text, 2000) {
		if chunk == "" {
			continue
		}
		sent, err := d.session.ChannelMessageSend(targetID, chunk)
		if err != nil {
			return lastID, err
		}
		lastID = sent.ID
	}
	return lastID, nil
}

// AddReaction implements the Reactor optional capability: attach
// a single emoji reaction to a known message. Used by the
// approval flow to pre-seed ✅/❌ buttons.
//
// Errors here are non-fatal at the call site; the prompt has
// already landed and missing seed reactions just mean the
// operator types instead of taps. Discord rejects reactions on
// messages older than 14 days (channel.ChannelMessage scope),
// but approval prompts are seconds old in practice.
//
// The conversationID parameter resolves through the same thread
// routing the Send path uses: if the bot is operating in a
// thread, reactions land on the thread copy of the message. We
// don't accept a separate channelID because the approval flow
// only ever reacts to messages it just posted, and SendWithID's
// targetID resolution already handled the thread switch.
func (d *DiscordAdapter) AddReaction(ctx context.Context, conversationID, messageID, emoji string) error {
	targetID := conversationID
	if d.cfg.UseThreads {
		d.threadMu.RLock()
		if threadID, ok := d.threadIDs[conversationID]; ok {
			targetID = threadID
		}
		d.threadMu.RUnlock()
	}
	return d.session.MessageReactionAdd(targetID, messageID, emoji)
}

// OnReaction implements the ReactionListener optional capability:
// register a callback for reaction-add events. Discord's
// MessageReactionAdd event fires for ALL reactions visible to the
// bot, including the bot's own seed reactions — the gateway
// filters those out by checking the reacting user against the
// bot's user ID. We don't filter here because the gateway's
// pendingApprovals lookup naturally rejects reactions that don't
// match a registered prompt, and adding self-filter logic to the
// adapter would couple it to bot-identity state that's already
// tracked in the gateway.
//
// Multiple registrations are allowed but uncommon; we install
// one handler per call. The gateway registers exactly once per
// SessionRouter Start, so this stays simple.
func (d *DiscordAdapter) OnReaction(handler ReactionHandler) {
	d.session.AddHandler(func(s *discordgo.Session, r *discordgo.MessageReactionAdd) {
		// Skip the bot's own seed reactions — they fire the same
		// event as operator taps and would otherwise instantly
		// resolve every approval prompt with whichever emoji we
		// seeded first.
		if s.State.User != nil && r.UserID == s.State.User.ID {
			return
		}
		// We can't reuse isAllowed (it takes a *MessageCreate);
		// re-implement the AllowedUsers check here. AllowedChannels
		// is harder to apply because reactions don't carry the
		// guild ID consistently — we accept reactions from any
		// channel the bot can see and rely on pendingApprovals
		// keying by ConversationID to scope decisions. A reaction
		// in the wrong channel can't resolve an approval that
		// isn't registered there.
		if len(d.cfg.AllowedUsers) > 0 {
			ok := false
			for _, id := range d.cfg.AllowedUsers {
				if id == r.UserID {
					ok = true
					break
				}
			}
			if !ok {
				return
			}
		}
		handler(context.Background(), ReactionEvent{
			Platform:       "discord",
			ConversationID: r.ChannelID,
			MessageID:      r.MessageID,
			UserID:         r.UserID,
			Emoji:          r.Emoji.Name,
		})
	})
}

// SendTyping shows a typing indicator, refreshing every 8s until cancelled.
func (d *DiscordAdapter) SendTyping(ctx context.Context, conversationID string) func() {
	done := make(chan struct{})
	go func() {
		_ = d.session.ChannelTyping(conversationID)
		ticker := time.NewTicker(8 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				_ = d.session.ChannelTyping(conversationID)
			case <-ctx.Done():
				return
			}
		}
	}()
	return func() { close(done) }
}

// CreateScanThread creates a Discord thread for a scan session and stores its
// ID so subsequent Send calls with InThread=true route to the thread.
// Returns the thread ID or empty string if thread creation is disabled or fails.
func (d *DiscordAdapter) CreateScanThread(channelID, target, sessionID string) string {
	if !d.cfg.UseThreads {
		return ""
	}
	name := fmt.Sprintf("scan-%s-%s", sanitizeThreadName(target), shortID(sessionID, 4))
	thread, err := d.session.MessageThreadStartComplex(channelID, "", &discordgo.ThreadStart{
		Name:                name,
		AutoArchiveDuration: 1440, // 24 hours
		Type:                discordgo.ChannelTypeGuildPublicThread,
	})
	if err != nil {
		log.Printf("[discord] Failed to create thread for %s: %v", target, err)
		return ""
	}
	d.threadMu.Lock()
	d.threadIDs[channelID] = thread.ID
	d.threadMu.Unlock()
	log.Printf("[discord] Created thread %s (%s) for scan of %s", thread.ID, name, target)
	return thread.ID
}

// FindingEmbed builds a Discord embed for a single finding, color-coded by confidence.
func FindingEmbed(f store.Finding) *discordgo.MessageEmbed {
	color := 0x5DC9A5 // teal — informational
	switch f.Confidence {
	case "high":
		color = 0xE24B4A // red
	case "medium":
		color = 0xEF9F27 // amber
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

// ── Helpers ─────────────────────────────────────────────────────────────────

// isAllowed checks whether this message should be processed based on config.
func (d *DiscordAdapter) isAllowed(m *discordgo.MessageCreate) bool {
	if len(d.cfg.AllowedChannels) > 0 && m.GuildID != "" {
		allowed := false
		for _, id := range d.cfg.AllowedChannels {
			if id == m.ChannelID {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	}
	if len(d.cfg.AllowedUsers) > 0 {
		for _, id := range d.cfg.AllowedUsers {
			if id == m.Author.ID {
				return true
			}
		}
		return false
	}
	return true
}

var mentionRegex = regexp.MustCompile(`<@!?(\d+)>`)

// stripMention removes bot mentions from message content.
func stripMention(content, botID string) string {
	content = mentionRegex.ReplaceAllStringFunc(content, func(m string) string {
		sub := mentionRegex.FindStringSubmatch(m)
		if len(sub) > 1 && sub[1] == botID {
			return ""
		}
		return m
	})
	return strings.TrimSpace(content)
}

// getReplyRef extracts the referenced message ID from a reply, if any.
func getReplyRef(m *discordgo.MessageCreate) string {
	if m.MessageReference != nil {
		return m.MessageReference.MessageID
	}
	return ""
}

var nonAlphanumRegex = regexp.MustCompile(`[^a-zA-Z0-9.\-]`)

// sanitizeThreadName makes a target string safe for use as a thread name.
func sanitizeThreadName(target string) string {
	clean := nonAlphanumRegex.ReplaceAllString(target, "-")
	if len(clean) > 40 {
		clean = clean[:40]
	}
	return clean
}
