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
		discordgo.IntentMessageContent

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
	log.Printf("[discord] Connected as %s", d.session.State.User.Username)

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

	// Plain text message, split at Discord's 2000 char limit.
	text := msg.Text
	for len(text) > 0 {
		chunk := text
		if len(chunk) > 2000 {
			chunk = text[:2000]
			text = text[2000:]
		} else {
			text = ""
		}
		if _, err := d.session.ChannelMessageSend(targetID, chunk); err != nil {
			return err
		}
	}
	return nil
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
	shortID := sessionID
	if len(shortID) > 4 {
		shortID = shortID[:4]
	}
	name := fmt.Sprintf("scan-%s-%s", sanitizeThreadName(target), shortID)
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
