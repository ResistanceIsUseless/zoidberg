package channel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
)

// IMessageAdapter implements Channel for iMessage via a BlueBubbles server.
//
// BlueBubbles (https://bluebubbles.app) is a Mac-based bridge that exposes
// iMessage over a REST API. It must be running on the same Mac that has the
// iMessage account signed in.
//
// This adapter uses HTTP polling rather than Socket.io, avoiding the need for
// an additional dependency. Inbound messages are fetched every PollInterval
// seconds using the /api/v1/message endpoint with an advancing timestamp cursor.
type IMessageAdapter struct {
	cfg    *config.IMessageConfig
	client *http.Client
}

// NewIMessageAdapter creates an iMessage adapter from config.
func NewIMessageAdapter(cfg *config.IMessageConfig) (*IMessageAdapter, error) {
	if cfg.ServerURL == "" {
		return nil, fmt.Errorf("imessage server_url is required")
	}
	if cfg.Password == "" {
		return nil, fmt.Errorf("imessage password is required")
	}
	return &IMessageAdapter{
		cfg:    cfg,
		client: &http.Client{Timeout: 15 * time.Second},
	}, nil
}

func (a *IMessageAdapter) Name() string { return "imessage" }

// Connect verifies the BlueBubbles server is reachable, then polls for
// inbound messages until ctx is cancelled.
func (a *IMessageAdapter) Connect(ctx context.Context, handler MessageHandler) error {
	if err := a.ping(ctx); err != nil {
		return fmt.Errorf("bluebubbles server unreachable: %w", err)
	}
	log.Printf("[imessage] Connected to BlueBubbles at %s", a.cfg.ServerURL)

	// Start cursor at now so we don't replay historical messages.
	cursor := time.Now().UnixMilli()

	interval := time.Duration(a.cfg.PollInterval) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			msgs, newCursor, err := a.fetchMessages(ctx, cursor)
			if err != nil {
				log.Printf("[imessage] Poll error: %v", err)
				continue
			}
			if newCursor > cursor {
				cursor = newCursor
			}
			for _, msg := range msgs {
				if !a.isAllowed(msg.UserID) {
					continue
				}
				handler(ctx, msg)
			}
		}
	}
}

// Send posts a message to a BlueBubbles chat via the REST API.
func (a *IMessageAdapter) Send(ctx context.Context, msg OutboundMessage) error {
	// Split long messages — iMessage has no hard cap but BlueBubbles/AppleScript
	// can time out on very long strings. Keep chunks under 2000 chars.
	text := msg.Text
	for len(text) > 0 {
		chunk := text
		if len(chunk) > 2000 {
			chunk = text[:2000]
			text = text[2000:]
		} else {
			text = ""
		}
		if err := a.sendChunk(ctx, msg.ConversationID, chunk); err != nil {
			return err
		}
	}
	return nil
}

// SendTyping is a no-op for iMessage. The BlueBubbles API does not expose an
// endpoint for sending typing indicators (only receiving them).
func (a *IMessageAdapter) SendTyping(_ context.Context, _ string) func() {
	return func() {}
}

// ── BlueBubbles API calls ──────────────────────────────────────────────────

// bbResponse is the envelope around all BlueBubbles REST responses.
type bbResponse struct {
	Status  int             `json:"status"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

// bbMessage is a single message from the BlueBubbles /api/v1/message endpoint.
type bbMessage struct {
	GUID        string    `json:"guid"`
	Text        string    `json:"text"`
	IsFromMe    bool      `json:"isFromMe"`
	DateCreated int64     `json:"dateCreated"` // milliseconds since epoch
	Handle      bbHandle  `json:"handle"`
	Chats       []bbChat  `json:"chats"`
}

type bbHandle struct {
	Address string `json:"address"` // phone number or iCloud email
}

type bbChat struct {
	GUID string `json:"guid"` // e.g. "iMessage;-;+15551234567"
}

// ping checks that the BlueBubbles server is reachable and the password works.
func (a *IMessageAdapter) ping(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.endpoint("/api/v1/ping"), nil)
	if err != nil {
		return err
	}
	a.addAuth(req)

	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("invalid password")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

// fetchMessages retrieves messages received after the given millisecond timestamp.
// Returns the normalized InboundMessages, the new cursor (latest dateCreated seen),
// and any error.
func (a *IMessageAdapter) fetchMessages(ctx context.Context, afterMs int64) ([]InboundMessage, int64, error) {
	u := a.endpoint("/api/v1/message")
	params := url.Values{}
	params.Set("after", fmt.Sprintf("%d", afterMs))
	params.Set("sort", "ASC")
	params.Set("limit", "100")
	params.Set("withChats", "true")
	params.Set("withHandle", "true")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"?"+params.Encode(), nil)
	if err != nil {
		return nil, afterMs, err
	}
	a.addAuth(req)

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, afterMs, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, afterMs, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, afterMs, fmt.Errorf("API error %d: %s", resp.StatusCode, body)
	}

	var envelope bbResponse
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, afterMs, fmt.Errorf("decode response: %w", err)
	}

	var rawMsgs []bbMessage
	if err := json.Unmarshal(envelope.Data, &rawMsgs); err != nil {
		// Data may be null/empty on first poll.
		return nil, afterMs, nil
	}

	var inbound []InboundMessage
	newCursor := afterMs
	for _, m := range rawMsgs {
		// Skip messages sent by us, empty messages, and non-text (attachments only).
		if m.IsFromMe || strings.TrimSpace(m.Text) == "" {
			if m.DateCreated > newCursor {
				newCursor = m.DateCreated
			}
			continue
		}

		convID := a.chatGUID(m)
		inbound = append(inbound, InboundMessage{
			Platform:        "imessage",
			ConversationID:  convID,
			UserID:          m.Handle.Address,
			UserDisplay:     m.Handle.Address,
			Text:            strings.TrimSpace(m.Text),
			IsDirectMessage: isDM(convID),
		})

		if m.DateCreated > newCursor {
			newCursor = m.DateCreated
		}
	}

	// Advance cursor by 1ms so the next poll's `after` doesn't re-fetch the
	// last message we just processed.
	if len(rawMsgs) > 0 && newCursor >= afterMs {
		newCursor++
	}

	return inbound, newCursor, nil
}

// sendChunk posts a single text chunk to a BlueBubbles chat.
func (a *IMessageAdapter) sendChunk(ctx context.Context, chatGUID, text string) error {
	payload := map[string]string{
		"chatGuid": chatGUID,
		"message":  text,
		"method":   "apple-script",
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		a.endpoint("/api/v1/message/text"), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	a.addAuth(req)

	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("send failed (%d): %s", resp.StatusCode, b)
	}
	return nil
}

// ── Helpers ──────────────────────────────────────────────────────────────

// endpoint builds an absolute URL for a BlueBubbles API path.
func (a *IMessageAdapter) endpoint(path string) string {
	return strings.TrimRight(a.cfg.ServerURL, "/") + path
}

// addAuth appends the password query parameter to the request URL.
func (a *IMessageAdapter) addAuth(req *http.Request) {
	q := req.URL.Query()
	q.Set("password", a.cfg.Password)
	req.URL.RawQuery = q.Encode()
}

// chatGUID returns the best chat GUID for a message. Prefers group chat GUIDs
// so replies stay in the same thread; falls back to the handle address.
func (a *IMessageAdapter) chatGUID(m bbMessage) string {
	for _, c := range m.Chats {
		if c.GUID != "" {
			return c.GUID
		}
	}
	// Fallback: construct a DM GUID from the handle address.
	return "iMessage;-;" + m.Handle.Address
}

// isDM returns true for iMessage direct message chats (the common case).
// Group chats use a "+" separator instead of "-".
func isDM(chatGUID string) bool {
	parts := strings.SplitN(chatGUID, ";", 3)
	return len(parts) == 3 && parts[1] == "-"
}

// isAllowed checks whether a handle address is in the allowlist.
// An empty allowlist permits all handles.
func (a *IMessageAdapter) isAllowed(handle string) bool {
	if len(a.cfg.AllowedHandles) == 0 {
		return true
	}
	for _, h := range a.cfg.AllowedHandles {
		if strings.EqualFold(h, handle) {
			return true
		}
	}
	return false
}
