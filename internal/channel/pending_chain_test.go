package channel

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
)

// captureChannel records every Send so tests can assert on the prompt
// text and on the order/contents of follow-ups across a multi-message
// collection flow. fakeChannel panics in Send, which is the right
// behavior for the help/render tests but not here.
type captureChannel struct {
	name string
	mu   sync.Mutex
	sent []OutboundMessage
}

func (c *captureChannel) Name() string                                       { return c.name }
func (c *captureChannel) Connect(context.Context, MessageHandler) error      { return nil }
func (c *captureChannel) SendTyping(context.Context, string) func()          { return func() {} }
func (c *captureChannel) Send(_ context.Context, m OutboundMessage) error {
	c.mu.Lock()
	c.sent = append(c.sent, m)
	c.mu.Unlock()
	return nil
}
func (c *captureChannel) last() OutboundMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.sent) == 0 {
		return OutboundMessage{}
	}
	return c.sent[len(c.sent)-1]
}

// TestParseInputReply_Basics covers the operator-paste shapes the
// collector needs to tolerate: key=value, key: value, quoted values,
// markdown bullet leftovers, and unknown keys surfaced separately.
func TestParseInputReply_Basics(t *testing.T) {
	allowed := map[string]string{
		"url":         "Authenticated endpoint URL",
		"token":       "Valid JWT token",
		"auth_header": "Authorization scheme (default Bearer)",
	}
	reply := `
url = https://api.example.com/me
- token: "eyJhbGciOi.fake"
• auth_header = Bearer
bogus=ignored
`
	got, unknown := parseInputReply(reply, allowed)

	if got["url"] != "https://api.example.com/me" {
		t.Errorf("url: %q", got["url"])
	}
	if got["token"] != "eyJhbGciOi.fake" {
		t.Errorf("token: %q (quotes should be stripped)", got["token"])
	}
	if got["auth_header"] != "Bearer" {
		t.Errorf("auth_header: %q", got["auth_header"])
	}
	if len(unknown) != 1 || unknown[0] != "bogus" {
		t.Errorf("unknown keys: %v", unknown)
	}
}

// TestParseInputReply_EmptyAndJunk verifies blank lines / valueless
// lines are skipped and produce no false-positive keys.
func TestParseInputReply_EmptyAndJunk(t *testing.T) {
	got, unknown := parseInputReply("\n\n   \nfoo\n", map[string]string{"foo": "x"})
	if len(got) != 0 {
		t.Errorf("expected no parsed pairs; got %v", got)
	}
	if len(unknown) != 0 {
		t.Errorf("expected no unknowns; got %v", unknown)
	}
}

// TestPendingChainState_MissingKeys returns keys in declaration order
// (which startPendingChain sorts) and excludes already-provided ones.
func TestPendingChainState_MissingKeys(t *testing.T) {
	p := &pendingChainState{
		Required:     []string{"a", "b", "c"},
		Descriptions: map[string]string{"a": "", "b": "", "c": ""},
		Provided:     map[string]string{"b": "filled"},
	}
	got := p.missingKeys()
	if strings.Join(got, ",") != "a,c" {
		t.Errorf("missing keys: %v", got)
	}
}

// TestTryConsumePendingChain_NoPending_ReturnsFalse confirms Route's
// fast path: when no collection exists, the consumer must say so and
// not interact with the channel at all (Send would panic on
// fakeChannel — captureChannel here would just record).
func TestTryConsumePendingChain_NoPending_ReturnsFalse(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})
	ch := &captureChannel{name: "discord"}
	msg := InboundMessage{ConversationID: "c1", Text: "hello"}
	if sr.tryConsumePendingChain(context.Background(), ch, msg) {
		t.Fatal("expected false when no pending state exists")
	}
	if len(ch.sent) != 0 {
		t.Errorf("must not Send when no pending: %+v", ch.sent)
	}
}

// TestTryConsumePendingChain_Cancel drops the state and acknowledges.
func TestTryConsumePendingChain_Cancel(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})
	ch := &captureChannel{name: "discord"}
	key := "discord:c1"
	sr.pendingChains[key] = &pendingChainState{
		ChainName: "technique-jwt",
		Target:    "example.com",
		Required:  []string{"url"},
		Provided:  map[string]string{},
		CreatedAt: time.Now(),
	}
	if !sr.tryConsumePendingChain(context.Background(), ch, InboundMessage{ConversationID: "c1", Text: "cancel"}) {
		t.Fatal("expected consumption")
	}
	if _, still := sr.pendingChains[key]; still {
		t.Error("pending state must be cleared on cancel")
	}
	if !strings.Contains(ch.last().Text, "Cancelled") {
		t.Errorf("ack text: %q", ch.last().Text)
	}
}

// TestTryConsumePendingChain_PartialReprompts collects a partial set
// of keys and re-prompts for the rest. The state must remain in place
// (we're not done yet) and only the still-missing keys should appear
// in the follow-up prompt.
func TestTryConsumePendingChain_PartialReprompts(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})
	ch := &captureChannel{name: "discord"}
	key := "discord:c1"
	sr.pendingChains[key] = &pendingChainState{
		ChainName:    "technique-jwt",
		Target:       "example.com",
		Required:     []string{"auth_header", "token", "url"},
		Descriptions: map[string]string{"url": "URL", "token": "JWT", "auth_header": "scheme"},
		Provided:     map[string]string{},
		CreatedAt:    time.Now(),
	}
	if !sr.tryConsumePendingChain(context.Background(), ch, InboundMessage{
		ConversationID: "c1",
		Text:           "url=https://x.example.com",
	}) {
		t.Fatal("expected consumption")
	}
	state, ok := sr.pendingChains[key]
	if !ok {
		t.Fatal("partial reply must keep pending state alive")
	}
	if state.Provided["url"] != "https://x.example.com" {
		t.Errorf("url not stored: %+v", state.Provided)
	}
	reprompt := ch.last().Text
	if !strings.Contains(reprompt, "Still need") {
		t.Errorf("reprompt should lead with 'Still need': %q", reprompt)
	}
	if strings.Contains(reprompt, "`url`") {
		t.Error("reprompt must not list already-filled url")
	}
	if !strings.Contains(reprompt, "`token`") || !strings.Contains(reprompt, "`auth_header`") {
		t.Errorf("reprompt must list missing keys: %q", reprompt)
	}
}

// TestTryConsumePendingChain_ExpiredFallsThrough lets stale pending
// state evaporate so an unrelated message hours later doesn't get
// captured as a chain-inputs reply.
func TestTryConsumePendingChain_ExpiredFallsThrough(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})
	ch := &captureChannel{name: "discord"}
	key := "discord:c1"
	sr.pendingChains[key] = &pendingChainState{
		ChainName: "technique-jwt",
		Required:  []string{"url"},
		Provided:  map[string]string{},
		CreatedAt: time.Now().Add(-2 * pendingChainTTL),
	}
	if sr.tryConsumePendingChain(context.Background(), ch, InboundMessage{ConversationID: "c1", Text: "hi"}) {
		t.Fatal("expired state must fall through")
	}
	if _, still := sr.pendingChains[key]; still {
		t.Error("expired state must be evicted")
	}
}
