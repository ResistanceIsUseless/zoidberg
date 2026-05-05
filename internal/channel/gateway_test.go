package channel

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// fakeChannel is a minimal Channel implementation for unit tests. Only
// Name() is ever called by the code paths exercised here; the other
// methods panic if accidentally invoked, which surfaces test bugs.
type fakeChannel struct{ name string }

func (f *fakeChannel) Name() string { return f.name }
func (f *fakeChannel) Connect(ctx context.Context, h MessageHandler) error {
	panic("fakeChannel.Connect should not be called in unit tests")
}
func (f *fakeChannel) Send(ctx context.Context, msg OutboundMessage) error {
	panic("fakeChannel.Send should not be called in unit tests")
}
func (f *fakeChannel) SendTyping(ctx context.Context, convID string) func() {
	return func() {}
}

// newTestStore returns a fresh on-disk store in a temp dir. The channel
// router uses *store.Store directly, so we need a real backing DB.
func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gateway_test.db")
	s, err := store.New(path, nil)
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// newRouterWithCfg returns a SessionRouter wired with the given config
// and a fresh test store. The LLM/tools deps stay nil because the tests
// here exercise only the helper/render/auth surfaces.
func newRouterWithCfg(t *testing.T, cfg *config.Config) *SessionRouter {
	t.Helper()
	db := newTestStore(t)
	return &SessionRouter{
		db:     db,
		cfg:    cfg,
		active: make(map[string]*ManagedSession),
	}
}

// TestContainsString covers the package's tiny membership helper. It's
// used by authorize() so a regression here would silently break the
// allowlist gate.
func TestContainsString(t *testing.T) {
	cases := []struct {
		name  string
		slice []string
		s     string
		want  bool
	}{
		{"empty slice", nil, "x", false},
		{"hit", []string{"a", "b", "c"}, "b", true},
		{"miss", []string{"a", "b"}, "z", false},
		{"case sensitive", []string{"User"}, "user", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := containsString(tc.slice, tc.s); got != tc.want {
				t.Errorf("containsString(%v, %q) = %v, want %v", tc.slice, tc.s, got, tc.want)
			}
		})
	}
}

// TestFormatAge sanity-checks the coarse age formatter that drives the
// recent-sessions render. The contract: < 1h -> Nm, < 24h -> Nh,
// otherwise Nd.
func TestFormatAge(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name string
		t    time.Time
		want string
	}{
		{"5 minutes", now.Add(-5 * time.Minute), "5m ago"},
		{"3 hours", now.Add(-3 * time.Hour), "3h ago"},
		{"2 days", now.Add(-48 * time.Hour), "2d ago"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatAge(tc.t); got != tc.want {
				t.Errorf("formatAge(%v) = %q, want %q", tc.t, got, tc.want)
			}
		})
	}
}

// TestRenderModes ensures the static modes blurb mentions every mode
// the LLM intent classifier is told it can pick. If a mode is added to
// classifyIntent without updating renderModes, the user-visible help
// drifts from the LLM-visible prompt.
func TestRenderModes(t *testing.T) {
	out := renderModes()
	for _, mode := range []string{"bounty", "ctf", "pentest", "recon", "code_review"} {
		if !strings.Contains(out, mode) {
			t.Errorf("renderModes output missing %q\n--- output ---\n%s", mode, out)
		}
	}
}

// TestAuthorize_AllowsByDefault: with no allowlists set, every user and
// every channel is permitted. This is the dev-mode default.
func TestAuthorize_AllowsByDefault(t *testing.T) {
	cfg := &config.Config{}
	sr := newRouterWithCfg(t, cfg)
	ch := &fakeChannel{name: "discord"}
	msg := InboundMessage{ConversationID: "c1", UserID: "u1"}

	if err := sr.authorize(ch, msg); err != nil {
		t.Errorf("authorize with empty allowlists should pass; got %v", err)
	}
}

// TestAuthorize_RejectsForeignChannel: a non-DM message in a channel
// not on the allowlist must be rejected with ErrChannelNotAllowed.
func TestAuthorize_RejectsForeignChannel(t *testing.T) {
	cfg := &config.Config{}
	cfg.Channels.Discord.AllowedChannels = []string{"allowed-room"}
	sr := newRouterWithCfg(t, cfg)
	ch := &fakeChannel{name: "discord"}
	msg := InboundMessage{ConversationID: "other-room", UserID: "u1"}

	err := sr.authorize(ch, msg)
	if err != ErrChannelNotAllowed {
		t.Errorf("expected ErrChannelNotAllowed, got %v", err)
	}
}

// TestAuthorize_RejectsForeignUser: an unallowed user is rejected even
// if the channel passes (channel allowlist is empty here, so the channel
// check is bypassed).
func TestAuthorize_RejectsForeignUser(t *testing.T) {
	cfg := &config.Config{}
	cfg.Channels.Discord.AllowedUsers = []string{"alice"}
	sr := newRouterWithCfg(t, cfg)
	ch := &fakeChannel{name: "discord"}
	msg := InboundMessage{ConversationID: "c1", UserID: "bob"}

	err := sr.authorize(ch, msg)
	if err != ErrUserNotAllowed {
		t.Errorf("expected ErrUserNotAllowed, got %v", err)
	}
}

// TestAuthorize_DMBypassesChannelList: direct messages skip the channel
// allowlist (since the conversation ID is a DM channel, not a guild
// channel) but still apply the user allowlist.
func TestAuthorize_DMBypassesChannelList(t *testing.T) {
	cfg := &config.Config{}
	cfg.Channels.Discord.AllowedChannels = []string{"only-this-room"}
	cfg.Channels.Discord.AllowedUsers = []string{"alice"}
	sr := newRouterWithCfg(t, cfg)
	ch := &fakeChannel{name: "discord"}

	// DM from alice — channel list bypassed, user list passes.
	if err := sr.authorize(ch, InboundMessage{IsDirectMessage: true, UserID: "alice"}); err != nil {
		t.Errorf("DM from allowed user should pass; got %v", err)
	}
	// DM from bob — channel bypassed, but user list rejects.
	if err := sr.authorize(ch, InboundMessage{IsDirectMessage: true, UserID: "bob"}); err != ErrUserNotAllowed {
		t.Errorf("DM from disallowed user should be rejected; got %v", err)
	}
}

// TestPlatformConfig_DiscordSlackIMessage walks the three known channels
// to verify each maps to the right config sub-tree. An unknown channel
// returns the safe default (MaxConcurrent=3, no allowlists).
func TestPlatformConfig_DiscordSlackIMessage(t *testing.T) {
	cfg := &config.Config{}
	cfg.Channels.Discord.AllowedChannels = []string{"d-room"}
	cfg.Channels.Discord.MaxConcurrent = 7
	cfg.Channels.Slack.AllowedUsers = []string{"slack-alice"}
	cfg.Channels.Slack.MaxConcurrent = 4
	cfg.Channels.IMessage.AllowedHandles = []string{"+15555555555"}
	cfg.Channels.IMessage.MaxConcurrent = 1

	sr := newRouterWithCfg(t, cfg)

	d := sr.platformConfig("discord")
	if len(d.AllowedChannels) != 1 || d.AllowedChannels[0] != "d-room" || d.MaxConcurrent != 7 {
		t.Errorf("discord cfg wrong: %+v", d)
	}

	s := sr.platformConfig("slack")
	if len(s.AllowedUsers) != 1 || s.AllowedUsers[0] != "slack-alice" || s.MaxConcurrent != 4 {
		t.Errorf("slack cfg wrong: %+v", s)
	}

	im := sr.platformConfig("imessage")
	if len(im.AllowedUsers) != 1 || im.AllowedUsers[0] != "+15555555555" || im.MaxConcurrent != 1 {
		t.Errorf("imessage cfg wrong: %+v", im)
	}

	// Unknown platform falls back to the safe default.
	def := sr.platformConfig("telegram")
	if def.MaxConcurrent != 3 || len(def.AllowedChannels) != 0 || len(def.AllowedUsers) != 0 {
		t.Errorf("default cfg wrong: %+v", def)
	}
}

// TestRenderRecentSessions_ScopedToConversation: the per-conversation
// listing must only show sessions tagged with the matching key. This
// is the multi-tenant data leak fix from the May 2026 punch list.
func TestRenderRecentSessions_ScopedToConversation(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})

	// Two sessions in different conversations.
	idA, err := sr.db.CreateSession("alpha.example", "recon", "")
	if err != nil {
		t.Fatalf("create session A: %v", err)
	}
	if err := sr.db.SetSessionConversationKey(idA, "discord:room-1"); err != nil {
		t.Fatalf("tag session A: %v", err)
	}

	idB, err := sr.db.CreateSession("bravo.example", "recon", "")
	if err != nil {
		t.Fatalf("create session B: %v", err)
	}
	if err := sr.db.SetSessionConversationKey(idB, "discord:room-2"); err != nil {
		t.Fatalf("tag session B: %v", err)
	}

	out := sr.renderRecentSessions("discord:room-1")
	if !strings.Contains(out, "alpha.example") {
		t.Errorf("expected alpha.example in room-1 listing; got:\n%s", out)
	}
	if strings.Contains(out, "bravo.example") {
		t.Errorf("room-2 session leaked into room-1 listing; got:\n%s", out)
	}

	// Empty key falls back to the global view (CLI path) and shows both.
	global := sr.renderRecentSessions("")
	if !strings.Contains(global, "alpha.example") || !strings.Contains(global, "bravo.example") {
		t.Errorf("global view should show both sessions; got:\n%s", global)
	}
}

// TestRenderRecentSessions_EmptyConversation: a conversation with no
// recorded sessions should render the friendly "no sessions yet" hint
// rather than an empty-table embarrassment.
func TestRenderRecentSessions_EmptyConversation(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})
	out := sr.renderRecentSessions("discord:nobody")
	if !strings.Contains(out, "No sessions") {
		t.Errorf("expected 'No sessions' hint; got:\n%s", out)
	}
}
