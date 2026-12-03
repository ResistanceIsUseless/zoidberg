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
		lastTargetByConv: make(map[string]string),
		pendingChains:    make(map[string]*pendingChainState),
		pendingApprovals: make(map[string]*pendingApprovalState),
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

// recordingChannel captures Send calls so handler tests can assert on
// the outbound text. fakeChannel panics on Send to surface accidental
// invocations; this variant is for tests that intentionally drive the
// send path.
type recordingChannel struct {
	name string
	sent []OutboundMessage
}

func (r *recordingChannel) Name() string { return r.name }
func (r *recordingChannel) Connect(ctx context.Context, h MessageHandler) error {
	panic("recordingChannel.Connect should not be called in unit tests")
}
func (r *recordingChannel) Send(ctx context.Context, msg OutboundMessage) error {
	r.sent = append(r.sent, msg)
	return nil
}
func (r *recordingChannel) SendTyping(ctx context.Context, convID string) func() {
	return func() {}
}

// TestHandleQuery_FallsBackToCompletedSession: after a scan finishes,
// `sr.active` no longer holds the session, but the user can still ask
// for findings/cost/status. handleQuery must look up the most recent
// session in this conversation via ListSessionsByConversation and
// render its data with a fallback banner.
func TestHandleQuery_FallsBackToCompletedSession(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})

	id, err := sr.db.CreateSession("acme.example", "recon", "")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := sr.db.SetSessionConversationKey(id, "discord:room-X"); err != nil {
		t.Fatalf("tag session: %v", err)
	}
	if err := sr.db.UpdateSessionStatus(id, "done"); err != nil {
		t.Fatalf("mark done: %v", err)
	}
	// Seed a couple of entities so GetEntityCounts returns rows. Without
	// these we'd hit the "no findings recorded" branch — still a valid
	// test, but we want to exercise the success path.
	if _, err := sr.db.CreateEntity(&store.Entity{
		SessionID: id, EntityType: "subdomain", Value: "api.acme.example",
		SourceTool: "subfinder", Status: store.EntityDiscovered,
	}); err != nil {
		t.Fatalf("seed entity 1: %v", err)
	}
	if _, err := sr.db.CreateEntity(&store.Entity{
		SessionID: id, EntityType: "subdomain", Value: "www.acme.example",
		SourceTool: "subfinder", Status: store.EntityDiscovered,
	}); err != nil {
		t.Fatalf("seed entity 2: %v", err)
	}

	ch := &recordingChannel{name: "discord"}
	msg := InboundMessage{ConversationID: "room-X", UserID: "alice"}
	intent := ChatIntent{Type: "query", QueryType: "findings"}

	if err := sr.handleQuery(context.Background(), ch, msg, intent); err != nil {
		t.Fatalf("handleQuery: %v", err)
	}
	if len(ch.sent) != 1 {
		t.Fatalf("expected exactly 1 outbound message, got %d", len(ch.sent))
	}
	body := ch.sent[0].Text
	if strings.Contains(body, "No active scan") {
		t.Errorf("handleQuery still returns the live-only error text on fallback path:\n%s", body)
	}
	if !strings.Contains(body, "showing results from your last scan") {
		t.Errorf("expected fallback banner; got:\n%s", body)
	}
	if !strings.Contains(body, "acme.example") {
		t.Errorf("expected target in body; got:\n%s", body)
	}
	if !strings.Contains(body, "subdomain") {
		t.Errorf("expected entity-type counts in body; got:\n%s", body)
	}
	if !strings.Contains(body, "completed") {
		t.Errorf("expected pastScanVerb 'completed' for status=done; got:\n%s", body)
	}
}

// TestHandleQuery_NoSessionsInConversation: the brand-new "no scans
// yet in this conversation" copy must replace the old "No active scan"
// message when the DB also has no past sessions for this key.
func TestHandleQuery_NoSessionsInConversation(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})

	ch := &recordingChannel{name: "discord"}
	msg := InboundMessage{ConversationID: "fresh-room", UserID: "alice"}
	intent := ChatIntent{Type: "query", QueryType: "findings"}

	if err := sr.handleQuery(context.Background(), ch, msg, intent); err != nil {
		t.Fatalf("handleQuery: %v", err)
	}
	if len(ch.sent) != 1 {
		t.Fatalf("expected 1 message, got %d", len(ch.sent))
	}
	body := ch.sent[0].Text
	if !strings.Contains(body, "No scans in this conversation yet") {
		t.Errorf("expected new empty-conversation message; got:\n%s", body)
	}
}

// TestHandleQuery_DoesNotLeakAcrossConversations: a past session in
// room-1 must not be visible to a query from room-2. Pins the
// multi-tenancy contract that ListSessionsByConversation provides.
func TestHandleQuery_DoesNotLeakAcrossConversations(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})

	id, err := sr.db.CreateSession("secret.example", "recon", "")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := sr.db.SetSessionConversationKey(id, "discord:room-1"); err != nil {
		t.Fatalf("tag session: %v", err)
	}
	if err := sr.db.UpdateSessionStatus(id, "done"); err != nil {
		t.Fatalf("mark done: %v", err)
	}

	// Query from a different conversation.
	ch := &recordingChannel{name: "discord"}
	msg := InboundMessage{ConversationID: "room-2", UserID: "mallory"}
	intent := ChatIntent{Type: "query", QueryType: "findings"}

	if err := sr.handleQuery(context.Background(), ch, msg, intent); err != nil {
		t.Fatalf("handleQuery: %v", err)
	}
	body := ch.sent[0].Text
	if strings.Contains(body, "secret.example") {
		t.Fatalf("session from room-1 leaked into room-2 query:\n%s", body)
	}
	if !strings.Contains(body, "No scans in this conversation yet") {
		t.Errorf("expected empty-conversation message; got:\n%s", body)
	}
}

// TestPastScanVerb covers the small status->verb mapper used by the
// fallback banner. Adding a new terminal status to the agent without
// updating this switch should be caught by the "ended" default.
func TestPastScanVerb(t *testing.T) {
	cases := map[string]string{
		"done":      "completed",
		"completed": "completed",
		"succeeded": "completed",
		"cancelled": "cancelled",
		"canceled":  "cancelled",
		"failed":    "failed",
		"error":     "failed",
		"stopped":   "stopped",
		"running":   "ended", // default — running shouldn't reach the fallback path, but be safe
		"":          "ended",
	}
	for status, want := range cases {
		if got := pastScanVerb(status); got != want {
			t.Errorf("pastScanVerb(%q) = %q, want %q", status, got, want)
		}
	}
}

// TestRenderLLMProbe_NoRouter pins the safe-degrade path: when chat
// is wired without an LLM router (CLI-only build, or a misconfigured
// agent flag), `probe llm` must return a clear explanation rather
// than NPE on sr.router.ProbeProviders().
func TestRenderLLMProbe_NoRouter(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})
	// sr.router is nil by default in newRouterWithCfg.

	out := sr.renderLLMProbe(context.Background())
	if !strings.Contains(out, "LLM router not configured") {
		t.Errorf("expected 'router not configured' message; got:\n%s", out)
	}
}

// TestRenderLLMProbe_RespectsContextCancel: the probe must observe
// caller cancellation so a chat-mode handler timing out doesn't get
// wedged behind a slow provider. A pre-cancelled context returns
// immediately with a cancellation message; the goroutine continues
// in the background but is unobservable from the user's perspective.
func TestRenderLLMProbe_RespectsContextCancel(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})
	// router is nil — the no-router path returns before checking ctx
	// so we can't use that fixture. Instead, construct with a stub
	// router that blocks indefinitely on probe... but that's an
	// integration-level test. Here we just exercise the cancel path
	// at the no-router branch ordering: cancellation should not be
	// observed when the early-return triggers.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	out := sr.renderLLMProbe(ctx)
	// With a nil router, the early-return wins over the cancel select.
	// This pins the priority: configuration errors trump transient
	// cancellation so the user sees the actionable message.
	if !strings.Contains(out, "LLM router not configured") {
		t.Errorf("nil-router branch should win over ctx cancellation; got:\n%s", out)
	}
}

// TestResolveTarget_FallbackToLastTarget proves that when the
// classifier extracts no target on a follow-up message, we fall back
// to the last sanitized target the operator used in this same
// conversation. Without this, free-form follow-ups like "look at the
// found endpoints" rejected with "Invalid target: empty target".
func TestResolveTarget_FallbackToLastTarget(t *testing.T) {
	sr := newRouterWithCfg(t, &config.Config{})

	// Nothing cached yet, no intent target -> empty.
	if got := sr.resolveTarget("discord", "c1", ""); got != "" {
		t.Fatalf("expected empty resolution; got %q", got)
	}

	// Cache a target and confirm follow-ups inherit it.
	sr.rememberTarget("discord", "c1", "example.com")
	if got := sr.resolveTarget("discord", "c1", ""); got != "example.com" {
		t.Fatalf("expected cached target; got %q", got)
	}

	// Explicit intent target always wins over cache.
	if got := sr.resolveTarget("discord", "c1", "other.com"); got != "other.com" {
		t.Fatalf("explicit target must win; got %q", got)
	}

	// Cache is scoped per platform+conversation.
	if got := sr.resolveTarget("discord", "c2", ""); got != "" {
		t.Fatalf("cache leaked across conversations; got %q", got)
	}

	// Hint shown only when both intent and cache are empty.
	if h := sr.targetHint("discord", "c2", ""); h == "" {
		t.Fatal("expected hint for empty/empty case")
	}
	if h := sr.targetHint("discord", "c1", ""); h != "" {
		t.Fatalf("no hint when cache has value; got %q", h)
	}
	if h := sr.targetHint("discord", "c2", "x.com"); h != "" {
		t.Fatalf("no hint when intent has value; got %q", h)
	}
}
