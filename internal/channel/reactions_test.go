package channel

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/dispatcher"
)

// fakeReactionChannel implements all three optional capability
// interfaces (SenderWithID, Reactor, ReactionListener) so the
// approval flow's reaction-aware branch can be exercised without
// hitting real Discord. The base Channel.Send / SendTyping methods
// are stubs because the approval flow doesn't call them when the
// reaction path is engaged.
type fakeReactionChannel struct {
	name        string
	sentTexts   []string
	sentIDs     []string
	reactions   []reactionAdd
	listener    ReactionHandler
	failSend    bool
	failReact   bool
	mu          sync.Mutex
}

type reactionAdd struct {
	convID, msgID, emoji string
}

func newFakeReactionChannel() *fakeReactionChannel {
	return &fakeReactionChannel{name: "fake"}
}

func (f *fakeReactionChannel) Name() string                                                  { return f.name }
func (f *fakeReactionChannel) Connect(ctx context.Context, h MessageHandler) error           { return nil }
func (f *fakeReactionChannel) SendTyping(ctx context.Context, conv string) (cancel func())   { return func() {} }

func (f *fakeReactionChannel) Send(ctx context.Context, msg OutboundMessage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failSend {
		return errFakeSend
	}
	f.sentTexts = append(f.sentTexts, msg.Text)
	return nil
}

func (f *fakeReactionChannel) SendWithID(ctx context.Context, msg OutboundMessage) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failSend {
		return "", errFakeSend
	}
	id := "msg-" + (string(rune('A' + len(f.sentIDs))))
	f.sentIDs = append(f.sentIDs, id)
	f.sentTexts = append(f.sentTexts, msg.Text)
	return id, nil
}

func (f *fakeReactionChannel) AddReaction(ctx context.Context, conv, msgID, emoji string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failReact {
		return errFakeReact
	}
	f.reactions = append(f.reactions, reactionAdd{conv, msgID, emoji})
	return nil
}

func (f *fakeReactionChannel) OnReaction(handler ReactionHandler) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listener = handler
}

func (f *fakeReactionChannel) snapshot() ([]string, []string, []reactionAdd) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := append([]string(nil), f.sentTexts...)
	i := append([]string(nil), f.sentIDs...)
	r := append([]reactionAdd(nil), f.reactions...)
	return t, i, r
}

var (
	errFakeSend  = &fakeErr{"fake send error"}
	errFakeReact = &fakeErr{"fake react error"}
)

type fakeErr struct{ s string }

func (e *fakeErr) Error() string { return e.s }

// TestApprovalDecisionForEmoji locks in the emoji→decision map,
// including the alias pairs (🚀=✅, 🛑=❌) and the "unknown emoji
// → ignore" contract.
func TestApprovalDecisionForEmoji(t *testing.T) {
	cases := []struct {
		emoji   string
		approve bool
		ok      bool
	}{
		{"✅", true, true},
		{"🚀", true, true},
		{"❌", false, true},
		{"🛑", false, true},
		{"👍", false, false},   // common but ambiguous — not mapped
		{"😀", false, false},
		{"", false, false},
	}
	for _, c := range cases {
		got, ok := approvalDecisionForEmoji(c.emoji)
		if got != c.approve || ok != c.ok {
			t.Errorf("emoji=%q got=(%v,%v) want=(%v,%v)", c.emoji, got, ok, c.approve, c.ok)
		}
	}
}

// TestBuildApprovalCallback_UsesReactionsWhenSupported verifies
// that a channel implementing all three capability interfaces
// gets the reaction-mode footer + seeded ✅/❌ buttons. This is
// the happy path the Discord adapter exercises.
func TestBuildApprovalCallback_UsesReactionsWhenSupported(t *testing.T) {
	sr := &SessionRouter{
		pendingApprovals: make(map[string]*pendingApprovalState),
	}
	ch := newFakeReactionChannel()
	cb := sr.buildApprovalCallback(ch, "conv1")

	invs := []dispatcher.ChainInvocation{
		{Name: "validate-iis", Reason: "windows server detected"},
	}

	resultCh := make(chan []string, 1)
	go func() {
		approved, _ := cb(context.Background(), "example.com", invs)
		resultCh <- approved
	}()

	// Wait for prompt to land + reactions to seed.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, ids, reacts := ch.snapshot()
		if len(ids) > 0 && len(reacts) == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	texts, ids, reacts := ch.snapshot()
	if len(ids) != 1 {
		t.Fatalf("expected 1 SendWithID call, got %d", len(ids))
	}
	if len(reacts) != 2 {
		t.Fatalf("expected 2 seed reactions, got %d", len(reacts))
	}
	if reacts[0].emoji != "✅" || reacts[1].emoji != "❌" {
		t.Errorf("seed emoji order wrong: %+v", reacts)
	}
	if !strings.Contains(texts[0], "Tap ✅") {
		t.Errorf("expected reaction-mode footer, got: %s", texts[0])
	}

	// Resolve via reaction tap (✅) to unblock the goroutine.
	consumed := sr.tryConsumeReaction(context.Background(), ch, ReactionEvent{
		ConversationID: "conv1",
		MessageID:      ids[0],
		Emoji:          "✅",
	})
	if !consumed {
		t.Fatal("expected reaction to be consumed")
	}

	select {
	case approved := <-resultCh:
		if len(approved) != 1 || approved[0] != "validate-iis" {
			t.Errorf("expected approve-all, got %v", approved)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("approval callback didn't return after reaction tap")
	}
}

// TestTryConsumeReaction_RejectsWrongMessageID confirms reactions
// on unrelated messages don't accidentally resolve a pending
// approval. Critical: the bot sees ALL reactions in the channel,
// most of them on non-prompt messages.
func TestTryConsumeReaction_RejectsWrongMessageID(t *testing.T) {
	sr := &SessionRouter{
		pendingApprovals: make(map[string]*pendingApprovalState),
	}
	ch := newFakeReactionChannel()
	state := &pendingApprovalState{
		Target:    "example.com",
		Invs:      []dispatcher.ChainInvocation{{Name: "x"}},
		Reply:     make(chan []string, 1),
		CreatedAt: time.Now(),
		MessageID: "msg-prompt",
	}
	sr.pendingApprovals["fake:conv1"] = state

	consumed := sr.tryConsumeReaction(context.Background(), ch, ReactionEvent{
		ConversationID: "conv1",
		MessageID:      "msg-other", // different message
		Emoji:          "✅",
	})
	if consumed {
		t.Fatal("reaction on unrelated message must not be consumed")
	}
	if _, still := sr.pendingApprovals["fake:conv1"]; !still {
		t.Fatal("pending approval must remain after rejected reaction")
	}
}

// TestTryConsumeReaction_IgnoresUnknownEmoji ensures arbitrary
// reactions (e.g. 👍, 🎉) on the prompt don't resolve it. Only
// the canonical emoji set delivers a decision.
func TestTryConsumeReaction_IgnoresUnknownEmoji(t *testing.T) {
	sr := &SessionRouter{
		pendingApprovals: make(map[string]*pendingApprovalState),
	}
	ch := newFakeReactionChannel()
	state := &pendingApprovalState{
		Reply:     make(chan []string, 1),
		CreatedAt: time.Now(),
		MessageID: "msg-prompt",
	}
	sr.pendingApprovals["fake:conv1"] = state

	if sr.tryConsumeReaction(context.Background(), ch, ReactionEvent{
		ConversationID: "conv1",
		MessageID:      "msg-prompt",
		Emoji:          "🎉",
	}) {
		t.Fatal("unknown emoji must not resolve approval")
	}
	if _, still := sr.pendingApprovals["fake:conv1"]; !still {
		t.Fatal("pending approval must remain after unknown emoji")
	}
}

// TestTryConsumeReaction_DeclineEmoji verifies ❌ delivers an
// empty approved set (the "skip all" decision).
func TestTryConsumeReaction_DeclineEmoji(t *testing.T) {
	sr := &SessionRouter{
		pendingApprovals: make(map[string]*pendingApprovalState),
	}
	ch := newFakeReactionChannel()
	state := &pendingApprovalState{
		Invs:      []dispatcher.ChainInvocation{{Name: "x"}, {Name: "y"}},
		Reply:     make(chan []string, 1),
		CreatedAt: time.Now(),
		MessageID: "msg-prompt",
	}
	sr.pendingApprovals["fake:conv1"] = state

	if !sr.tryConsumeReaction(context.Background(), ch, ReactionEvent{
		ConversationID: "conv1",
		MessageID:      "msg-prompt",
		Emoji:          "❌",
	}) {
		t.Fatal("❌ must consume reaction")
	}
	select {
	case approved := <-state.Reply:
		if len(approved) != 0 {
			t.Errorf("❌ must deliver empty approved set, got %v", approved)
		}
	case <-time.After(time.Second):
		t.Fatal("Reply channel never received decision")
	}
}

// TestTryConsumeReaction_ExpiredStateDropped reproduces the TTL
// path: a prompt older than pendingApprovalTTL is dropped on
// reaction lookup, mirroring tryConsumePendingApproval's contract.
func TestTryConsumeReaction_ExpiredStateDropped(t *testing.T) {
	sr := &SessionRouter{
		pendingApprovals: make(map[string]*pendingApprovalState),
	}
	ch := newFakeReactionChannel()
	sr.pendingApprovals["fake:conv1"] = &pendingApprovalState{
		Reply:     make(chan []string, 1),
		CreatedAt: time.Now().Add(-2 * pendingApprovalTTL),
		MessageID: "msg-prompt",
	}
	if sr.tryConsumeReaction(context.Background(), ch, ReactionEvent{
		ConversationID: "conv1",
		MessageID:      "msg-prompt",
		Emoji:          "✅",
	}) {
		t.Fatal("expired state must not be consumed")
	}
	if _, still := sr.pendingApprovals["fake:conv1"]; still {
		t.Fatal("expired state must be dropped from map")
	}
}

// TestBuildApprovalCallback_FallsBackOnSendFailure exercises the
// degraded path: SendWithID fails, the callback falls back to
// plain Send and the text-reply prompt. No reactions seeded.
func TestBuildApprovalCallback_FallsBackOnSendFailure(t *testing.T) {
	sr := &SessionRouter{
		pendingApprovals: make(map[string]*pendingApprovalState),
	}
	ch := newFakeReactionChannel()
	ch.failSend = true
	cb := sr.buildApprovalCallback(ch, "conv1")

	resultCh := make(chan []string, 1)
	go func() {
		approved, _ := cb(context.Background(), "example.com",
			[]dispatcher.ChainInvocation{{Name: "validate-iis"}})
		resultCh <- approved
	}()

	// Both SendWithID and the fallback Send fail with our injected
	// error, but the callback still registers state and waits.
	// Cancel via direct state delivery.
	time.Sleep(100 * time.Millisecond)
	sr.mu.Lock()
	state := sr.pendingApprovals["fake:conv1"]
	sr.mu.Unlock()
	if state == nil {
		t.Fatal("state should be registered even when send fails")
	}
	if state.MessageID != "" {
		t.Errorf("MessageID must be empty after SendWithID failure, got %q", state.MessageID)
	}
	state.Reply <- nil // unblock

	select {
	case <-resultCh:
	case <-time.After(time.Second):
		t.Fatal("callback didn't return after Reply delivered")
	}

	_, _, reacts := ch.snapshot()
	if len(reacts) != 0 {
		t.Errorf("no reactions should seed when SendWithID failed, got %d", len(reacts))
	}
}
