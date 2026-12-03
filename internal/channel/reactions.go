// reactions.go — optional reaction-based interaction surface for
// channel adapters that support it (currently Discord).
//
// Background: the Tier-2 approval flow lands a numbered prompt in
// chat and blocks on the operator's reply. Phase 1 implemented this
// with text replies (yes/no/index list) — it works everywhere
// (Discord, iMessage, terminal) but feels heavy for the common case
// of "yes, run them all" where a one-tap reaction is the right
// affordance.
//
// Phase 2 adds reaction support as an OPTIONAL capability so the
// existing text-reply path stays as the universal fallback.
// Channels declare reaction support via type assertion against the
// three interfaces below; adapters that don't implement them are
// silently routed through the text-reply path. This keeps the
// gateway free of platform-specific switches and makes adding a
// new reaction-capable adapter (Slack, Teams) a localized change.
//
// The split into three interfaces (SenderWithID, Reactor,
// ReactionListener) reflects the three things the approval flow
// needs that aren't present in the base Channel surface:
//
//   1. SenderWithID returns the platform message ID of a posted
//      message — required so we can correlate later reaction
//      events to the prompt they're reacting to.
//
//   2. Reactor adds a reaction to a known message — used to
//      pre-seed the prompt with ✅/❌ "buttons" the operator taps.
//
//   3. ReactionListener registers a handler for reaction-add
//      events — the gateway's hook back into reaction-driven
//      decision delivery.
//
// All three must be satisfied for the reaction path to engage; if
// any one is missing, the approval flow falls back to text. This
// is by design: it's better to have one consistent prompt mode
// per channel than a mismatched UX where an operator sees ✅
// buttons but their tap goes nowhere because the listener wasn't
// wired.

package channel

import "context"

// SenderWithID is an optional Channel capability: a Send variant
// that returns the platform's message ID for the posted message.
// Channels implementing this enable reaction-driven flows; others
// remain text-only.
//
// Contract: messageID is the ID of the FINAL chunk written when
// the message was split for length (Send already splits at the
// platform's char limit). Approval prompts are short — single
// chunk — so this rarely matters in practice; documenting it so
// callers don't assume "ID of the first chunk". If the message
// produced zero chunks (empty body, all whitespace), messageID is
// "" and err is nil — the caller should handle by falling back to
// a non-empty body before retrying.
type SenderWithID interface {
	SendWithID(ctx context.Context, msg OutboundMessage) (messageID string, err error)
}

// Reactor is an optional Channel capability: add a single emoji
// reaction to a known platform message. Used by the approval flow
// to pre-seed prompts with tappable ✅/❌ buttons.
//
// Emoji format is the bare unicode codepoint (e.g. "✅", "❌") for
// standard emoji. Custom-emoji support (Discord's name:id syntax)
// is intentionally out of scope — the approval flow uses standard
// emoji exclusively so the same prompt renders identically on
// every reaction-capable platform we add.
//
// Errors are non-fatal at the call site: the prompt is already
// posted, and a missing reaction degrades the UX (operator types
// instead of taps) but doesn't break the approval flow. Callers
// log and continue.
type Reactor interface {
	AddReaction(ctx context.Context, conversationID, messageID, emoji string) error
}

// ReactionListener is an optional Channel capability: register a
// callback for reaction-add events on messages in conversations
// the bot can see. Channels implementing this also fire the
// callback for reactions on the bot's OWN messages — the gateway
// filters by message ID against pendingApprovals to decide which
// reactions to act on, so the adapter doesn't need self-message
// suppression logic.
//
// The handler MUST be safe to call concurrently with the
// MessageHandler — both run on the adapter's event loop. The
// gateway's SessionRouter takes its own lock before mutating
// pending state, so concurrent reaction events on different
// approvals don't race.
//
// Why register-style (not Connect-multiplexed): the channel's
// Connect method is already established as "blocks until ctx
// cancelled, calls handler for messages". Adding a second
// callback to that signature would force every adapter to learn
// about reactions even when they can't deliver them. A separate
// register call lets reaction-capable adapters opt in
// post-Connect.
type ReactionListener interface {
	OnReaction(handler ReactionHandler)
}

// ReactionHandler is invoked by a ReactionListener-implementing
// channel for each reaction-add event. The gateway's
// SessionRouter wires one of these per channel during Start.
type ReactionHandler func(ctx context.Context, event ReactionEvent)

// ReactionEvent is the platform-normalized reaction payload.
// Mirrors InboundMessage's shape so handlers feel familiar; the
// Emoji field carries the unicode codepoint (or, for custom
// emoji, the platform-specific name — the gateway only acts on
// known unicode emojis from approvalDecisionForEmoji and ignores
// the rest).
type ReactionEvent struct {
	Platform       string
	ConversationID string
	MessageID      string
	UserID         string
	UserDisplay    string
	Emoji          string
}

// approvalDecisionForEmoji maps a reaction's emoji to the approval
// flow's decision. Unknown emojis return ("", false) and the
// reaction is ignored — operators are free to react with whatever
// they want without it affecting the run.
//
// Why two emojis per decision: ✅/❌ are the discoverable defaults
// the prompt seeds; 🚀/🛑 are aliases for operators who reach for
// dramatic emoji ("ship it!" / "abort!") and shouldn't be told
// they typed wrong. The pendingApprovalState's pre-seeded set
// uses ✅/❌ exclusively so the visible UX is consistent; aliases
// only matter when an operator volunteers them.
//
// Returns:
//   - approveAll=true,  ok=true → green-light every proposed chain
//   - approveAll=false, ok=true → decline every proposed chain
//   - ok=false                  → unknown emoji, ignore
func approvalDecisionForEmoji(emoji string) (approveAll bool, ok bool) {
	switch emoji {
	case "✅", "🚀":
		return true, true
	case "❌", "🛑":
		return false, true
	}
	return false, false
}

// approvalSeedEmojis are the emojis the prompt pre-seeds as
// tappable buttons. Order matters: Discord renders reactions in
// add-order so ✅ appears before ❌.
var approvalSeedEmojis = []string{"✅", "❌"}
