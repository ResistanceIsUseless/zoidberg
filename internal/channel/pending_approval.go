package channel

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/dispatcher"
)

// pendingApprovalState tracks an in-flight Tier-2 approval prompt.
// Registered by the dispatcher.Config.ApproveFollowups callback we
// build in solverrunner glue: the callback posts the prompt, registers
// this state, and blocks on Reply until either the operator answers
// (consumed by tryConsumePendingApproval), the chain ctx is cancelled,
// or pendingApprovalTTL elapses (auto-decline).
//
// Why a separate type from pendingChainState: different state machine.
// pendingChain collects key=value pairs from possibly multiple replies
// and re-prompts on partial input. Approval is a single-reply yes/no/
// index-list — no merging across replies, and the legitimate happy
// path is "user replies once and we resume". The duplication is small
// enough that sharing infrastructure isn't worth coupling them.
type pendingApprovalState struct {
	// Target carried for prompt context ("Approve follow-ups for
	// `cbord.com`?"). Sanitized at the dispatcher boundary.
	Target string
	// Invs is the validated invocation list the dispatcher is asking
	// the operator to approve. Order is stable so 1-based indexes in
	// the operator's reply map unambiguously back to chain names.
	Invs []dispatcher.ChainInvocation
	// Reply is closed by tryConsumePendingApproval after pushing the
	// approved name set. Nil-safe: the registering callback must not
	// double-close. Buffered (cap 1) so a late reply after the
	// callback's ctx-done branch doesn't deadlock the consumer.
	Reply chan []string
	// CreatedAt for TTL expiry (mirrors pendingChainState).
	CreatedAt time.Time
	// MessageID is the platform message ID of the prompt (set when
	// the channel implements SenderWithID). Used by
	// tryConsumeReaction to correlate reaction-add events back to
	// this state. Empty string when the channel only supports text
	// replies — reaction lookup falls through cleanly in that case.
	//
	// Why store this on the state (not in a separate index): only
	// reactions on THIS message resolve THIS approval, and we already
	// hold the convID-keyed pendingApprovals map. Adding a second
	// messageID-keyed map would double the bookkeeping for one
	// callsite. Linear scan over pending approvals (single-digit
	// concurrent count, in practice 0-2) is fine.
	MessageID string
}

// pendingApprovalTTL caps how long the dispatcher waits on an
// approval reply. Long enough that an operator can context-switch to
// review proposer reasoning (e.g. read the catalog or check Neo4j)
// without timing out, short enough that an abandoned scan doesn't
// hold a goroutine forever. Same value as pendingChainTTL for
// consistency — operators don't need to memorize two timers.
const pendingApprovalTTL = 10 * time.Minute

// shouldAskApproval is the policy gate for the Tier-2 approval flow.
// Default-on for `pentest` (operator wants oversight on intrusive
// CVE validation), default-off for everything else. Env override:
//   - ZOIDBERG_INTERACTIVE=0 — force off, even for pentest
//   - ZOIDBERG_INTERACTIVE=1 — force on, for any mode (including recon)
//
// Implemented here (not in dispatcher) because the gateway is the
// only layer that knows whether the calling channel can actually
// accept a reply — the dispatcher itself is channel-agnostic.
func shouldAskApproval(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ZOIDBERG_INTERACTIVE"))) {
	case "0", "false", "off", "no":
		return false
	case "1", "true", "on", "yes":
		return true
	}
	m := strings.ToLower(strings.TrimSpace(mode))
	return m == "pentest" || m == "pentest-deep"
}

// renderApprovalPrompt formats the operator-facing message listing
// every proposed Tier-2 chain with its index and the proposer's
// reason. The footer text varies by the channel's interaction
// capabilities — when reactions are supported (reactionsAvailable=
// true) we emphasize the tap path; otherwise we show only the
// text-reply path. Both paths remain accepted at all times — the
// reaction-capable footer just adds tap as a faster option.
func renderApprovalPrompt(p *pendingApprovalState, reactionsAvailable bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Tier-2 follow-ups proposed for `%s` (%d):\n\n", p.Target, len(p.Invs))
	for i, inv := range p.Invs {
		reason := strings.TrimSpace(inv.Reason)
		if reason == "" {
			reason = "(no reason given)"
		}
		fmt.Fprintf(&b, "%d. `%s` — %s\n", i+1, inv.Name, reason)
	}
	if reactionsAvailable {
		b.WriteString("\nTap ✅ to run all, ❌ to skip all. " +
			"Or reply with a comma-separated list of numbers or chain names " +
			"(e.g. `1,3` or `validate-iis, validate-jenkins`) for a partial set. " +
			"Auto-declines after 10 minutes.")
	} else {
		b.WriteString("\nReply `yes` / `all` to run everything, `no` / `skip` to run nothing, " +
			"or a comma-separated list of numbers or chain names (e.g. `1,3` or `validate-iis, validate-jenkins`). " +
			"Auto-declines after 10 minutes.")
	}
	return b.String()
}

// parseApprovalReply maps the operator's text reply to the subset of
// invocation names to approve. Recognizes:
//
//   - "yes", "y", "all", "approve", "run" → all names
//   - "no", "n", "skip", "none", "cancel" → empty slice
//   - comma- or whitespace-separated tokens, each either a 1-based
//     index into invs or a (case-insensitive substring match against)
//     chain name. Unknown tokens are returned via `unknown` so the
//     caller can warn rather than silently dropping them.
//
// An empty body is treated as no-op (same as "skip") rather than
// approve-all to avoid a stray newline accidentally launching every
// proposed chain.
func parseApprovalReply(text string, invs []dispatcher.ChainInvocation) (approved []string, unknown []string) {
	body := strings.TrimSpace(strings.ToLower(text))
	if body == "" {
		return nil, nil
	}
	switch body {
	case "yes", "y", "all", "approve", "run", "go":
		out := make([]string, len(invs))
		for i, inv := range invs {
			out[i] = inv.Name
		}
		return out, nil
	case "no", "n", "skip", "none", "cancel", "abort":
		return nil, nil
	}

	// Tokenize on commas or whitespace so "1,3", "1 3", "1, 3" all
	// produce the same set. Strip backticks pasted from markdown.
	splitter := func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	}
	seen := make(map[string]struct{})
	for _, tok := range strings.FieldsFunc(text, splitter) {
		tok = strings.TrimSpace(tok)
		tok = strings.Trim(tok, "`")
		if tok == "" {
			continue
		}
		// Numeric index?
		if n, err := strconv.Atoi(tok); err == nil {
			if n >= 1 && n <= len(invs) {
				name := invs[n-1].Name
				if _, ok := seen[name]; !ok {
					approved = append(approved, name)
					seen[name] = struct{}{}
				}
				continue
			}
			unknown = append(unknown, tok)
			continue
		}
		// Name match (case-insensitive substring). Substring rather
		// than exact so the operator can type "iis" instead of
		// "validate-iis"; the catalog never collides on substrings
		// because validate- and technique- prefixes namespace it.
		lc := strings.ToLower(tok)
		matched := false
		for _, inv := range invs {
			if strings.Contains(strings.ToLower(inv.Name), lc) {
				if _, ok := seen[inv.Name]; !ok {
					approved = append(approved, inv.Name)
					seen[inv.Name] = struct{}{}
				}
				matched = true
			}
		}
		if !matched {
			unknown = append(unknown, tok)
		}
	}
	return approved, unknown
}

// tryConsumePendingApproval is the Route hook that inspects a fresh
// inbound message for an in-flight Tier-2 approval prompt. Returns
// true when the message was consumed (decision delivered to the
// dispatcher) so Route knows to skip its normal classify+dispatch
// path. Returns false when no pending state exists for this
// conversation — Route then proceeds with the standard pending-chain
// then intent-classifier flow.
//
// Symmetric with tryConsumePendingChain: TTL-expired states are
// dropped silently and the message falls through to the normal path.
func (sr *SessionRouter) tryConsumePendingApproval(ctx context.Context, ch Channel, msg InboundMessage) bool {
	key := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)

	sr.mu.Lock()
	state, ok := sr.pendingApprovals[key]
	if ok && time.Since(state.CreatedAt) > pendingApprovalTTL {
		delete(sr.pendingApprovals, key)
		sr.mu.Unlock()
		log.Printf("[channel] pending approval for %s expired (>%s)", key, pendingApprovalTTL)
		return false
	}
	sr.mu.Unlock()
	if !ok {
		return false
	}

	approved, unknown := parseApprovalReply(msg.Text, state.Invs)

	// Clear before delivering so a duplicate reply (e.g. operator
	// double-tapped Enter) doesn't double-close the channel.
	sr.mu.Lock()
	delete(sr.pendingApprovals, key)
	sr.mu.Unlock()

	// Acknowledge before resuming the dispatcher so the operator sees
	// the decision was registered. If unknown tokens slipped in,
	// surface them — useful for debugging mistyped chain names.
	var ack string
	switch {
	case len(approved) == 0:
		ack = "Skipping all Tier-2 follow-ups."
	case len(approved) == len(state.Invs):
		ack = fmt.Sprintf("Approved all %d follow-ups: %s", len(approved), strings.Join(approved, ", "))
	default:
		ack = fmt.Sprintf("Approved %d/%d follow-ups: %s", len(approved), len(state.Invs), strings.Join(approved, ", "))
	}
	if len(unknown) > 0 {
		ack += fmt.Sprintf("\n\nIgnored unknown token(s): %s", strings.Join(unknown, ", "))
	}
	_ = ch.Send(ctx, OutboundMessage{
		ConversationID: msg.ConversationID,
		Text:           ack,
		InThread:       true,
	})

	// Buffered chan (cap 1) — non-blocking. The dispatcher goroutine
	// is select'ing on this; once we send, it proceeds. If the
	// dispatcher already gave up (ctx cancelled / TTL), the send
	// fills the buffer and is gc'd with the state.
	state.Reply <- approved
	return true
}

// buildApprovalCallback returns a dispatcher.Config.ApproveFollowups
// closure scoped to a single conversation. It posts the approval
// prompt, registers a pendingApprovalState, and blocks until either
// the operator replies (consumed by tryConsumePendingApproval), the
// dispatcher ctx is cancelled, or pendingApprovalTTL fires the
// auto-decline path.
//
// Auto-decline (TTL or ctx-cancel) returns an empty approved slice
// rather than an error: the dispatcher treats that as "operator
// declined all picks" and finishes the run cleanly with Tier-1
// output. Surfacing an error here would mark Tier-2 as broken in
// the analysis log, which misrepresents an intentional skip.
func (sr *SessionRouter) buildApprovalCallback(ch Channel, convID string) func(ctx context.Context, target string, invs []dispatcher.ChainInvocation) ([]string, error) {
	return func(ctx context.Context, target string, invs []dispatcher.ChainInvocation) ([]string, error) {
		if len(invs) == 0 {
			return nil, nil
		}
		key := fmt.Sprintf("%s:%s", ch.Name(), convID)
		state := &pendingApprovalState{
			Target:    target,
			Invs:      invs,
			Reply:     make(chan []string, 1),
			CreatedAt: time.Now(),
		}

		// Detect reaction capability. All three interfaces must be
		// satisfied — partial support degrades to text-only because
		// a half-wired reaction UX (seed buttons that don't resolve)
		// is worse than the consistent text path.
		sender, hasSender := ch.(SenderWithID)
		reactor, hasReactor := ch.(Reactor)
		_, hasListener := ch.(ReactionListener)
		reactionsAvailable := hasSender && hasReactor && hasListener

		// Detached send ctx so a transient parent-ctx cancel doesn't
		// drop the prompt. The dispatcher passes us a context.WithoutCancel'd
		// ctx (see dispatcher.go), but defense-in-depth.
		sendCtx, sendCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer sendCancel()

		var msgID string
		if reactionsAvailable {
			id, err := sender.SendWithID(sendCtx, OutboundMessage{
				ConversationID: convID,
				Text:           renderApprovalPrompt(state, true),
				InThread:       true,
			})
			if err != nil {
				log.Printf("[channel] approval prompt SendWithID failed, falling back to text: %v", err)
				reactionsAvailable = false
			} else {
				msgID = id
			}
		}
		if !reactionsAvailable {
			_ = ch.Send(sendCtx, OutboundMessage{
				ConversationID: convID,
				Text:           renderApprovalPrompt(state, false),
				InThread:       true,
			})
		}
		state.MessageID = msgID

		// Register state BEFORE seeding reactions so a fast-tapping
		// operator can't fire a reaction event that races the
		// register and gets ignored. Discord delivers
		// MessageReactionAdd asynchronously after the AddReaction
		// API call, but defense-in-depth.
		sr.mu.Lock()
		// Clobber any stale state — only one in-flight approval per
		// conversation, and the gateway serializes scan starts so
		// this is mostly defensive.
		sr.pendingApprovals[key] = state
		sr.mu.Unlock()

		// Seed ✅/❌ reactions when supported. Failures here are
		// non-fatal: the prompt still works via text replies, and
		// the operator just doesn't see pre-tappable buttons. We
		// only log the first failure to avoid spamming the audit
		// log if Discord is rate-limiting the bot.
		if reactionsAvailable && msgID != "" {
			for _, e := range approvalSeedEmojis {
				if err := reactor.AddReaction(sendCtx, convID, msgID, e); err != nil {
					log.Printf("[channel] seed reaction %q failed: %v (text replies still work)", e, err)
					break
				}
			}
		}

		select {
		case approved := <-state.Reply:
			return approved, nil
		case <-time.After(pendingApprovalTTL):
			sr.mu.Lock()
			// Only drop if it's still ours — a racing reply may
			// have already deleted it.
			if cur, ok := sr.pendingApprovals[key]; ok && cur == state {
				delete(sr.pendingApprovals, key)
			}
			sr.mu.Unlock()
			_ = ch.Send(context.Background(), OutboundMessage{
				ConversationID: convID,
				Text:           fmt.Sprintf("Approval timed out after %s — skipping Tier-2 follow-ups.", pendingApprovalTTL),
				InThread:       true,
			})
			return nil, nil
		case <-ctx.Done():
			sr.mu.Lock()
			if cur, ok := sr.pendingApprovals[key]; ok && cur == state {
				delete(sr.pendingApprovals, key)
			}
			sr.mu.Unlock()
			return nil, nil
		}
	}
}

// HandleReaction is the public entrypoint main.go's reaction
// dispatcher calls. Wraps tryConsumeReaction with a stable
// signature for the cmd/zoidberg wiring; all the real work lives
// in tryConsumeReaction. Returns void because reaction handlers
// don't have a meaningful "consumed" caller path — main.go's
// goroutine is fire-and-forget per event.
func (sr *SessionRouter) HandleReaction(ctx context.Context, ch Channel, ev ReactionEvent) {
	sr.tryConsumeReaction(ctx, ch, ev)
}

// tryConsumeReaction is the reaction-driven counterpart to
// tryConsumePendingApproval: a SessionRouter-owned handler that
// fires for every reaction-add event from a ReactionListener
// channel and resolves the matching pending approval if the
// emoji maps to a known decision.
//
// Returns true when the reaction was consumed (state cleared,
// decision delivered to the dispatcher). False when no pending
// approval matched the message ID — the reaction is then ignored
// silently because the bot can see reactions on any message,
// most of which aren't approval prompts.
//
// We look up by (convID, messageID) rather than messageID alone
// because Discord message IDs are globally unique but the
// pending-approvals map is convID-keyed for symmetry with
// tryConsumePendingApproval. Two-step: convID-keyed map lookup,
// then verify the message ID matches the pending state. Linear
// across all pending approvals would also work but the convID
// path is O(1).
func (sr *SessionRouter) tryConsumeReaction(ctx context.Context, ch Channel, ev ReactionEvent) bool {
	approveAll, ok := approvalDecisionForEmoji(ev.Emoji)
	if !ok {
		return false
	}

	key := fmt.Sprintf("%s:%s", ch.Name(), ev.ConversationID)

	sr.mu.Lock()
	state, found := sr.pendingApprovals[key]
	if found && time.Since(state.CreatedAt) > pendingApprovalTTL {
		delete(sr.pendingApprovals, key)
		sr.mu.Unlock()
		log.Printf("[channel] pending approval for %s expired (>%s) — reaction ignored", key, pendingApprovalTTL)
		return false
	}
	if !found || state.MessageID == "" || state.MessageID != ev.MessageID {
		sr.mu.Unlock()
		return false
	}
	delete(sr.pendingApprovals, key)
	sr.mu.Unlock()

	var approved []string
	if approveAll {
		approved = make([]string, len(state.Invs))
		for i, inv := range state.Invs {
			approved[i] = inv.Name
		}
	}

	// Acknowledge so the operator sees the tap registered. We use a
	// fresh ctx (the reaction event ctx may be short-lived from the
	// adapter's event loop). Best-effort send: a missing ack is
	// less bad than a deadlock waiting on a stalled API call.
	ackCtx, ackCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ackCancel()
	var ack string
	if approveAll {
		ack = fmt.Sprintf("Tap registered: approved all %d follow-ups: %s",
			len(approved), strings.Join(approved, ", "))
	} else {
		ack = "Tap registered: skipping all Tier-2 follow-ups."
	}
	_ = ch.Send(ackCtx, OutboundMessage{
		ConversationID: ev.ConversationID,
		Text:           ack,
		InThread:       true,
	})

	state.Reply <- approved
	return true
}
