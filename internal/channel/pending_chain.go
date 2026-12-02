package channel

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"
)

// pendingChainState tracks an in-flight chain-inputs collection
// flow. We register one per conversation when handleChain is called
// for a chain that declares an `inputs:` map but the operator hasn't
// supplied all values yet. Subsequent inbound messages from the same
// conversation are first run through tryConsumePendingChain (see
// Route in gateway.go); if all required keys are now satisfied we
// synthesize a ChatIntent with the collected Inputs and re-enter
// handleChain to actually dispatch.
//
// Why a separate type instead of stuffing this on ManagedSession:
// pending state predates any session (no DB row, no ScanRunID yet)
// and we don't want a half-allocated ManagedSession showing up in
// ActiveSessions(). When the collection completes the gateway
// allocates a real ManagedSession from scratch via dispatchChain.
type pendingChainState struct {
	ChainName string
	// Sanitized target. Captured at first call so a follow-up reply
	// like "url=… token=…" can re-enter handleChain without making
	// the operator re-state the host.
	Target string
	// Required is the sorted list of input keys declared by the
	// chain YAML. Used both for stable prompt rendering and for
	// completeness checks.
	Required []string
	// Descriptions mirrors ChainSummary.Inputs (key → human text)
	// so we can show the operator what each prompt means.
	Descriptions map[string]string
	// Provided is the running collection of key→value pairs supplied
	// by the operator across one or more replies.
	Provided map[string]string
	// CreatedAt is wall-clock at first prompt. Used by the TTL sweep
	// to expire stale collections — if the operator walks away
	// halfway through, we don't want the next "hi" message to
	// accidentally become a chain input.
	CreatedAt time.Time
}

// pendingChainTTL caps how long a collection stays open. Long enough
// for an operator to copy/paste a token from a password manager,
// short enough that an abandoned session doesn't capture the next
// unrelated message as a key=value line.
const pendingChainTTL = 10 * time.Minute

// missingKeys returns the still-unfilled required input keys in
// declaration order. Empty slice means the collection is complete
// and the chain can be dispatched.
func (p *pendingChainState) missingKeys() []string {
	out := make([]string, 0, len(p.Required))
	for _, k := range p.Required {
		if _, ok := p.Provided[k]; !ok {
			out = append(out, k)
		}
	}
	return out
}

// startPendingChain registers a new pending collection and sends the
// initial prompt listing every required input with its description.
// Called from handleChain when the chain needs inputs and none were
// supplied with the original request. Returns the prompt text so
// tests can assert on it without round-tripping through the Channel
// mock.
func (sr *SessionRouter) startPendingChain(ctx context.Context, ch Channel, msg InboundMessage, summary *ChainSummary, sanitized string) error {
	required := make([]string, 0, len(summary.Inputs))
	for k := range summary.Inputs {
		required = append(required, k)
	}
	sort.Strings(required)

	state := &pendingChainState{
		ChainName:    summary.Name,
		Target:       sanitized,
		Required:     required,
		Descriptions: summary.Inputs,
		Provided:     map[string]string{},
		CreatedAt:    time.Now(),
	}

	key := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)
	sr.mu.Lock()
	sr.pendingChains[key] = state
	sr.mu.Unlock()

	return ch.Send(ctx, OutboundMessage{
		ConversationID: msg.ConversationID,
		Text:           renderPendingPrompt(state, true),
	})
}

// renderPendingPrompt formats the operator-facing message describing
// what's still needed. `initial` controls the lead-in copy so the
// first prompt frames the flow ("Chain X needs:") while follow-up
// re-prompts after a partial reply just say "Still need:".
func renderPendingPrompt(p *pendingChainState, initial bool) string {
	var b strings.Builder
	if initial {
		fmt.Fprintf(&b, "Chain `%s` (target `%s`) needs the following inputs before it can run:\n\n",
			p.ChainName, p.Target)
	} else {
		b.WriteString("Still need:\n\n")
	}
	for _, k := range p.missingKeys() {
		desc := p.Descriptions[k]
		if desc == "" {
			desc = "(no description)"
		}
		fmt.Fprintf(&b, "• `%s` — %s\n", k, desc)
	}
	b.WriteString("\nReply with one `key=value` per line (quotes optional). " +
		"Say `cancel` to abort. The collection expires after 10 minutes.")
	return b.String()
}

// parseInputReply extracts key=value pairs from an operator reply.
// Accepted formats per line: `key=value`, `key: value`, `key value`.
// Quoted values (single or double) have the quotes stripped. Unknown
// keys are returned via `unknown` so the consumer can warn instead
// of silently dropping them — easier to debug an LLM-generated reply
// or a typo. Empty/whitespace lines are skipped.
func parseInputReply(text string, allowed map[string]string) (provided map[string]string, unknown []string) {
	provided = map[string]string{}
	allow := func(k string) bool {
		_, ok := allowed[k]
		return ok
	}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		// Skip markdown-style list bullets the operator may copy
		// from the prompt back at us.
		line = strings.TrimPrefix(line, "•")
		line = strings.TrimPrefix(line, "-")
		line = strings.TrimPrefix(line, "*")
		line = strings.TrimSpace(line)

		var key, val string
		switch {
		case strings.Contains(line, "="):
			parts := strings.SplitN(line, "=", 2)
			key, val = parts[0], parts[1]
		case strings.Contains(line, ":"):
			parts := strings.SplitN(line, ":", 2)
			key, val = parts[0], parts[1]
		default:
			// Single-token line ("token=") with no separator — not
			// a parsable pair; skip. The completeness check will
			// surface the missing key.
			continue
		}
		key = strings.TrimSpace(strings.Trim(key, "`"))
		val = strings.TrimSpace(val)
		// Strip surrounding quotes (single or double) from values
		// pasted out of shell history.
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') ||
				(val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
		}
		if key == "" || val == "" {
			continue
		}
		if !allow(key) {
			unknown = append(unknown, key)
			continue
		}
		provided[key] = val
	}
	return provided, unknown
}

// tryConsumePendingChain is the Route hook that inspects a fresh
// inbound message for an in-flight chain-input collection. Returns
// true when the message was consumed (either: cancelled, partial,
// or completed) so Route knows to skip its normal classify+dispatch
// path. Returns false when no pending state exists for this
// conversation — Route then proceeds with the standard intent
// classifier.
//
// Expiry is handled inline: if the pending state is older than
// pendingChainTTL we drop it and return false so the message goes
// through the normal classifier. This avoids a silent capture of an
// unrelated "hi" message hours after an abandoned collection.
func (sr *SessionRouter) tryConsumePendingChain(ctx context.Context, ch Channel, msg InboundMessage) bool {
	key := fmt.Sprintf("%s:%s", ch.Name(), msg.ConversationID)

	sr.mu.Lock()
	state, ok := sr.pendingChains[key]
	if ok && time.Since(state.CreatedAt) > pendingChainTTL {
		delete(sr.pendingChains, key)
		sr.mu.Unlock()
		log.Printf("[channel] pending chain %q for %s expired (>%s)", state.ChainName, key, pendingChainTTL)
		return false
	}
	sr.mu.Unlock()
	if !ok {
		return false
	}

	body := strings.TrimSpace(msg.Text)
	if strings.EqualFold(body, "cancel") || strings.EqualFold(body, "abort") {
		sr.mu.Lock()
		delete(sr.pendingChains, key)
		sr.mu.Unlock()
		_ = ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           fmt.Sprintf("Cancelled pending chain `%s`.", state.ChainName),
		})
		return true
	}

	provided, unknown := parseInputReply(body, state.Descriptions)

	// Merge into the running collection. We hold sr.mu across the
	// merge and the completeness check so a second concurrent
	// reply from the same conversation can't race past us with the
	// same final value.
	sr.mu.Lock()
	for k, v := range provided {
		state.Provided[k] = v
	}
	missing := state.missingKeys()
	if len(missing) > 0 {
		sr.mu.Unlock()
		text := ""
		if len(unknown) > 0 {
			text = fmt.Sprintf("Ignored unknown key(s): %s\n\n", strings.Join(unknown, ", "))
		}
		text += renderPendingPrompt(state, false)
		_ = ch.Send(ctx, OutboundMessage{
			ConversationID: msg.ConversationID,
			Text:           text,
		})
		return true
	}
	// Collection complete: clear pending state, snapshot the inputs,
	// then dispatch outside the lock.
	delete(sr.pendingChains, key)
	finalInputs := make(map[string]string, len(state.Provided))
	for k, v := range state.Provided {
		finalInputs[k] = v
	}
	chainName := state.ChainName
	target := state.Target
	sr.mu.Unlock()

	intent := ChatIntent{
		Type:      "chain",
		ChainName: chainName,
		Target:    target,
		Inputs:    finalInputs,
	}
	if err := sr.handleChain(ctx, ch, msg, intent); err != nil {
		log.Printf("[channel] handleChain (post-collection) failed: %v", err)
	}
	return true
}
