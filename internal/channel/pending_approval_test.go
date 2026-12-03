package channel

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/ResistanceIsUseless/zoidberg/internal/dispatcher"
)

// approvalTestSetup constructs a SessionRouter + capture channel for
// the approval flow tests. Channel name is "discord" so the
// pendingApprovals key matches the convID-based key the production
// code computes (`discord:c1`).
func approvalTestSetup(t *testing.T) (*SessionRouter, *captureChannel) {
	t.Helper()
	return newRouterWithCfg(t, &config.Config{}), &captureChannel{name: "discord"}
}

func sampleInvs() []dispatcher.ChainInvocation {
	return []dispatcher.ChainInvocation{
		{Name: "validate-jenkins", Reason: "Jenkins detected on :8080"},
		{Name: "validate-iis", Reason: "IIS server header on root"},
		{Name: "validate-js-secrets", Reason: "Found app.bundle.js"},
	}
}

// TestParseApprovalReply_AllAndNone covers the canonical yes/no tokens.
func TestParseApprovalReply_AllAndNone(t *testing.T) {
	invs := sampleInvs()
	for _, body := range []string{"yes", "Y", "all", "approve", "run", "go"} {
		got, _ := parseApprovalReply(body, invs)
		if len(got) != len(invs) {
			t.Errorf("body=%q: expected all %d names, got %v", body, len(invs), got)
		}
	}
	for _, body := range []string{"no", "N", "skip", "none", "cancel", "abort", ""} {
		got, _ := parseApprovalReply(body, invs)
		if len(got) != 0 {
			t.Errorf("body=%q: expected no approvals, got %v", body, got)
		}
	}
}

// TestParseApprovalReply_Indices accepts numeric index lists in any
// reasonable separator format.
func TestParseApprovalReply_Indices(t *testing.T) {
	invs := sampleInvs()
	for _, body := range []string{"1,3", "1, 3", "1 3", "  1\t3 "} {
		got, _ := parseApprovalReply(body, invs)
		want := []string{"validate-jenkins", "validate-js-secrets"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("body=%q: got %v want %v", body, got, want)
		}
	}
	// Out-of-range indices land in unknown.
	got, unknown := parseApprovalReply("99", invs)
	if len(got) != 0 {
		t.Errorf("oob index should not approve: %v", got)
	}
	if len(unknown) != 1 || unknown[0] != "99" {
		t.Errorf("oob index should surface in unknown: %v", unknown)
	}
}

// TestParseApprovalReply_NameMatch matches case-insensitively on
// substring so operators can type "iis" not "validate-iis".
func TestParseApprovalReply_NameMatch(t *testing.T) {
	invs := sampleInvs()
	got, unknown := parseApprovalReply("iis, jenkins", invs)
	sort.Strings(got)
	want := []string{"validate-iis", "validate-jenkins"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
	if len(unknown) != 0 {
		t.Errorf("expected no unknown, got %v", unknown)
	}
	// Mixed valid + invalid token.
	got, unknown = parseApprovalReply("jenkins, bogusname", invs)
	if len(got) != 1 || got[0] != "validate-jenkins" {
		t.Errorf("got %v want [validate-jenkins]", got)
	}
	if len(unknown) != 1 || unknown[0] != "bogusname" {
		t.Errorf("got unknown %v want [bogusname]", unknown)
	}
}

// TestParseApprovalReply_Dedup ensures a name reachable via both
// index and substring is only included once.
func TestParseApprovalReply_Dedup(t *testing.T) {
	invs := sampleInvs()
	got, _ := parseApprovalReply("1, jenkins, validate-jenkins", invs)
	if len(got) != 1 || got[0] != "validate-jenkins" {
		t.Errorf("got %v want [validate-jenkins]", got)
	}
}

// TestShouldAskApproval covers the env-override + mode-default policy.
func TestShouldAskApproval(t *testing.T) {
	cases := []struct {
		env  string
		mode string
		want bool
	}{
		{"", "pentest", true},
		{"", "recon", false},
		{"", "scan", false},
		{"1", "recon", true},
		{"on", "scan", true},
		{"0", "pentest", false},
		{"off", "pentest", false},
		{"unrecognized", "pentest", true}, // falls through to default
	}
	for _, c := range cases {
		t.Setenv("ZOIDBERG_INTERACTIVE", c.env)
		if got := shouldAskApproval(c.mode); got != c.want {
			t.Errorf("env=%q mode=%q got=%v want=%v", c.env, c.mode, got, c.want)
		}
	}
}

// TestRenderApprovalPrompt smoke-checks the formatted prompt
// contains every chain name + its index in both interaction modes.
func TestRenderApprovalPrompt(t *testing.T) {
	state := &pendingApprovalState{
		Target: "example.com",
		Invs:   sampleInvs(),
	}
	for _, reactionsAvailable := range []bool{false, true} {
		out := renderApprovalPrompt(state, reactionsAvailable)
		for i, inv := range state.Invs {
			if !strings.Contains(out, inv.Name) {
				t.Errorf("[reactions=%v] prompt missing name %q: %s", reactionsAvailable, inv.Name, out)
			}
			idx := []byte{byte('0' + i + 1)}
			if !strings.Contains(out, string(idx)+".") {
				t.Errorf("[reactions=%v] prompt missing index %d.", reactionsAvailable, i+1)
			}
		}
		if !strings.Contains(out, "example.com") {
			t.Errorf("[reactions=%v] prompt missing target: %s", reactionsAvailable, out)
		}
		// Mode-specific footer assertions: reaction prompt
		// mentions the tap path; text-only does not.
		if reactionsAvailable {
			if !strings.Contains(out, "✅") || !strings.Contains(out, "❌") {
				t.Errorf("reaction-mode prompt missing tap emojis: %s", out)
			}
		} else {
			if strings.Contains(out, "Tap ✅") {
				t.Errorf("text-only prompt should not mention tap: %s", out)
			}
		}
	}
}

// TestTryConsumePendingApproval_Approve registers state, simulates
// an inbound "yes" reply, and asserts the dispatcher receives the
// full approved set on the Reply chan.
func TestTryConsumePendingApproval_Approve(t *testing.T) {
	sr, ch := approvalTestSetup(t)
	key := "discord:c1"
	state := &pendingApprovalState{
		Target:    "example.com",
		Invs:      sampleInvs(),
		Reply:     make(chan []string, 1),
		CreatedAt: time.Now(),
	}
	sr.pendingApprovals[key] = state

	consumed := sr.tryConsumePendingApproval(context.Background(), ch,
		InboundMessage{ConversationID: "c1", Text: "yes"})
	if !consumed {
		t.Fatal("expected consumed=true")
	}
	select {
	case got := <-state.Reply:
		if len(got) != 3 {
			t.Errorf("expected 3 approved names, got %v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("Reply chan never received")
	}
	if _, still := sr.pendingApprovals[key]; still {
		t.Error("state must be cleared after consumption")
	}
}

// TestTryConsumePendingApproval_Skip ensures `no` delivers an empty
// approved slice (not nil-ambiguous: caller checks len, both work).
func TestTryConsumePendingApproval_Skip(t *testing.T) {
	sr, ch := approvalTestSetup(t)
	key := "discord:c1"
	state := &pendingApprovalState{
		Target:    "example.com",
		Invs:      sampleInvs(),
		Reply:     make(chan []string, 1),
		CreatedAt: time.Now(),
	}
	sr.pendingApprovals[key] = state

	if !sr.tryConsumePendingApproval(context.Background(), ch,
		InboundMessage{ConversationID: "c1", Text: "skip"}) {
		t.Fatal("expected consumed")
	}
	got := <-state.Reply
	if len(got) != 0 {
		t.Errorf("skip should produce empty approved set, got %v", got)
	}
}

// TestTryConsumePendingApproval_NoState falls through cleanly when
// the conversation has no in-flight approval.
func TestTryConsumePendingApproval_NoState(t *testing.T) {
	sr, ch := approvalTestSetup(t)
	if sr.tryConsumePendingApproval(context.Background(), ch,
		InboundMessage{ConversationID: "c1", Text: "yes"}) {
		t.Error("expected consumed=false when no state")
	}
}

// TestTryConsumePendingApproval_Expired drops stale state and falls
// through (mirrors pending_chain expiry semantics).
func TestTryConsumePendingApproval_Expired(t *testing.T) {
	sr, ch := approvalTestSetup(t)
	key := "discord:c1"
	sr.pendingApprovals[key] = &pendingApprovalState{
		Target:    "example.com",
		Invs:      sampleInvs(),
		Reply:     make(chan []string, 1),
		CreatedAt: time.Now().Add(-2 * pendingApprovalTTL),
	}
	if sr.tryConsumePendingApproval(context.Background(), ch,
		InboundMessage{ConversationID: "c1", Text: "yes"}) {
		t.Error("expired state must fall through")
	}
	if _, still := sr.pendingApprovals[key]; still {
		t.Error("expired state must be deleted")
	}
}
