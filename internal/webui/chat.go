package webui

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/ResistanceIsUseless/zoidberg/internal/operator"
)

// SetOperator sets the operator for the chat endpoint.
func (s *Server) SetOperator(op *operator.Operator) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.operator = op
}

// handleChat handles POST /api/chat — sends a message to the operator and
// returns the AI response with any tools that were called.
//
// NOTE: This endpoint routes through operator.Operator.Chat, which bypasses
// the SessionRouter (channel.SessionRouter) used by Slack/CLI chat. That
// means none of the gateway-level guards apply here:
//   - No scope/ValidateTarget pre-check (per-tool runner is the only line of defense)
//   - No conversation_key isolation for /explain
//   - No chain support (chains are SessionRouter-only)
//   - No active-step refusal (relies on tool manifests being passive-tagged)
//
// Migration plan: route /api/chat through channel.SessionRouter via a new
// "webui" Channel adapter so all four chat surfaces share guards. Until
// then, treat this endpoint as a power-user surface — do not expose it
// over the public internet without an additional auth layer.
func (s *Server) handleChat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}

	s.mu.RLock()
	op := s.operator
	s.mu.RUnlock()

	if op == nil {
		writeError(w, http.StatusServiceUnavailable, "operator not initialized")
		return
	}

	// Read request body.
	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read request body")
		return
	}

	var req struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if req.Message == "" {
		writeError(w, http.StatusBadRequest, "message is required")
		return
	}

	// Chat with the operator.
	result, err := op.Chat(r.Context(), req.Message)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "operator error: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"response":     result.Response,
		"tools_called": result.ToolsCalled,
	})
}

// handleChatReset handles POST /api/chat/reset — clears the conversation.
func (s *Server) handleChatReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}

	s.mu.RLock()
	op := s.operator
	s.mu.RUnlock()

	if op == nil {
		writeError(w, http.StatusServiceUnavailable, "operator not initialized")
		return
	}

	op.Reset()
	writeJSON(w, http.StatusOK, map[string]string{"status": "reset"})
}
