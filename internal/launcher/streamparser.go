package launcher

import (
	"bufio"
	"encoding/json"
	"io"
)

// StreamEvent is a single line from Claude Code's --output-format stream-json.
type StreamEvent struct {
	Type string `json:"type"`

	// For "assistant" type messages.
	Message *StreamMessage `json:"message,omitempty"`

	// For "result" type — final summary.
	Result *StreamResult `json:"result,omitempty"`

	// Raw JSON for unrecognized types.
	Raw json.RawMessage `json:"-"`
}

// StreamMessage represents an assistant turn.
type StreamMessage struct {
	Role    string         `json:"role"`
	Content []ContentBlock `json:"content"`
	Model   string         `json:"model"`
	Usage   *Usage         `json:"usage,omitempty"`
}

// ContentBlock is a single block within a message (text, tool_use, tool_result).
type ContentBlock struct {
	Type  string `json:"type"`
	Text  string `json:"text,omitempty"`
	ID    string `json:"id,omitempty"`
	Name  string `json:"name,omitempty"`
	Input any    `json:"input,omitempty"`
}

// Usage holds token counts from a message.
type Usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
	CacheRead    int `json:"cache_read_input_tokens"`
	CacheCreate  int `json:"cache_creation_input_tokens"`
}

// StreamResult is the final result event.
type StreamResult struct {
	Model        string  `json:"model"`
	CostUSD      float64 `json:"cost_usd"`
	InputTokens  int     `json:"input_tokens"`
	OutputTokens int     `json:"output_tokens"`
	Duration     float64 `json:"duration_seconds"`
	NumTurns     int     `json:"num_turns"`
}

// Turn captures a parsed assistant turn for downstream processing.
type Turn struct {
	Model   string
	Content []ContentBlock
	Usage   *Usage
}

// CostUpdate carries incremental cost/token data.
type CostUpdate struct {
	Model        string
	InputTokens  int
	OutputTokens int
	CacheRead    int
	CostUSD      float64 // populated from result event, 0 for intermediate turns
}

// ToolCall captures a tool invocation from the stream.
type ToolCall struct {
	ID   string
	Name string
}

// StreamParser reads Claude Code stream-json output and fires callbacks.
type StreamParser struct {
	OnTurn     func(Turn)
	OnCost     func(CostUpdate)
	OnToolCall func(ToolCall)
	OnResult   func(StreamResult)
}

// Parse reads lines from r, parsing each as a stream event.
// Returns nil on EOF. Non-JSON lines are silently skipped.
func (p *StreamParser) Parse(r io.Reader) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 256*1024), 10*1024*1024)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var ev StreamEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			continue // skip non-JSON lines
		}

		switch ev.Type {
		case "assistant":
			if ev.Message != nil {
				p.handleAssistant(ev.Message)
			}
		case "result":
			if ev.Result != nil && p.OnResult != nil {
				p.OnResult(*ev.Result)
			}
			if ev.Result != nil && p.OnCost != nil {
				p.OnCost(CostUpdate{
					Model:        ev.Result.Model,
					InputTokens:  ev.Result.InputTokens,
					OutputTokens: ev.Result.OutputTokens,
					CostUSD:      ev.Result.CostUSD,
				})
			}
		}
	}
	return scanner.Err()
}

func (p *StreamParser) handleAssistant(msg *StreamMessage) {
	if p.OnTurn != nil {
		p.OnTurn(Turn{
			Model:   msg.Model,
			Content: msg.Content,
			Usage:   msg.Usage,
		})
	}

	// Extract cost from usage.
	if msg.Usage != nil && p.OnCost != nil {
		p.OnCost(CostUpdate{
			Model:        msg.Model,
			InputTokens:  msg.Usage.InputTokens,
			OutputTokens: msg.Usage.OutputTokens,
			CacheRead:    msg.Usage.CacheRead,
		})
	}

	// Extract tool calls from content blocks.
	if p.OnToolCall != nil {
		for _, block := range msg.Content {
			if block.Type == "tool_use" {
				p.OnToolCall(ToolCall{
					ID:   block.ID,
					Name: block.Name,
				})
			}
		}
	}
}
