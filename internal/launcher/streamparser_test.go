package launcher

import (
	"strings"
	"testing"
)

func TestStreamParserAssistant(t *testing.T) {
	input := `{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"hello"}],"model":"claude-sonnet-4-6","usage":{"input_tokens":100,"output_tokens":50,"cache_read_input_tokens":10,"cache_creation_input_tokens":0}}}
`
	var turns []Turn
	var costs []CostUpdate

	p := &StreamParser{
		OnTurn: func(turn Turn) { turns = append(turns, turn) },
		OnCost: func(cu CostUpdate) { costs = append(costs, cu) },
	}

	if err := p.Parse(strings.NewReader(input)); err != nil {
		t.Fatal(err)
	}

	if len(turns) != 1 {
		t.Fatalf("turns = %d, want 1", len(turns))
	}
	if turns[0].Model != "claude-sonnet-4-6" {
		t.Errorf("model = %q", turns[0].Model)
	}
	if len(turns[0].Content) != 1 || turns[0].Content[0].Text != "hello" {
		t.Errorf("content = %+v", turns[0].Content)
	}

	if len(costs) != 1 {
		t.Fatalf("costs = %d, want 1", len(costs))
	}
	if costs[0].InputTokens != 100 || costs[0].OutputTokens != 50 {
		t.Errorf("cost tokens = %+v", costs[0])
	}
}

func TestStreamParserToolCall(t *testing.T) {
	input := `{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"toolu_123","name":"Bash","input":{"command":"ls"}}],"model":"claude-sonnet-4-6"}}
`
	var tools []ToolCall

	p := &StreamParser{
		OnToolCall: func(tc ToolCall) { tools = append(tools, tc) },
	}

	if err := p.Parse(strings.NewReader(input)); err != nil {
		t.Fatal(err)
	}

	if len(tools) != 1 {
		t.Fatalf("tools = %d, want 1", len(tools))
	}
	if tools[0].Name != "Bash" || tools[0].ID != "toolu_123" {
		t.Errorf("tool = %+v", tools[0])
	}
}

func TestStreamParserResult(t *testing.T) {
	input := `{"type":"result","result":{"model":"claude-sonnet-4-6","cost_usd":0.0234,"input_tokens":5000,"output_tokens":1200,"duration_seconds":12.5,"num_turns":3}}
`
	var results []StreamResult
	var costs []CostUpdate

	p := &StreamParser{
		OnResult: func(r StreamResult) { results = append(results, r) },
		OnCost:   func(cu CostUpdate) { costs = append(costs, cu) },
	}

	if err := p.Parse(strings.NewReader(input)); err != nil {
		t.Fatal(err)
	}

	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	if results[0].CostUSD != 0.0234 {
		t.Errorf("cost = %f", results[0].CostUSD)
	}
	if results[0].NumTurns != 3 {
		t.Errorf("turns = %d", results[0].NumTurns)
	}

	if len(costs) != 1 {
		t.Fatalf("costs from result = %d, want 1", len(costs))
	}
	if costs[0].CostUSD != 0.0234 {
		t.Errorf("result cost = %f", costs[0].CostUSD)
	}
}

func TestStreamParserSkipsGarbage(t *testing.T) {
	input := `not json
{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"ok"}],"model":"m"}}
also not json
`
	var turns []Turn
	p := &StreamParser{
		OnTurn: func(turn Turn) { turns = append(turns, turn) },
	}

	if err := p.Parse(strings.NewReader(input)); err != nil {
		t.Fatal(err)
	}

	if len(turns) != 1 {
		t.Fatalf("turns = %d, want 1", len(turns))
	}
}
