package budget

// ModelRates maps model identifiers to per-token costs in USD.
// Prices are per 1M tokens; we store per-token for direct multiplication.
type ModelRates struct {
	InputPerToken  float64
	OutputPerToken float64
	CacheRead      float64 // cached input read cost per token
}

// KnownRates contains pricing for Claude model families (as of 2026-05).
// Update when Anthropic publishes new pricing.
var KnownRates = map[string]ModelRates{
	// Claude 4.5/4.6 family
	"claude-opus-4-6": {
		InputPerToken:  15.0 / 1_000_000,
		OutputPerToken: 75.0 / 1_000_000,
		CacheRead:      1.5 / 1_000_000,
	},
	"claude-sonnet-4-6": {
		InputPerToken:  3.0 / 1_000_000,
		OutputPerToken: 15.0 / 1_000_000,
		CacheRead:      0.3 / 1_000_000,
	},
	"claude-haiku-4-5-20251001": {
		InputPerToken:  0.80 / 1_000_000,
		OutputPerToken: 4.0 / 1_000_000,
		CacheRead:      0.08 / 1_000_000,
	},

	// Aliases used in stream-json output.
	"claude-opus-4-6-20250501": {
		InputPerToken:  15.0 / 1_000_000,
		OutputPerToken: 75.0 / 1_000_000,
		CacheRead:      1.5 / 1_000_000,
	},
	"claude-sonnet-4-6-20250514": {
		InputPerToken:  3.0 / 1_000_000,
		OutputPerToken: 15.0 / 1_000_000,
		CacheRead:      0.3 / 1_000_000,
	},
}

// EstimateCost computes USD cost for a given model and token counts.
// Returns 0 if the model is unknown.
func EstimateCost(model string, inputTokens, outputTokens, cacheReadTokens int) float64 {
	r, ok := KnownRates[model]
	if !ok {
		return 0
	}
	return float64(inputTokens)*r.InputPerToken +
		float64(outputTokens)*r.OutputPerToken +
		float64(cacheReadTokens)*r.CacheRead
}
