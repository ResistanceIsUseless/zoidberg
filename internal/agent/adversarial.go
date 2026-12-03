package agent

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/ResistanceIsUseless/zoidberg/internal/llm"
	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

// findingVerdict is the per-finding output of adversarial validation.
type findingVerdict struct {
	Index  int    `json:"index"`  // matches input slice position
	Real   bool   `json:"real"`   // true = confirmed, false = false positive
	Reason string `json:"reason"` // one-sentence explanation
}

// validationVerdicts is the batched output returned by the validate tier.
type validationVerdicts struct {
	Verdicts []findingVerdict `json:"verdicts"`
}

// adversarialValidate filters high/critical findings through an independent LLM
// that tries to refute them (Cloudflare VVS pattern). Uses the "validate" tier
// (different provider from smart/cheap) to prevent systematic blind spots.
// Low/medium/info findings pass through unfiltered — too many to review cheaply.
func (a *Agent) adversarialValidate(ctx context.Context, findings []store.Finding, tool string, rawOutput []byte) []store.Finding {
	// Collect indices of high/critical findings to validate.
	var highIdx []int
	for i, f := range findings {
		sev := strings.ToLower(f.Severity)
		if sev == "high" || sev == "critical" {
			highIdx = append(highIdx, i)
		}
	}
	if len(highIdx) == 0 {
		return findings
	}

	// Build a compact description of each finding for the prompt.
	var sb strings.Builder
	for pos, idx := range highIdx {
		f := findings[idx]
		sb.WriteString(fmt.Sprintf("[%d] tool=%s type=%s value=%q severity=%s confidence=%s\n",
			pos, f.SourceTool, f.EntityType, f.Value, f.Severity, f.Confidence))
		if f.Metadata != "" {
			sb.WriteString(fmt.Sprintf("    metadata=%s\n", f.Metadata))
		}
	}

	rawSnippet := ""
	if len(rawOutput) > 2000 {
		rawSnippet = string(rawOutput[:2000])
	} else if len(rawOutput) > 0 {
		rawSnippet = string(rawOutput)
	}

	systemPrompt := a.loadPrompt("adversarial_validate.md",
		"You are an adversarial security reviewer. Reject false positives. "+
			"Return JSON: {\"verdicts\":[{\"index\":0,\"real\":true,\"reason\":\"...\"}]}")

	prompt := fmt.Sprintf("TOOL: %s\n\nRAW OUTPUT (truncated):\n%s\n\nHIGH/CRITICAL FINDINGS TO VALIDATE:\n%s",
		tool, rawSnippet, sb.String())

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: prompt},
	}

	tier := "validate"
	verdicts, err := llm.CompleteStructured[validationVerdicts](
		llm.WithPurpose(ctx, "adversarial_validate"),
		a.router, tier, messages,
	)
	if err != nil {
		if strings.Contains(err.Error(), "not configured") {
			// validate tier not in config — fall back to smart tier silently
			tier = "smart"
			verdicts, err = llm.CompleteStructured[validationVerdicts](
				llm.WithPurpose(ctx, "adversarial_validate"),
				a.router, tier, messages,
			)
		}
		if err != nil {
			log.Printf("[adversarial] validation failed (non-fatal), passing all findings: %v", err)
			return findings
		}
	}

	// Build rejection set from verdicts.
	rejectedPositions := make(map[int]bool)
	for _, v := range verdicts.Verdicts {
		if !v.Real {
			rejectedPositions[v.Index] = true
		}
	}

	if len(rejectedPositions) == 0 {
		return findings
	}

	// Map positions back to finding indices, then filter.
	rejectedFindingIdx := make(map[int]bool)
	for pos, idx := range highIdx {
		if rejectedPositions[pos] {
			log.Printf("[adversarial] rejected finding[%d]: type=%s value=%q (tier=%s)",
				idx, findings[idx].EntityType, findings[idx].Value, tier)
			rejectedFindingIdx[idx] = true
		}
	}

	filtered := make([]store.Finding, 0, len(findings)-len(rejectedFindingIdx))
	for i, f := range findings {
		if !rejectedFindingIdx[i] {
			filtered = append(filtered, f)
		}
	}

	log.Printf("[adversarial] validated %d high/critical finding(s): %d confirmed, %d rejected",
		len(highIdx), len(highIdx)-len(rejectedFindingIdx), len(rejectedFindingIdx))

	return filtered
}
