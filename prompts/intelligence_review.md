## Entity Under Review

**Entity**: {{.EntityValue}} ({{.EntityType}})
**Parent**: {{.ParentValue}} ({{.ParentType}})

### What We Know (from previous enrichments)
{{.CompletedEnrichmentsSummary}}

### New Data (from {{.CurrentTechnique}} via {{.CurrentTool}})
{{.TruncatedOutput}}

### Related Entities
{{.SiblingsSummary}}

---

{{.ProfileGuidance}}

### Your Analysis

Based on ALL context above (not just the new data), what does a
penetration tester see? Focus on:
1. Patterns that only become visible with this new data combined with
   what was already known.
2. New entities to add to the graph (internal hostnames, API endpoints,
   credentials found in output).
3. Specific next actions — not generic "investigate further" but concrete
   "test /api/v1/users with the Bearer token found in config.js."

Respond as JSON:
{
  "signals": [
    {
      "finding": "Description of what you found",
      "severity": "critical|high|medium|low|info",
      "evidence": "Specific data point(s) supporting this",
      "action": "Concrete next step for the agent",
      "new_entities": [
        {"type": "endpoint", "value": "/api/internal/users", "parent": "api.example.com"}
      ]
    }
  ],
  "focus_recommendation": "Should the agent go deeper on this entity, move to siblings, or is this entity fully explored?",
  "token_worthy": true
}
