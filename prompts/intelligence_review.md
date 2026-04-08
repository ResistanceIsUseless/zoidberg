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
   "test https://api.example.com/api/v1/users with the Bearer token found in config.js."

Respond as JSON:
{
  "signals": [
    {
      "signal_type": "vulnerability|secret|misconfiguration|info_disclosure|config_leak|infrastructure|fingerprint|endpoint|technology|other",
      "finding": "Description of what you found",
      "severity": "critical|high|medium|low|info",
      "evidence": "Specific data point(s) supporting this",
      "action": "Concrete next step for the agent",
      "new_entities": [
        {"type": "endpoint", "value": "https://api.example.com/api/internal/users", "parent": "api.example.com"}
      ]
    }
  ],
  "focus_recommendation": "Should the agent go deeper on this entity, move to siblings, or is this entity fully explored?",
  "token_worthy": true
}

IMPORTANT: signal_type MUST be one of: subdomain, domain, ip, port, service, endpoint,
technology, vulnerability, secret, misconfiguration, info_disclosure, infrastructure,
config_leak, fingerprint, source_file, dependency, other.
Do NOT invent new types. Do NOT repeat the same finding with different wording.

CRITICAL: For web-related findings (exposed files, endpoints, admin panels, config leaks, etc.),
the "finding" field MUST include the full URL with scheme and host — e.g. "https://target.example.com/.env",
NOT just ".env" or "/.env". The entity value above contains the target host; use it to build full URLs.
Similarly, new_entities values for endpoints must be full URLs, not bare paths.
