---
name: report-draft-from-log
description: >-
  Draft a HackerOne-style vulnerability report from an audit log and
  findings data. Triggers on "draft the report", "write up the
  findings", "prepare the deliverable", or at the end of any engagement
  before handoff. Do NOT use for executive summaries (those have a
  separate prompt) or for internal status notes.
tools_required: []
---

# Report Drafting

Given an audit log and findings data, draft a professional vulnerability report:

## Report Structure

For each finding, produce:

1. **Title** — Clear, specific vulnerability title (e.g., "Stored XSS in Comment Field via SVG Upload")
2. **Severity** — CVSS-aligned rating (Critical/High/Medium/Low/Informational)
3. **Description** — What the vulnerability is and why it matters
4. **Steps to Reproduce** — Numbered steps an analyst can follow to verify
5. **Impact** — Business impact and worst-case exploitation scenario
6. **Remediation** — Specific fix recommendations
7. **References** — CWE IDs, CVE references, OWASP categories

## Guidelines

- Be specific about endpoints, parameters, and payloads
- Include request/response snippets where available from the audit log
- Group related findings (e.g., multiple XSS on the same application)
- Deduplicate findings that are the same root cause
- Use professional, neutral language suitable for a client deliverable
- Include a summary table at the top with finding counts by severity
