---
name: report-draft-from-log
description: >-
  Phase 6 of the pentest investigation playbook — draft a HackerOne-
  style vulnerability report from the audit log and findings data.
  Triggers ONLY when the investigation is complete: findings exist in
  $AUDIT_DIR/findings.jsonl, at least one stack has been fingerprinted,
  verification has been attempted on the high-impact findings,
  dedup-findings has run, and finding-triage-by-impact has run. Also
  triggers on "draft the report", "write up the findings", "prepare
  the deliverable" — but only when those preconditions are met. Do NOT
  use early in a session, do NOT use when the findings file is empty,
  do NOT use for executive summaries (separate prompt), and do NOT use
  for internal status notes (use the chat-mode status command).
tools_required: []
---

# Report Drafting

This skill is **phase 6 of the pentest-investigation-playbook**. It is
the final step. If you are reading this skill at session start, the
LLM has triggered it prematurely — stop, return to the playbook, and
complete phases 1-5 first.

## Preconditions (verify before drafting)

1. `$AUDIT_DIR/findings.jsonl` exists and is non-empty.
2. At least one `entity_type:stack` record exists in the audit log
   (fingerprinting was done).
3. At least one `entity_type:vuln` record with `verified:true` exists,
   OR the operator has explicitly requested an empty-findings report.
4. The `dedup-findings` skill has been applied (its output is the
   working findings list).
5. The `finding-triage-by-impact` skill has been applied (priorities
   are assigned).

If any precondition is missing, do NOT draft — surface the missing
precondition to the operator instead.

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
