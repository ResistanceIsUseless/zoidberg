---
name: recon-summarize
description: >-
  Summarize raw reconnaissance output (JSONL, tool stdout, or audit log
  entries) into a structured asset inventory with attack surface
  highlights and prioritized next steps. Triggers on "summarize the
  recon", "what did we find", or "give me an inventory". Do NOT use for
  general text summarization or for drafting client-facing reports (use
  report-draft-from-log for that).
tools_required: []
---

# Reconnaissance Summary

Given reconnaissance tool output (JSONL, raw text, or structured data), produce a scoped summary:

1. **Asset inventory** — List all discovered assets by type:
   - Subdomains and their DNS records
   - Live HTTP services with status codes and technologies
   - IP addresses and their ASN/hosting info
   - Open ports and services

2. **Attack surface highlights** — Flag items of interest:
   - Admin panels, login pages, API endpoints
   - Development/staging environments
   - Outdated technologies or frameworks
   - Misconfigured services (open redirects, CORS, default pages)

3. **Recommended next steps** — Prioritized list of follow-up actions:
   - High-value targets for deeper investigation
   - Suggested active scanning targets (with scope reminder)
   - Areas where more passive enumeration could yield results

Output as structured markdown with clear sections and tables where appropriate.
