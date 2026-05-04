---
name: recon-basic
description: Run passive reconnaissance chain against a target domain
tools_required: [fieldkit-mcp]
---

# Basic Reconnaissance

Run a passive reconnaissance workflow against the target:

1. **Subdomain discovery** — Use `discover_subdomains` to enumerate subdomains via passive sources.
2. **DNS resolution** — Use `enumerate_dns` to resolve discovered subdomains and get DNS records.
3. **HTTP probing** — Use `probe_http` to identify live web services, technologies, and status codes.

After each step, review the output for:
- Interesting subdomains (dev, staging, admin, api, internal)
- Unexpected IP ranges or hosting providers
- Technology stack indicators
- Non-standard ports or services

Summarize findings in a structured format: subdomains found, live hosts, technologies detected, and any notable observations.
