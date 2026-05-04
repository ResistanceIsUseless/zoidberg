---
name: scope-validate-before-action
description: Always validate targets against engagement scope before any external call
tools_required: [fieldkit-mcp]
---

# Scope Validation

Before every external tool call, API request, or network interaction:

1. Check the target against the engagement scope using `check_tool_status` to confirm scope is loaded.
2. Only interact with targets that are explicitly in scope.
3. If a discovered target (subdomain, IP, URL) was not in the original scope, verify it resolves to an in-scope domain or CIDR before proceeding.
4. Never run active scanning tools against targets unless `active_enabled: true` in the scope file.
5. If scope validation fails, stop and report the out-of-scope target rather than proceeding.

This is a safety-critical skill. Violations of scope can have legal consequences.
