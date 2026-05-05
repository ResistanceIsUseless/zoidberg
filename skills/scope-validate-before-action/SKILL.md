---
name: scope-validate-before-action
description: >-
  Validate a target against the engagement scope BEFORE every external
  tool call, API request, or network interaction. Triggers automatically
  before any active scanning, fuzzing, exploitation, or any tool that
  sends bytes to a non-local host. This is a safety-critical skill —
  invoke it whenever any new target value appears in the conversation,
  even if the user hasn't asked. Do NOT skip for "obviously in-scope"
  hosts; rule applies universally.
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
