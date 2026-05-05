---
name: scope-expand-on-discovery
description: >-
  Decide whether a newly-discovered asset (subdomain, IP, URL, or
  hostname found mid-session via DNS, JS, certificate, or passive
  enumeration) is in-scope for the engagement. Triggers automatically
  whenever a new target value appears in tool output that was not
  present in the original scope file. Do NOT use for assets explicitly
  listed in the scope file (use scope-validate-before-action) or for
  assets the user manually adds (those are user-authorized).
tools_required: [fieldkit-mcp]
---

# Scope Expansion on Discovery

When a new asset surfaces mid-session that is not in the original scope
file, evaluate it through the following decision tree before any further
interaction. Do not proceed on the asset if any check fails.

## Decision tree

1. **Domain ancestry.** Does the new hostname share a registrable parent
   with an in-scope domain? (`api.example.com` is in-scope if
   `*.example.com` or `example.com` is in scope. `api.example.io` is
   not, even if the org owns both.)

2. **CIDR membership.** Does the new IP fall inside an in-scope CIDR
   block from the scope file?

3. **CNAME chain.** If the new asset is reachable only via CNAME, does
   the CNAME terminate at an in-scope hostname or an in-scope IP? If it
   terminates at a third-party CDN/SaaS, the asset is in-scope only if
   the third-party domain itself is explicitly listed.

4. **Active gating.** Even if the asset passes 1-3, do not run any
   active scanning tool against it unless `active_enabled: true` in the
   scope file.

## Output format

For every newly-discovered asset, emit one line of JSON to the audit
log before any further action:

    {"asset":"<value>","decision":"in_scope|out_of_scope|needs_human",
     "reason":"<which rule applied>","source_finding":"<finding_id>"}

If `decision == "needs_human"`, stop and surface the asset to the
operator with the reason. Do not silently expand scope.

## Hard rules

- Never expand scope based on technology fingerprint alone (e.g., "this
  WordPress install belongs to the same org" is not sufficient).
- Never treat a vhost discovered via Host-header brute force as
  in-scope unless its hostname independently passes rules 1-3.
- When in doubt, choose `needs_human`. Scope errors have legal
  consequences; missed assets do not.
