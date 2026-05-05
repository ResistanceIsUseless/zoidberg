---
name: dedup-findings
description: >-
  Deduplicate a findings list using exact-match, root-cause,
  subdomain-variant, port-variant, and tool-overlap heuristics. Triggers
  on "dedupe findings", "merge duplicates", "consolidate vulns", or
  whenever a findings list exceeds 20 items before reporting. Do NOT use
  for asset deduplication (the entity graph handles that automatically).
tools_required: []
---

# Finding Deduplication

Given a list of findings, identify and merge duplicates:

## Deduplication Rules

1. **Exact duplicates** — Same type + same target + same tool = merge, keep first occurrence
2. **Same root cause** — Findings on different endpoints that share the same underlying vulnerability (e.g., reflected XSS on /search and /filter both due to unescaped query parameter)
3. **Subdomain variants** — Same finding on www.example.com and example.com = merge
4. **Port variants** — Same finding on :80 and :443 = merge unless behavior differs
5. **Tool overlap** — Multiple tools reporting the same issue (e.g., nuclei and httpx both detecting WordPress) = merge, note both tools as sources

## Output

For each group of duplicates:
- Keep the most detailed/specific instance as the primary finding
- Note the merge reason and which findings were consolidated
- Preserve unique details from merged findings as supplementary evidence
- Update the confidence score (more tools confirming = higher confidence)

Output a deduplicated findings list with merge annotations.
