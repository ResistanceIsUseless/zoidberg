---
name: finding-triage-by-impact
description: >-
  Triage a deduplicated findings list by exploitation likelihood and
  business impact, producing a prioritized order suitable for report
  drafting. Triggers automatically after dedup-findings completes and
  before report-draft-from-log runs. Also triggers on "rank these
  findings", "what should we fix first", or "which of these matters".
  Do NOT use to assign CVSS scores (those should be calculated from the
  vector, not estimated) or to make remediation decisions (that's the
  client's call).
tools_required: []
---

# Finding Triage by Impact

Given a deduplicated findings list, produce a priority-ordered list
using the following two-axis scoring. Do not invent severity ratings;
work from what is observable in the audit log and finding metadata.

## Scoring axes

**Exploitation likelihood (1-5)** — answer from observable evidence:

- 5: working PoC in audit log, no auth required
- 4: working PoC, auth required but credentials discovered in-scope
- 3: known-exploitable pattern (CVE with public exploit, OWASP top 10),
  no PoC attempted
- 2: theoretical vulnerability, would require chaining to be useful
- 1: information disclosure or hardening gap with no direct exploit path

**Business impact (1-5)** — answer from asset metadata in the entity
graph:

- 5: asset is annotated as `high_value_target`, `payment`, `auth`, or
  `customer_data`
- 4: asset is annotated as `api_backend`, `admin`, or `internal`
- 3: production asset, no specific high-value annotation
- 2: staging or development asset
- 1: static content, marketing site, or asset annotated as `low_value`

## Priority bands

- P0 (likelihood x impact >= 20): immediate, fix in days
- P1 (>= 12): high, fix in current sprint
- P2 (>= 6): medium, scheduled remediation
- P3 (< 6): low, informational

## Output

Produce a markdown table sorted by priority band then by score:

    | Priority | Score | Title | Asset | Likelihood reason | Impact reason |

For each P0 and P1 finding, also note any chaining opportunity to other
findings on the same asset — these often elevate impact when combined.

## Hard rules

- Never elevate priority based on the *type* of vulnerability alone
  (an XSS on a static page is still low-impact).
- Never demote a P0 because remediation looks expensive — that's not
  your call.
- If the audit log lacks evidence for a likelihood score, default to 2
  and note the evidence gap.
