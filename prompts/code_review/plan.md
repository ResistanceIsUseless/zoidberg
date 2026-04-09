MODE GUIDANCE (code_review): Plan for COMPREHENSIVE source code security review.
- This is source code analysis only — NO network scanning, NO web crawling.
- Target is a repository path or URL.

Recommended plan structure:
1. Static analysis (semgrep) — scan for vulnerability patterns across the codebase
2. Secret detection (trufflehog) — check source code and git history for leaked credentials
3. Dependency audit (pip-audit or equivalent) — check third-party libraries for known CVEs
4. Supply chain review (reposentry) — check repository configuration and package integrity

- Start broad (full semgrep scan), then narrow on high-severity findings.
- Group findings by vulnerability class for the report.
- 3-4 steps is typical — one per review area.
