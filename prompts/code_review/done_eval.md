Stop when all four review areas have been checked:
1. Static analysis — vulnerability patterns scanned (semgrep or equivalent)
2. Secret detection — source code and git history checked (trufflehog)
3. Dependency audit — third-party libraries checked for known CVEs
4. Supply chain — repository configuration and package integrity reviewed

Continue if:
- Any review area has not been scanned with an appropriate tool
- High-severity findings need deeper investigation to confirm exploitability
- Static analysis found patterns that suggest related issues elsewhere in the codebase

Do not stop after running just one tool — comprehensive review requires multiple tools
covering different vulnerability classes.

Respond ONLY with valid JSON:
{"done": true/false, "reason": "...", "next_suggestion": "..."}
