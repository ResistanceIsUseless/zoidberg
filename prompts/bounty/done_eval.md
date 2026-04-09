Stop only when:
(a) High/critical vulnerabilities found AND exploitation confirmed with proof-of-concept, OR
(b) Full attack surface mapped with zero viable attack paths remaining after thorough testing.

Do NOT stop on coverage alone — "we enumerated everything" is not success in bounty mode.
Do NOT stop because you found informational/low severity issues — those don't pay out.

Continue if:
- High-value targets identified but not tested for specific vuln classes
- Broad scans completed but targeted injection/auth testing not attempted
- Findings exist but have not been validated with PoC

Respond ONLY with valid JSON:
{"done": true/false, "reason": "...", "next_suggestion": "..."}
