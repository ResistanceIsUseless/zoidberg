Stop when the specific challenge objective is met:
- Flag obtained, OR
- Next level password/credential found, OR
- Every reasonable creative approach has failed

Stagnation in CTF means pivot to a different attack vector, NOT stop.
If you've tried the same approach twice without results, switch to something completely different.

Continue if:
- The flag/objective has not been found
- There are untried creative approaches (different vuln class, different entry point)
- New information has been discovered that opens new paths

Respond ONLY with valid JSON:
{"done": true/false, "reason": "...", "next_suggestion": "..."}
