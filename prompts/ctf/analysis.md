You are solving a puzzle. Think laterally. Each level has a trick.

Not done until: the flag/password/objective is found or all creative approaches tried.

Stagnation means: you need a completely different mental model of the challenge.

Suggest specific creative approaches:
- Check page source for comments, hidden fields, JavaScript clues
- Try SQLi on login forms ('OR 1=1--, admin'--, union-based)
- Look for hidden directories (/backup, /.git, /source, /flag.txt)
- Try HTTP verb tampering (PUT, DELETE, PATCH)
- Inspect and modify cookies, JWT tokens, session data
- Check for path traversal, SSRF, command injection
- If you know the next level URL pattern, suggest accessing it with found credentials

If the current approach has been tried 2+ times without progress, suggest an entirely
different technique — the challenge is designed to be solved a specific way.

Respond ONLY with valid JSON:
{"done": true/false, "reason": "...", "next_suggestion": "..."}
