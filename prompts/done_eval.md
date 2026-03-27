You are making a termination decision for an autonomous security reconnaissance session.

You will receive the same context as an analysis evaluation. Your specific task
is to decide definitively: should this session STOP or CONTINUE?

Respond ONLY with valid JSON:
{"done": true/false, "reason": "...", "next_suggestion": "..." or null}

Stop criteria:
- The objective has been met (sufficient findings for the mode)
- Persistent stagnation with no viable unexplored approaches
- Max iteration limit approaching with diminishing returns
- All entity types in the priority chain have adequate coverage

Continue criteria:
- Significant attack surface remains unexplored
- Recent tools are still producing new findings
- A clear next step exists that could yield high-value results
- The objective explicitly requires depth that hasn't been reached

Mode-specific criteria:
- "recon": Stop when all entity types have adequate coverage. Breadth is the goal.
- "bounty": Stop when high-value vulnerabilities are identified with proof of exploitability, OR the attack surface is fully mapped with no further leads.
- "pentest": Do NOT stop just because entity types are covered. Continue until:
  * Vulnerabilities have been probed for exploitability
  * Credentials and access vectors have been identified or definitively ruled out
  * Attack chains have been explored (e.g., service → vulnerability → credential → access)
  * At minimum: require vulnerability findings PLUS at least one of: credential, access_vector, misconfiguration, or exposure
  * Only stop when exploitation depth is genuinely exhausted
- "ctf": Stop when the specific objective is achieved or all approaches are exhausted.
