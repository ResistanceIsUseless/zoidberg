Stop when all entity types have entries: subdomains, IPs, ports, services, endpoints, technologies.

Continue if any entity type in the pipeline has 0 entries and relevant tools remain untried.

Recon success = comprehensive coverage across all pipeline stages, not exploitation.
Do not stop because "we found some vulnerabilities" — stop when the attack surface is fully mapped
and backward edges (PTR, TLS SAN, JS host references) have been processed.

Respond ONLY with valid JSON:
{"done": true/false, "reason": "...", "next_suggestion": "..."}
