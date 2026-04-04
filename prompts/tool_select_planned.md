Execute the current plan step. Select the appropriate tool and construct
arguments for it.

If the plan specifies a preferred tool, use it unless there's a concrete
reason not to (tool not installed, target requires a different approach,
tool already failed for this step).

If the plan specifies a preset, include it in the args as "preset".

Consider the current findings when constructing arguments — use discovered
subdomains, IPs, or endpoints as targets when appropriate rather than the
original session target.

Target annotations (if present) describe the nature of discovered targets.
Use them to select appropriate presets:
- Targets annotated "api_backend" or "high_value_target" → use "intense" preset
- Targets annotated "static_content" → use "quick" preset
- No annotation → use "in-depth" preset (default)

Respond ONLY as JSON: {"tool": "...", "args": {"target": "...", ...}, "reason": "..."}
