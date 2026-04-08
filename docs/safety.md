# Safety & Runner Hardening

Zoidberg executes offensive security tools autonomously under LLM guidance. This
document describes the safety controls that prevent unintended damage, scope
violations, and resource exhaustion.

## Threat Model

### What Zoidberg Protects Against

| Threat                              | Defense                                                    |
|-------------------------------------|------------------------------------------------------------|
| Shell injection via tool arguments  | `sanitizeVarValue()` + direct `exec.CommandContext` (no shell) |
| LLM cross-tool flag contamination   | `sanitizeFlags()` strips flags belonging to other tools    |
| Environment variable leakage        | `buildSafeEnv()` forwards only safe system vars            |
| Scope violations                    | Two-layer scope validation (pipeline + agent guardrails)   |
| Destructive commands                | Pattern matching + manifest tag blocking                   |
| Secret/credential leakage in args   | Blocks API keys, JWTs, AWS keys, GitHub tokens             |
| Network saturation / IDS triggering | Multi-layer rate limiting                                  |
| LLM hallucination / runaway         | Failure tracking, yield tracking, circuit breakers         |
| Cost overruns                       | Session cost budgets, token budgets, iteration caps        |

### What Zoidberg Does NOT Protect Against

- **Malicious tool manifests**: manifests are trusted configuration. A
  compromised manifest's `command` or `install` template will be executed.
- **Compromised tool binaries**: binaries resolved from PATH are trusted.
- **Target-side impact from legitimate tools**: scope enforcement prevents
  targeting the wrong assets, but cannot prevent impact on in-scope targets.
- **LLM prompt injection from tool output**: raw tool output is fed to the LLM
  for analysis. Crafted target responses could attempt prompt injection.
- **Filesystem access by tools**: tools run with the user's permissions. No
  filesystem sandboxing is applied.
- **No containerization**: tools execute as the current user's process. There is
  no seccomp, AppArmor, or container boundary.

## Shell Injection Prevention

The primary defense: **tools are executed via `exec.CommandContext` with parsed
arguments, never through `sh -c`**.

```go
// runner.go:434-435
args := shellSplit(cmdStr)
cmd := exec.CommandContext(ctx, args[0], args[1:]...)
```

### sanitizeVarValue

Rejects any variable value containing shell metacharacters:

```go
// Blocked characters: ; & | $ ` ( ) { } ! < > \
var unsafeChars = regexp.MustCompile(`[;&|$` + "`" + `(){}!<>\\]`)
```

Called **twice** as defense-in-depth:
1. In `Run()` / `RunWithStdin()` -- validates all user-supplied vars before
   template expansion
2. Inside `expandTemplate()` -- re-validates every value at substitution time,
   catching values injected after the initial loop (quick-preset fallback,
   output_file). Unsafe values are replaced with empty string.

### sanitizeFlags

Removes cross-tool flag contamination where the LLM confuses flags between
tools:

```go
crossToolFlags := map[string][]string{
    "nuclei": {"-tags", "-severity", "-type", "-t", "-c"},
    "nmap":   {"-oX", "-sV", "--top-ports", "-sC", "-sS", "-Pn"},
    "httpx":  {"-title", "-status-code", "-tech-detect"},
    "ffuf":   {"-mc", "-of", "-w"},
}
```

Also strips duplicate target flags (`-u`, `-d`) that the command template
already provides.

### shellSplit

Custom tokenizer that handles single/double quotes but deliberately does NOT
support escapes, variable expansion, pipes, or any shell features. This is
intentionally not a full shell parser.

### expandTemplate

Only expands `{var}` and `{var:default}` placeholders. No shell variable
expansion (`$VAR`), no command substitution, no pipes.

## Environment Isolation

`buildSafeEnv()` constructs a minimal environment for tool subprocesses. Only
variables matching safe prefixes are forwarded:

- `PATH`, `HOME`, `USER`, `SHELL`, `TERM`
- `LANG`, `LC_*`
- `TMPDIR`, `TMP`, `TEMP`
- `GOPATH`, `GOROOT`, `GOBIN`
- `XDG_*`
- `DISPLAY`, `WAYLAND_DISPLAY`
- `SECLISTS_PATH`

**API keys, tokens, secrets, and other env vars are NOT forwarded.** Additional
vars can be explicitly allowlisted via `envPassthrough` at runner creation.

## Scope Enforcement

Two independent scope systems must both pass for a tool to execute.

### Pipeline-Level Scope

Built from `pipeline.yaml` config or objective scope:

```go
type ScopeValidator struct {
    domains []string      // allowed domain suffixes/globs
    cidrs   []*net.IPNet  // allowed CIDR ranges
    asns    []string      // allowed AS numbers
    outPat  []string      // deny patterns (checked first)
}
```

**Evaluation order** in `InScope()`:
1. Check out-of-scope patterns first -- **deny takes precedence**
2. If no positive constraints defined, everything not excluded is in scope
3. Check domain match (exact or `.suffix`)
4. Check IP/CIDR match (`net.IPNet.Contains()`)
5. If nothing matched, return false

`FilterAssets()` applies this to entire asset lists, logging each removal.
Re-evaluated on cyclical back-edges to ensure newly discovered assets (SANs,
PTR records) remain in scope.

### Agent-Level Guardrails

Applied at tool execution time in `executeWithDecision()`:

**`CheckTarget(target string)`**: validates each target-like argument against
in-scope/out-of-scope glob patterns and CIDR notation.

**`CheckDecision(decision, manifest)`**:
1. Iterates all args; for any that look like a target (URL, IP, CIDR, hostname),
   calls `CheckTarget()`
2. If `BlockDestructive` is true and the tool manifest has the `"destructive"`
   tag, blocks execution entirely

Target detection heuristic (`looksLikeTarget`): matches URLs (http/https/ftp),
IPs (v4/v6), CIDRs, and hostnames with dots.

## Destructive Command Blocking

### Layer 1: Pattern Matching

Hard-blocks tool arguments containing:

| Pattern                    | What It Prevents        |
|---------------------------|------------------------|
| `rm -rf`, `rm -fr`, `rm -f /` | Recursive file deletion |
| `dd if=`                  | Raw disk writes         |
| `mkfs`, `shred`           | Filesystem destruction  |
| `:(){:\|:&};:`            | Fork bomb               |
| `> /dev/sda`              | Direct device writes    |
| `cat /dev/zero`           | Resource exhaustion     |
| `chmod -R 777 /`          | Permission destruction  |

### Layer 2: Secret Leakage Detection

Blocks API keys/tokens from being passed as tool arguments:

| Pattern            | What It Catches        |
|-------------------|------------------------|
| `sk-ant-`, `sk-or-`, `gsk_`, `nvapi-` | LLM API keys |
| `eyJhbGci`        | JWT header (base64)    |
| `AKIA`, `ASIA`    | AWS access keys        |
| `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` | GitHub tokens |

### Layer 3: Rate Limit Warnings

Non-blocking warnings for aggressive flags on heavy tools (nmap, masscan, ffuf,
sqlmap, hydra, etc.):

- `-sT`, `-p-`, `--rate`, `-r`, `-t 100`, `-c 100`, `--threads`, `-iL`

### Layer 4: Manifest Tag Blocking

When `BlockDestructive: true`, any tool with the `"destructive"` manifest tag
is blocked regardless of arguments.

## Rate Limiting

Multi-layer rate limiting prevents network saturation and IDS triggering.

| Control               | Default  | Description                                  |
|-----------------------|----------|----------------------------------------------|
| `MaxConcurrentTools`  | 3        | Max simultaneous tool executions (semaphore)  |
| `HeavyToolLimit`      | 1        | Max simultaneous heavy tools                  |
| `GlobalCooldownMs`    | 500ms    | Minimum time between any two tool launches    |
| Per-tool cooldowns    | varies   | Tool-specific minimum intervals               |

**Per-tool cooldowns:**

| Tool      | Cooldown |
|-----------|----------|
| nmap      | 5s       |
| masscan   | 10s      |
| ffuf      | 3s       |
| nuclei    | 5s       |
| nikto     | 5s       |
| sqlmap    | 5s       |
| hydra     | 10s      |
| gobuster  | 3s       |

**Heavy tools** (limited to 1 concurrent): nmap, masscan, ffuf, nuclei, nikto,
sqlmap, hydra, gobuster, feroxbuster, wfuzz, dirb, zmap.

Enforcement flow:
1. Acquire global concurrency slot (blocks at capacity)
2. Acquire heavy tool slot if applicable (blocks at capacity)
3. Enforce global cooldown (sleeps if too recent)
4. Enforce per-tool cooldown (sleeps if same tool ran too recently)
5. Returns `release()` function that must be called via `defer`

## Circuit Breakers and Failure Tracking

### Tool Circuit Breaker

5 consecutive tool failures aborts the session. Prevents runaway execution when
the environment is broken.

### LLM Circuit Breaker

5 consecutive LLM provider failures pauses the session with exponential backoff
(1s, 2s, 4s... up to 64s). Handles transient API outages gracefully.

### Failure Tracker

Tools that fail repeatedly get blacklisted per gap type.
`failTracker.FilterBlacklisted()` removes them from available tool sets,
preventing the LLM from repeatedly selecting broken tools.

### Yield Tracker

Tools producing zero new findings for a gap type get marked as exhausted.
`yieldTracker.FilterExhausted()` removes them from candidates, ensuring the
agent moves on to different tools or targets.

## Resource Constraints

| Constraint              | Default     | Description                                |
|------------------------|-------------|--------------------------------------------|
| `MaxIterations`        | 5           | Hard stop at this iteration count          |
| `MaxCostPerSession`    | varies      | USD budget per session ($3 in quick mode)  |
| `StagnationThreshold`  | 3           | Zero-finding iterations before stopping    |
| `TokenBudget`          | configurable| Max tokens for AI review LLM calls         |

### Quick Mode (`--quick`)

Designed for fast, focused scans:
- Max iterations: 20
- Stagnation threshold: 2
- Max cost: $3.00
- Upgrades tool selection to "smart" LLM tier
- Disables per-host sub-agent deep dives

## Objective-Level Controls

Objectives provide per-run safety configuration:

```yaml
pipeline_stages: [seed, subdomain, ip_host, service, tls, web_recon, web_vuln, triage]
allowed_tools: "*"
scope:
  in_scope_domains: ["example.com"]
  out_of_scope: ["*.internal.example.com"]
max_iterations: 5
max_cost_usd: 3.00
stagnation_threshold: 3
llm_freeform_commands: false
```

`llm_freeform_commands` when true allows the LLM to issue commands beyond the
pipeline's declared tool set. Default is false.

## Summary of Execution Safety Chain

For each tool execution, this chain of checks runs in order:

```
1. sanitizeFlags()          -- strip cross-tool flag contamination
2. sanitizeVarValue()       -- reject shell metacharacters in all vars
3. Agent guardrails         -- scope check, destructive check, secret check
4. Pipeline scope           -- domain/CIDR/ASN validation
5. Rate limiter             -- concurrency, cooldowns
6. expandTemplate()         -- re-validate all values (defense-in-depth)
7. exec.CommandContext()    -- direct exec, no shell
8. buildSafeEnv()           -- minimal environment forwarded
9. Manifest timeout         -- context.WithTimeout kills long-running tools
```
