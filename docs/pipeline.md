# Pipeline Execution Engine

Zoidberg's pipeline engine drives tool execution through a directed acyclic graph of
**stages**, with explicit **cyclical back-edges** that allow later stages to feed
discoveries back to earlier ones. The engine uses a **coverage-first** heuristic:
it walks stages in topological order and picks the first stage with incomplete
asset coverage.

## Pipeline Spec (`pipeline.yaml`)

The spec file declares stages, their tools, data flow, and cycles.

```yaml
config:
  max_iterations: 5
  dedup_strategy: seen_set
  scope_filter_on_cycle: true
  finding_sink: defectdojo
  data_store: neo4j
```

### Stages

Nine stages in topological (declaration) order:

| # | ID                    | Name                              | Key Tools                                         | Feeds Into                  |
|---|-----------------------|-----------------------------------|---------------------------------------------------|-----------------------------|
| 1 | `seed`                | Seed / OSINT                      | subfinder, amass, crt.sh, censys, shodan          | subdomain, ip_host          |
| 2 | `subdomain`           | Subdomain Resolution              | dnsx, puredns, alterx, shuffledns, subzy, nuclei  | ip_host, web_recon          |
| 3 | `ip_host`             | IP / Host Discovery               | naabu, masscan, nmap, rustscan                    | service                     |
| 4 | `service`             | Service Enumeration               | nmap, nuclei, enum4linux-ng, netexec              | tls, web_recon              |
| 5 | `tls`                 | TLS / Certificate Analysis        | testssl.sh, sslyze, tlsx                          |                             |
| 6 | `web_recon`           | Web Reconnaissance                | httpx, katana, feroxbuster, ffuf, gowitness       | web_vuln, tls               |
| 7 | `web_vuln`            | Web Vulnerability Scanning        | nuclei, nikto, wapiti, dalfox, sqlmap             | triage                      |
| 8 | `cloud_supply_chain`  | Cloud & Supply Chain              | cloud_enum, trufflehog, gitleaks, trivy           | triage                      |
| 9 | `triage`              | Triage & Reporting                | defectdojo, faraday, jira                         | (terminal)                  |

### Cycles (Back-Edges)

Eight explicit backward edges allow later discoveries to trigger earlier stages:

| From        | To         | Trigger                          | Reason                                                 |
|-------------|------------|----------------------------------|--------------------------------------------------------|
| ip_host     | subdomain  | `new_ptr_record`                 | Reverse DNS reveals hostnames not in passive sources   |
| tls         | subdomain  | `new_san_hostname`               | Cert SANs expose internal/related hostnames            |
| tls         | ip_host    | `san_contains_ip`                | Some certificates are issued to IP addresses           |
| web_recon   | subdomain  | `new_host_in_js_or_links`        | JS files, redirects, crawled links reference new hosts |
| web_recon   | tls        | `new_https_endpoint`             | New HTTPS endpoints need certificate analysis          |
| web_vuln    | subdomain  | `redirect_or_ssrf_reveals_host`  | Vuln scan responses can leak internal hostnames        |
| service     | subdomain  | `smb_ldap_hostname_leak`         | SMB/LDAP enumeration exposes Windows hostnames         |
| cloud       | seed       | `leaked_key_reveals_new_org_assets` | Compromised keys unlock entirely new infrastructure |

## Execution Flow

### 1. Loading

```
pipeline.yaml  -->  LoadSpec()  -->  Spec
                                      |-- stageOrder []string   (declaration order = topological order)
                                      |-- stageIndex map[id]*Stage
                                      |-- backEdges  map[toStage][]fromStage
```

`LoadSpec` validates: no duplicate IDs, every `feeds_into` target exists, every
cycle `from`/`to` references an existing stage. Tool references are validated
against the manifest directory (warnings only, not fatal).

There is no runtime topological sort -- the YAML declaration order IS the
topological order.

### 2. Engine Initialization

```go
engine := pipeline.NewEngine(EngineConfig{
    Spec:        spec,
    Objective:   objective,     // controls which stages run, allowed tools, scope
    Graph:        graphStore,   // Neo4j asset graph
    ManifestDir: "tools/",
})
```

The engine resolves:
- `allowedTools`: objective's tool allowlist (supports wildcards)
- `installedTools`: manifests present on disk
- `maxIter`: from objective or spec config (default 5)
- `stagnationCap`: consecutive zero-finding iterations before stopping (default 3)
- `ScopeValidator`: from objective or spec config scope constraints

### 3. NextAction() -- The Core Loop

On each call, `NextAction()` walks stages in topological order:

```
for each stage in spec.StageOrder():
    skip if not in objective
    pending = tracker.PendingAssets(stage)      // query Neo4j: nodes without this stage in completed_stages
    pending = scope.FilterAssets(pending)        // drop out-of-scope assets
    pending = filterSeen(pending)                // drop already-processed (stage, asset) pairs
    tools   = stage.Tools ∩ allowedTools ∩ installedTools

    if len(tools) == 0:
        markAllSeen(pending)                     // no viable tools, skip this stage
        continue

    return Action{
        StageID:   stage.ID,
        Asset:     pending[0],                   // FIFO: first pending asset
        Tools:     tools,
        IsBackEdge: hasBackEdges(stage),
    }
```

**Stopping conditions** (checked before the walk):
1. `iteration >= maxIter` -- hard cap reached
2. `stagnation >= stagnationCap` -- too many zero-finding iterations
3. All stages at 100% coverage with no pending work

**Bootstrap**: if no pending work and `iteration == 0` (empty graph), returns a
seed action with `_seed_` as the sentinel asset value, replaced by the session
target at execution time.

### 4. Execution in the Agent

The agent's `Run()` loop integrates the pipeline engine at priority 3 (after
plan-guided and enrichment-driven paths):

```
action = pipelineEngine.NextAction()
if action == nil: done

gap = syntheticGapAnalysis(action.Tools, action.StageName)
tool = selectTool(gap)              // LLM picks from candidate tools
args["target"] = action.Asset.Value // inject pipeline asset as target
result = executeWithDecision(tool, args)

if success:
    pipelineEngine.MarkComplete(action, result.Inserted)
else:
    pipelineEngine.MarkSkipped(action)
```

### 5. MarkComplete() -- Post-Execution

```go
func (e *Engine) MarkComplete(action *Action, newFindings int) {
    seenSet.add(action.StageID, action.Asset.Value)
    tracker.MarkComplete(action)  // Neo4j: append stage to node's completed_stages[]
    if newFindings == 0 {
        stagnation++
    } else {
        stagnation = 0
    }
    iteration++
}
```

## Coverage-First Gap Heuristic

When the pipeline engine is not available (or as a fallback), the `GapHeuristic`
provides coverage-first tool selection independently:

```go
type GapHeuristic struct {
    tracker *pipeline.StageTracker
    spec    *pipeline.Spec
    graph   *assetgraph.Store
}
```

### Algorithm

`NextCandidates()`:
1. Query `tracker.StageCoverage()` -- per-stage `completed/total` fractions
2. Walk stages in topological order
3. First stage with `coverage < 1.0` becomes a candidate
4. Fetch `PendingAssets()` for each candidate stage
5. Return all candidates (callers typically use the first)

`NextGapAnalysis()` bridges to the agent's tool selection:
1. Call `NextCandidates()`
2. Filter tools through registry (installed only), failure tracker, yield tracker
3. Convert first viable candidate into a `GapAnalysis` struct
4. Return the first pending asset as the target

This guarantees the pipeline.yaml stage ordering is honored -- no stage is
skipped because earlier stages produced "enough" findings.

## Stage Tracker

The `StageTracker` bridges the pipeline spec to the Neo4j graph for coverage
tracking.

### Stage-to-Node Mapping

| Stage               | Node Label(s)        | Key   |
|---------------------|----------------------|-------|
| seed                | Apex                 | name  |
| subdomain           | Subdomain            | name  |
| ip_host             | Host                 | ip    |
| service             | Port                 | id    |
| tls                 | Host                 | ip    |
| web_recon           | URL, Host            | full, ip |
| web_vuln            | URL                  | full  |
| cloud_supply_chain  | Repo, Bucket, Apex   | url, name, name |
| triage              | Finding              | id    |

### Coverage Calculation

```
coverage(stage) = completed_nodes / total_nodes
```

Where `completed_nodes` = nodes of the mapped type that have `stageID` in their
`completed_stages[]` array property. If `total_nodes == 0` (no assets of that
type exist yet), coverage is 1.0 (vacuously complete).

## Cyclical Back-Edges

The most distinctive feature of the pipeline: later stages can feed discoveries
back to earlier stages, creating a self-expanding attack surface graph.

### How It Works

```
1. Agent runs a tool (e.g., tlsx on a host)
2. Writer.EmitRawToGraph() → tool-specific emitter parses raw output
3. Emitter returns EmitResult with CyclicalTriggers:
      [{FromStage: "tls", ToStage: "subdomain", Trigger: "new_san_hostname", Assets: ["internal.example.com"]}]
4. Writer upserts new nodes/rels to Neo4j (e.g., Subdomain node + SAN_REVEALED rel)
5. Writer calls cyclicalCallback(triggers)
6. Callback (wired in main.go) calls pipelineEngine.ResetPass()
7. ResetPass() clears the seenSet
8. Next call to NextAction() re-walks all stages and finds the new Subdomain as pending for "subdomain" stage
```

### Safety Properties

- `ResetPass()` does NOT reset the iteration counter -- the `maxIter` cap
  still applies across all passes, preventing infinite loops
- Scope is re-evaluated on cyclical back-edges: `FilterAssets()` drops any
  newly discovered assets that fall outside the configured scope
- Only tool-specific emitters produce `CyclicalTrigger` structs; the generic
  mapper creates relationship edges but does not trigger re-queuing

### Concrete Trigger Examples

| Emitter        | Trigger                            | What Happens                                          |
|----------------|------------------------------------|-------------------------------------------------------|
| DnsxEmitter    | `new_ptr_record`                   | PTR records create Subdomain nodes, reset subdomain stage |
| TlsxEmitter    | `new_san_hostname`                 | Certificate SANs create Subdomain nodes               |
| TlsxEmitter    | `san_contains_ip`                  | SAN IP entries create Host nodes                      |
| KatanaEmitter  | `new_host_in_js_or_links`          | Crawled JS/links referencing new hosts                |
| NucleiEmitter  | `redirect_or_ssrf_reveals_host`    | Vuln scan responses leaking hostnames                 |

## Scope Validation

Two independent scope systems protect against scanning out-of-scope targets.

### Pipeline-Level Scope (`ScopeValidator`)

Built from `pipeline.yaml` config or objective scope:
- **Deny-first**: out-of-scope patterns (globs) are checked before allow rules
- **Domain matching**: exact match or `.suffix` match against configured domains
- **CIDR matching**: `net.IPNet.Contains()` for IP-based targets
- **ASN matching**: if configured, limits to specific autonomous systems
- Nil validator = no constraints (everything in scope)

### Agent-Level Scope (Guardrails)

Applied at tool execution time:
- `CheckTarget()`: validates each target-like argument against in-scope/out-of-scope patterns
- `CheckDecision()`: validates entire tool decision including all arguments
- `BlockDestructive`: prevents tools tagged `"destructive"` from executing

Both systems must pass for a tool to execute against a target.

## Objectives

An `Objective` controls a pipeline run:

```yaml
pipeline_stages:       # which stages to run (default: all except cloud_supply_chain)
allowed_tools:         # tool allowlist with wildcards (default: *)
scope:                 # target scope constraints
max_iterations: 5      # hard iteration cap
max_cost_usd: 3.00     # session cost budget
stagnation_threshold: 3 # zero-finding iterations before stopping
llm_freeform_commands: false  # allow LLM to issue commands beyond declared tools
```

The default objective enables all 8 non-cloud stages with wildcard tools and 5 max iterations.
