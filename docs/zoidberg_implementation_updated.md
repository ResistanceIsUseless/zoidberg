# Zoidberg Implementation Plan

**Objectives**
1. Produce hierarchical ASM reports matching the `exchange-alpha.campuscloud.io` format (DNS → Ports → URL Paths → Path Details with unique headers → Host Metadata → Findings).
2. Execute every stage defined in `docs/pipeline.yaml` — no more skipped stages (google dorking, crawling, JS analysis, cert SAN extraction, PTR reverse DNS, etc.).

Both objectives share a root cause: the flat SQLite store can't express hierarchy or cycles, and the current gap heuristic optimizes for finding novelty rather than pipeline coverage. This plan fixes both at the foundation.

---

## Architecture Summary

Three-layer separation of concerns:

| Layer | File(s) | Purpose | Change rate |
|---|---|---|---|
| **Pipeline** | `docs/pipeline.yaml` | Stage DAG, cycles, data flow | Rare |
| **Tools** | `tools/*.yaml` | How to execute each binary | Per tool addition |
| **Objectives** | `objectives/*.yaml` | Per-mode policy (scope, allowed tools, thresholds) | Per engagement |

Dual storage split:

| Store | Package | Holds | Why |
|---|---|---|---|
| **agentdb** (SQLite) | `internal/store/agentdb` | Agent iterations, tool runs, LLM calls, costs, event stream | Flat, append-heavy, time-series |
| **assetgraph** (Neo4j) | `internal/store/assetgraph` | Attack surface: apex → subdomain → host → port → service → URL → finding, plus cyclical back-edges | Hierarchical reports + cycle detection |
| **finding_sink** (DefectDojo) | `internal/store/sink` | Severity-scored findings for triage/SLA | As pipeline.yaml declares |

---

## Report Format Reference (Objective 1 Spec)

This is the canonical host block format the reporting package must produce. `internal/reporting/host_block.go` renders exactly this shape from the Neo4j host-subtree query. Also save to `docs/report_example.md` as the spec.

````markdown
### exchange-alpha.campuscloud.io (203.0.113.45)

**DNS**
- A      → 203.0.113.45
- AAAA   → 2001:db8::45
- CNAME  → exchange-alpha.o365.campuscloud.io
- PTR    → mail-edge-01.campuscloud.io
- Also resolves: exchange.campuscloud.io, autodiscover.campuscloud.io

**Open Ports**
- 80/tcp   — http     — nginx 1.24.0 (redirects → 443)
- 443/tcp  — https    — nginx 1.24.0 (TLS 1.2/1.3, cert CN=*.campuscloud.io, expires 2026-11-14)
- 25/tcp   — smtp     — Exchange 2019 CU13
- 587/tcp  — submission — Exchange 2019 CU13
- 993/tcp  — imaps    — Exchange 2019 CU13

**Discovered URL Paths** (443/tcp)
| Path                          | Status | Title / Notes                        | Notable |
|-------------------------------|--------|--------------------------------------|---------|
| /                             | 403    | nginx default deny                   |         |
| /owa/                         | 302    | → /owa/auth/logon.aspx               |         |
| /owa/auth/logon.aspx          | 200    | Outlook Web App sign-in              | ★ banner leak |
| /ecp/                         | 302    | → /ecp/Default.aspx (admin panel)    | ★ exposed |
| /autodiscover/autodiscover.xml| 401    | Exchange Autodiscover                |         |
| /ews/exchange.asmx            | 401    | Exchange Web Services                |         |
| /mapi/                        | 401    | MAPI over HTTP                       |         |
| /rpc/rpcproxy.dll             | 401    | Outlook Anywhere                     |         |
| /aspnet_client/               | 403    |                                      |         |
| /.well-known/security.txt     | 404    | missing                              |         |
| /api/v2/health                | 200    | custom health endpoint               | ★ unique headers |

**Path Detail — Unique Headers**

`/api/v2/health` returned a non-standard header set that differs from the rest of the host (nginx-default). Likely a bypassed reverse proxy route or a misrouted internal service.

```http
HTTP/1.1 200 OK
Server: Kestrel
X-Powered-By: ASP.NET Core 6.0
X-Internal-Node: mbx-ic-03.corp.campuscloud.local
X-Request-Id: 7f3a1c88-2e44-4a9b-9d21-b0c1e6f2d111
X-Debug-Build: exchange-health-probe-v1.4.2-DEBUG
Access-Control-Allow-Origin: *
Cache-Control: no-store
Content-Type: application/json
```

Observations:
- `X-Internal-Node` leaks internal hostname + AD domain (`corp.campuscloud.local`).
- `X-Debug-Build` indicates a debug build is running in production.
- `Access-Control-Allow-Origin: *` on an authenticated host is a CORS concern.
- `Server: Kestrel` confirms this path bypasses the nginx fronting all other routes — suggests a direct proxy_pass to an internal .NET service.

**Host Metadata**
- ASN:         AS64500 (CAMPUSCLOUD-NET)
- Hosting:     Self-hosted (on-prem edge)
- Tech stack:  Microsoft Exchange 2019, nginx reverse proxy, Windows Server 2019, ASP.NET Core 6.0 (on /api/v2/health)
- First seen:  2025-08-12
- Last seen:   2026-04-08
- Tags:        mail, production, internet-facing

**Findings Attached**
- F-007 (Medium) — Exchange OWA exposes version banner in /owa/auth/logon.aspx
- F-012 (Low)    — TLS 1.2 enabled alongside 1.3 (policy prefers 1.3-only)
- F-018 (High)   — /api/v2/health leaks internal hostname, debug build, wildcard CORS
- F-019 (Medium) — /ecp/ admin panel reachable from the internet

**Validation / Re-test Commands**
```bash
# Confirm host still live
httpx -u https://exchange-alpha.campuscloud.io -title -tech-detect -status-code

# Re-probe the unique-header path
curl -skI https://exchange-alpha.campuscloud.io/api/v2/health

# Re-crawl for new paths
katana -u https://exchange-alpha.campuscloud.io -jc -d 3 -silent

# Re-scan for vulns
nuclei -u https://exchange-alpha.campuscloud.io -severity medium,high,critical

# Port re-verification
nmap -Pn -sV -p25,80,443,587,993 exchange-alpha.campuscloud.io
```

**Pull detailed data — Neo4j**
```cypher
// Full subtree for this host
MATCH (s:Subdomain {name: 'exchange-alpha.campuscloud.io'})-[:RESOLVES_TO]->(h:Host)
OPTIONAL MATCH (h)-[:EXPOSES]->(p:Port)-[:RUNS]->(svc:Service)-[:SERVES]->(u:URL)
OPTIONAL MATCH (h)-[:HAS_FINDING|EXPOSES*..3]->(f:Finding)
RETURN h,
       collect(DISTINCT {port: p.number, path: u.path, status: u.status_code, unique: u.unique_headers}) AS urls,
       collect(DISTINCT f) AS findings;

// Just the unique-header paths
MATCH (:Subdomain {name: 'exchange-alpha.campuscloud.io'})-[:RESOLVES_TO]->
      (:Host)-[:EXPOSES]->(:Port)-[:RUNS]->(:Service)-[:SERVES]->(u:URL)
WHERE u.unique_headers = true
RETURN u.full, u.response_headers, u.unique_header_details;
```
````

**Format rules enforced by the renderer:**

- Four fixed sub-blocks in fixed order: DNS → Open Ports → URL Paths → (Path Details) → Host Metadata → Findings → Validation → Cypher.
- Port lines use `port/proto — service — version (notes)` — consistent column for scanning.
- URL paths table always has four columns: `Path | Status | Title/Notes | Notable`.
- `Notable` column uses `★` marker for paths that warrant a detail block.
- Path Detail block only emitted when `URL.unique_headers = true` in the graph. No padding blocks.
- Raw HTTP response in a fenced `http` code block to preserve header casing for fingerprinting.
- Every observation in a Path Detail that rises to a finding must back-reference by ID in `Findings Attached`.
- Only hosts with findings OR newly discovered exposure are rendered. Quiet hosts are excluded.

---

## Phase 0 — Prerequisites & Baseline

### 0.1 Dependencies

`go.mod`:
```go
github.com/neo4j/neo4j-go-driver/v5
gopkg.in/yaml.v3
```

`config.yaml` additions:
```yaml
assetgraph:
  enabled: true
  uri: "bolt://localhost:7687"
  username: "neo4j"
  password: "${NEO4J_PASSWORD}"
  database: "zoidberg"

pipeline:
  spec: "./docs/pipeline.yaml"
  enforce_stage_completion: true

objectives:
  dir: "./objectives"
  default: "recon"

finding_sink:
  type: "defectdojo"
  url: "${DEFECTDOJO_URL}"
  api_key: "${DEFECTDOJO_API_KEY}"
```

`docker-compose.yml`:
```yaml
services:
  neo4j:
    image: neo4j:5.24-community
    ports: ["7474:7474", "7687:7687"]
    environment:
      NEO4J_AUTH: neo4j/zoidberg_dev
      NEO4J_PLUGINS: '["apoc"]'
    volumes:
      - ./data/neo4j:/data
```

### 0.2 Tool coverage audit

Create `docs/tool_coverage.md` mapping every tool in `pipeline.yaml` to its current status in `tools/`. Every gap becomes a tool manifest to write in Phase 3.

---

## Phase 0.5 — Runner Hardening (SAFETY FOUNDATION)

**This phase must land before any parsers are written.** It's the trust boundary the entire rest of the system depends on.

### 0.5.1 Package layout

```
internal/tools/runner/
├── runner.go        # exec.CommandContext wrapper, no shell
├── manifest.go      # structured tool manifest loader
├── sanitize.go      # input validators per type (URL, host, IP, port)
├── scope.go         # scope enforcer (defense in depth)
├── sandbox.go       # resource limits, container wrapper
├── binary.go        # absolute path resolver, optional checksum
└── runner_test.go
```

### 0.5.2 Safety rules (non-negotiable)

1. **Never use a shell.** All exec via `exec.CommandContext(ctx, binary, args...)` with `args []string`. No `sh -c`, no string concat.
2. **Structured manifest argv.** Arguments are a list of templated strings, substituted individually. A malicious URL becomes one ugly argv element, never a shell metacharacter.
3. **Input sanitization before substitution.** URLs parse with `net/url` and must have `http`/`https` scheme. Hostnames match strict regex. IPs parse with `net/netip`. Ports are integers 1–65535. Reject everything else.
4. **Scope enforcement at the runner layer.** Re-check scope against the current objective before every exec, regardless of who requested it.
5. **Absolute binary paths.** Resolve `binary: katana` once at startup against a configured tool dir. Optional SHA256 verification.
6. **Resource limits + sandbox.** Context timeout, `Setrlimit` for memory, dedicated low-priv user minimum, container preferred.
7. **No LLM-generated command strings in the default path.** LLM selects manifest + target; runner builds argv.

### 0.5.3 Tool manifest schema (structured)

```yaml
# tools/katana.yaml
id: katana
name: Katana
version: "1.0"
stage: web_recon
intrusive: false

binary:
  name: katana
  install:
    cmd: "go install github.com/projectdiscovery/katana/cmd/katana@latest"
  # optional — enforced when present
  sha256: "a3f2b1..."

invocation:
  args:
    - "-u"
    - "{{.URL}}"       # templated, substituted as single argv element
    - "-jc"
    - "-d"
    - "3"
    - "-silent"
    - "-jsonl"
  timeout: 300s
  memory_mb: 1024

inputs:
  # Which graph query produces work for this tool
  query: |
    MATCH (u:URL)
    WHERE u.status_code < 400
      AND NOT 'web_recon' IN coalesce(u.completed_stages, [])
    RETURN u.full AS URL
    LIMIT 50

parser: katana  # matches internal/tools/parser/katana.go

emits:
  nodes: [URL, Parameter]
  relationships: [SERVES, HAS_PARAMETER, JS_REFERENCED]

sandbox:
  profile: "network-only"  # container profile name
  allow_network: true
  allow_fs_write: false
```

### 0.5.4 LLM freeform research mode (opt-in)

```yaml
# config.yaml
agent:
  llm_freeform_commands:
    enabled: false              # default off
    require_confirmation: true
    allowed_binaries: "*"       # "*" for all, or list: [nmap, nuclei, httpx, katana]
    sandbox: required           # mandatory when enabled
    log_all: true               # every call logged to agentdb with prompt
```

**Rules when enabled:**
- LLM outputs structured JSON `{binary, args[]}`, never a command string
- Binary must be in `allowed_binaries` (or `*` = any tool with a manifest)
- Args still pass through the same sanitizers as manifest-driven runs
- Scope enforcer still blocks out-of-scope targets
- Sandbox is non-negotiable
- Every invocation logged with the generating prompt for research review

Wildcard `*` support: when `allowed_binaries: "*"`, the runner accepts any binary that has a valid manifest in `tools/`. Unknown binaries are still rejected.

---

## Phase 1 — Asset Graph Store

### 1.1 Package layout

```
internal/store/
├── agentdb/                    # renamed from current store/
│   ├── store.go
│   └── schema.sql
├── assetgraph/                 # NEW
│   ├── model.go                # labels, rel types, upsert structs
│   ├── store.go                # driver wrapper, upserts, queries
│   ├── schema.cypher           # constraints + indexes
│   └── store_test.go
├── sink/                       # NEW — finding sink interface
│   ├── sink.go                 # interface
│   ├── defectdojo.go           # implementation
│   └── local.go                # SQLite fallback
└── writer.go                   # dual-write fan-out
```

### 1.2 `assetgraph/model.go`

```go
// Package assetgraph is the Neo4j-backed attack surface store.
// Holds every node and relationship from pipeline.yaml stages,
// including cyclical back-edges. Operational data (iterations,
// tool runs, LLM calls, events, costs) stays in agentdb.
package assetgraph

const (
    LabelApex        = "Apex"
    LabelSubdomain   = "Subdomain"
    LabelHost        = "Host"
    LabelPort        = "Port"
    LabelService     = "Service"
    LabelURL         = "URL"
    LabelParameter   = "Parameter"
    LabelCertificate = "Certificate"
    LabelASN         = "ASN"
    LabelEmail       = "Email"
    LabelRepo        = "Repo"
    LabelBucket      = "Bucket"
    LabelFinding     = "Finding"
    LabelStage       = "Stage"
    LabelScan        = "Scan"
)

const (
    // Forward edges
    RelHasSubdomain  = "HAS_SUBDOMAIN"
    RelResolvesTo    = "RESOLVES_TO"
    RelCname         = "CNAME"
    RelExposes       = "EXPOSES"
    RelRuns          = "RUNS"
    RelServes        = "SERVES"
    RelHasParameter  = "HAS_PARAMETER"
    RelPresents      = "PRESENTS"
    RelInASN         = "IN_ASN"
    RelOwnsEmail     = "OWNS_EMAIL"
    RelHasRepo       = "HAS_REPO"
    RelHasBucket     = "HAS_BUCKET"
    RelHasFinding    = "HAS_FINDING"
    RelDiscoveredBy  = "DISCOVERED_BY"
    RelObservedIn    = "OBSERVED_IN"

    // Cyclical back-edges — map to pipeline.yaml `cycles:` block
    RelSANRevealed   = "SAN_REVEALED"    // Certificate -> Subdomain
    RelPTRRevealed   = "PTR_REVEALED"    // Host -> Subdomain
    RelJSReferenced  = "JS_REFERENCED"   // URL -> Subdomain
    RelSMBRevealed   = "SMB_REVEALED"    // Service -> Subdomain
    RelRedirectTo    = "REDIRECT_TO"     // URL -> URL
    RelSSRFRevealed  = "SSRF_REVEALED"   // Finding -> Subdomain
    RelKeyUnlocks    = "KEY_UNLOCKS"     // Finding -> Apex
)

type NodeUpsert struct {
    Label      string
    Key        string  // unique property name
    KeyValue   string
    Properties map[string]interface{}
    Stage      string  // pipeline stage that produced this
    ScanID     string
}

type RelUpsert struct {
    FromLabel, FromKey, FromValue string
    ToLabel, ToKey, ToValue       string
    Type                          string
    Props                         map[string]interface{}
}
```

### 1.3 `assetgraph/schema.cypher`

```cypher
CREATE CONSTRAINT apex_name        IF NOT EXISTS FOR (a:Apex)        REQUIRE a.name IS UNIQUE;
CREATE CONSTRAINT subdomain_name   IF NOT EXISTS FOR (s:Subdomain)   REQUIRE s.name IS UNIQUE;
CREATE CONSTRAINT host_ip          IF NOT EXISTS FOR (h:Host)        REQUIRE h.ip IS UNIQUE;
CREATE CONSTRAINT port_composite   IF NOT EXISTS FOR (p:Port)        REQUIRE (p.host_ip, p.number, p.proto) IS UNIQUE;
CREATE CONSTRAINT service_id       IF NOT EXISTS FOR (s:Service)     REQUIRE s.id IS UNIQUE;
CREATE CONSTRAINT url_full         IF NOT EXISTS FOR (u:URL)         REQUIRE u.full IS UNIQUE;
CREATE CONSTRAINT cert_sha256      IF NOT EXISTS FOR (c:Certificate) REQUIRE c.sha256 IS UNIQUE;
CREATE CONSTRAINT asn_number       IF NOT EXISTS FOR (a:ASN)         REQUIRE a.number IS UNIQUE;
CREATE CONSTRAINT finding_id       IF NOT EXISTS FOR (f:Finding)     REQUIRE f.id IS UNIQUE;
CREATE CONSTRAINT stage_id         IF NOT EXISTS FOR (s:Stage)       REQUIRE s.id IS UNIQUE;
CREATE CONSTRAINT scan_id          IF NOT EXISTS FOR (s:Scan)        REQUIRE s.id IS UNIQUE;

CREATE INDEX finding_severity  IF NOT EXISTS FOR (f:Finding)   ON (f.severity);
CREATE INDEX finding_validated IF NOT EXISTS FOR (f:Finding)   ON (f.validated);
CREATE INDEX subdomain_apex    IF NOT EXISTS FOR (s:Subdomain) ON (s.apex);
CREATE INDEX url_host_port     IF NOT EXISTS FOR (u:URL)       ON (u.host, u.port);
CREATE INDEX first_seen_sub    IF NOT EXISTS FOR (s:Subdomain) ON (s.first_seen);
```

### 1.4 `assetgraph/store.go` — function inventory

**Lifecycle:** `New`, `Close`, schema application on init.

**Upserts (called by dual-write fan-out):**
- `UpsertNode(ctx, NodeUpsert) error`
- `UpsertNodes(ctx, []NodeUpsert) error` — batched UNWIND
- `UpsertRelationship(ctx, RelUpsert) error`
- `UpsertRelationships(ctx, []RelUpsert) error`
- `AttachFinding(ctx, targetLabel, targetKey, targetValue, Finding) error`

**Report queries (called by `internal/reporting`):**
- `GetApexes(ctx, scanID) ([]Apex, error)`
- `GetSubdomainsByApex(ctx, apex, scanID) ([]Subdomain, error)`
- `GetHostSubtree(ctx, subdomain) (HostSubtree, error)` — **the money query**
- `GetValidatedFindings(ctx, scanID) ([]Finding, error)`
- `GetNewAssetsSince(ctx, since time.Time) ([]NodeRef, error)`
- `DiffScans(ctx, prevScanID, currScanID) (ScanDiff, error)`

**Gap queries (called by Phase 4 coverage-first heuristic):**
- `HostsWithoutStage(ctx, stageID, scanID) ([]Host, error)`
- `SubdomainsWithoutResolution(ctx) ([]string, error)`
- `CertsWithUnprocessedSANs(ctx) ([]Certificate, error)`
- `StageCoverage(ctx, scanID) (map[string]float64, error)`

### 1.5 The host subtree query (drives the report)

```cypher
// One round trip, report-ready shape.
MATCH (sub:Subdomain {name: $subdomain})-[:RESOLVES_TO]->(h:Host)
OPTIONAL MATCH (h)-[:IN_ASN]->(asn:ASN)
OPTIONAL MATCH (h)-[:PRESENTS]->(cert:Certificate)
OPTIONAL MATCH (sub)-[:CNAME*1..5]->(cname_target:Subdomain)
OPTIONAL MATCH (other_sub:Subdomain)-[:RESOLVES_TO]->(h)
  WHERE other_sub.name <> sub.name
OPTIONAL MATCH (h)-[:EXPOSES]->(p:Port)-[:RUNS]->(svc:Service)
OPTIONAL MATCH (svc)-[:SERVES]->(u:URL)
OPTIONAL MATCH (u)-[:HAS_PARAMETER]->(param:Parameter)
OPTIONAL MATCH (h)-[:HAS_FINDING]->(hf:Finding)
OPTIONAL MATCH (svc)-[:HAS_FINDING]->(sf:Finding)
OPTIONAL MATCH (u)-[:HAS_FINDING]->(uf:Finding)
WITH h, asn, cert, sub,
     collect(DISTINCT cname_target.name) AS cname_chain,
     collect(DISTINCT other_sub.name)    AS also_resolves,
     collect(DISTINCT {
       number: p.number, proto: p.proto,
       service_name: svc.name, product: svc.product,
       version: svc.version, banner: svc.banner
     }) AS ports,
     collect(DISTINCT {
       path: u.path, full: u.full,
       status: u.status_code, title: u.title,
       headers: u.response_headers,
       unique_headers: u.unique_headers,
       port: u.port, tech: u.detected_tech
     }) AS urls,
     collect(DISTINCT hf) + collect(DISTINCT sf) + collect(DISTINCT uf) AS raw_findings
RETURN
  h.ip AS ip, h.hostnames AS hostnames,
  h.first_seen AS first_seen, h.last_seen AS last_seen,
  h.tags AS tags, h.os_fingerprint AS os,
  asn.number AS asn_number, asn.org AS asn_org,
  cert AS certificate,
  cname_chain, also_resolves, ports, urls,
  [f IN raw_findings WHERE f IS NOT NULL | {
    id: f.id, severity: f.severity, title: f.title,
    attached_to: f.attached_to, validated: f.validated
  }] AS findings;
```

### 1.6 `store/writer.go` — dual-write fan-out

```go
// Package store — single entry point for parser output.
// Routes writes by shape: operational → agentdb, asset → assetgraph,
// triaged findings → sink.
package store

type Writer struct {
    agent *agentdb.Store
    graph *assetgraph.Store
    sink  sink.FindingSink
}

func (w *Writer) RecordToolRun(ctx, ToolRun) error
func (w *Writer) EmitGraph(ctx, nodes []assetgraph.NodeUpsert, rels []assetgraph.RelUpsert) error
func (w *Writer) EmitFinding(ctx, Finding) error
```

---

## Phase 2 — Pipeline Execution Engine

### 2.1 Package layout

```
internal/pipeline/
├── spec.go          # docs/pipeline.yaml loader + validator
├── engine.go        # stage executor + cycle detector
├── tracker.go       # per-asset stage completion tracking
├── scope.go         # re-validation on every cycle
├── objective.go     # objectives/*.yaml loader
└── engine_test.go
```

### 2.2 `pipeline/spec.go`

Structs mirror `docs/pipeline.yaml`:

```go
type Spec struct {
    Config Config  `yaml:"config"`
    Stages []Stage `yaml:"stages"`
    Cycles []Cycle `yaml:"cycles"`
}

type Stage struct {
    ID        string   `yaml:"id"`
    Name      string   `yaml:"name"`
    Inputs    []string `yaml:"inputs"`
    Actions   []string `yaml:"actions"`
    Tools     []string `yaml:"tools"`
    Outputs   []string `yaml:"outputs"`
    Findings  []string `yaml:"findings"`
    FeedsInto []string `yaml:"feeds_into"`
}

type Cycle struct {
    From, To, Trigger, Reason string
}

// Load validates every tool reference has a manifest in tools/,
// every feeds_into target is a real stage, and scope fields parse.
func Load(path string) (*Spec, error)
```

### 2.3 `pipeline/objective.go`

```yaml
# objectives/bounty.yaml
id: bounty
name: Bug Bounty Recon
pipeline_stages: [seed, subdomain, ip_host, service, tls, web_recon, web_vuln, triage]
scope:
  in_scope_domains: []
  in_scope_asn: []
  out_of_scope_patterns: ["*.internal.*", "staging.*"]
allowed_tools:
  - subfinder
  - httpx
  - katana
  - nuclei
  - dalfox
  # OR: "*" for all tools with manifests
intrusive: false
llm_freeform_commands: false
finding_sink:
  type: defectdojo
  min_severity: medium
stopping_conditions:
  max_iterations: 10
  max_cost_usd: 5.00
  stagnation_threshold: 3
```

**Wildcard support:** `allowed_tools: "*"` expands to every tool with a manifest in `tools/` at engine startup. Mixed lists also supported: `allowed_tools: ["*", "!sqlmap"]` for all-except-sqlmap. The loader resolves wildcards once at load time and logs the expanded list for audit.

```go
type Objective struct {
    ID                  string               `yaml:"id"`
    Name                string               `yaml:"name"`
    PipelineStages      []string             `yaml:"pipeline_stages"`
    Scope               Scope                `yaml:"scope"`
    AllowedTools        AllowedTools         `yaml:"allowed_tools"`  // custom unmarshaler handles "*" and lists
    Intrusive           bool                 `yaml:"intrusive"`
    LLMFreeformCommands bool                 `yaml:"llm_freeform_commands"`
    FindingSink         SinkConfig           `yaml:"finding_sink"`
    StoppingConditions  StoppingConditions   `yaml:"stopping_conditions"`
}

// AllowedTools resolves "*", explicit lists, and exclusions against
// the tool manifest directory.
type AllowedTools struct {
    Wildcard bool
    Include  []string
    Exclude  []string
}

func (a *AllowedTools) Resolve(manifestDir string) ([]string, error)
```

### 2.4 `pipeline/tracker.go` — the fix for skipped stages

```go
// StageTracker records which pipeline stages have executed against
// which assets. Backed by assetgraph — completion is a property on
// the node. This is what stops the agent from skipping stages.
type StageTracker struct {
    graph *assetgraph.Store
    spec  *Spec
}

func (t *StageTracker) MarkComplete(ctx, stageID, nodeLabel, nodeKey, nodeValue string) error
func (t *StageTracker) PendingAssets(ctx, stageID string) ([]AssetRef, error)
func (t *StageTracker) StageCoverage(ctx, scanID string) (map[string]float64, error)
```

### 2.5 `pipeline/engine.go`

```go
// Engine is stage-driven: walks every stage in topological order,
// runs every allowed tool against every pending asset, evaluates
// cyclical back-edges, re-queues stages as needed. Guarantees
// coverage. The agent loop sits on top of this for tool-within-stage
// selection.
type Engine struct {
    spec      *Spec
    objective *Objective
    tracker   *StageTracker
    runner    *runner.Runner
    writer    *store.Writer
    cheapLLM  LLMClient
    smartLLM  LLMClient
}

// Run: for each iteration:
//   1. For each stage in topological order:
//      - Get pending assets from tracker
//      - Skip if 100% coverage
//      - For each pending asset, cheap LLM selects tool (from
//        objective's allowed_tools ∩ stage.tools)
//      - runner executes (safe argv, scope check, sandbox)
//      - Parser emits nodes/rels/findings to writer
//      - tracker.MarkComplete
//   2. Evaluate cyclical back-edges
//   3. Re-validate scope if scope_filter_on_cycle
//   4. Smart LLM "done?" check every N iterations
// Terminal: triage stage.
func (e *Engine) Run(ctx, target Target) error
```

---

## Phase 3 — Parser Layer

### 3.1 Interface

```go
// Package parser turns tool output into assetgraph upserts.
// One parser per tool. Responsible for:
//   1. Extracting structured data
//   2. Emitting correct nodes/rels per pipeline.yaml
//   3. Flagging cyclical-edge triggers
//   4. Computing unique-header flags (drives report path details)
package parser

type GraphEmitter interface {
    Name() string
    Parse(raw []byte, ctx ParseContext) (ParseResult, error)
}

type ParseResult struct {
    Nodes            []assetgraph.NodeUpsert
    Relationships   []assetgraph.RelUpsert
    Findings         []Finding
    CyclicalTriggers []string  // stage IDs to re-queue
}
```

### 3.2 Missing tool manifests + parsers (from pipeline.yaml)

Confirmed gaps to fill:

| Tool | Stage | Manifest | Parser | Emits | Cyclical |
|---|---|---|---|---|---|
| google_dorking (bbot) | seed | `tools/dorking.yaml` | `parser/dorking.go` | URL, Repo, Subdomain | — |
| katana | web_recon | `tools/katana.yaml` | `parser/katana.go` | URL, Parameter | JS_REFERENCED |
| linkfinder+getJS | web_recon | `tools/js_analysis.yaml` | `parser/js_analysis.go` | URL, Subdomain | JS_REFERENCED |
| hakrawler+gospider+gau+waybackurls | web_recon | `tools/historical_urls.yaml` | `parser/historical_urls.go` | URL | — |
| gowitness | web_recon | `tools/gowitness.yaml` | `parser/gowitness.go` | URL (screenshot path) | — |
| webanalyze | web_recon | `tools/webanalyze.yaml` | `parser/webanalyze.go` | URL (detected_tech) | — |
| ffuf+feroxbuster | web_recon | `tools/content_discovery.yaml` | `parser/content_discovery.go` | URL | — |
| arjun | web_recon | `tools/arjun.yaml` | `parser/arjun.go` | Parameter | — |
| tlsx | tls | `tools/tlsx.yaml` | `parser/tlsx.go` | Certificate | SAN_REVEALED |
| puredns+alterx+shuffledns | subdomain | `tools/dns_bruteforce.yaml` | `parser/dns_bruteforce.go` | Subdomain | — |
| enum4linux-ng+netexec | service | `tools/smb_enum.yaml` | `parser/smb_enum.go` | Service | SMB_REVEALED |
| cloud_enum+s3scanner+dnstwist | cloud_supply_chain | `tools/cloud_recon.yaml` | `parser/cloud_recon.go` | Bucket, Subdomain | — |
| trivy+grype+syft | cloud_supply_chain | `tools/sca.yaml` | `parser/sca.go` | Finding | — |

Existing parsers to update for graph emission: httpx, nuclei, dnsx, nmap, naabu, subfinder, trufflehog.

### 3.3 Unique header detection (required for report format)

```go
// In parser/httpx.go — after parsing all URLs for a host:
//   1. Group URLs by host
//   2. For each header name, find most common value (baseline)
//   3. For each URL, diff headers against baseline
//   4. If any differ, set URL.unique_headers = true and
//      URL.unique_header_details = [differing header names]
//
// Report query filters on u.unique_headers = true to decide which
// paths get a path-detail block.
func computeUniqueHeaders(urls []URLData) []URLData
```

---

## Phase 4 — Gap Heuristic Rewrite

```go
// Package agent — gap.go
//
// OLD heuristic: "pick a tool that might produce new findings."
// Caused stages like google dorking and crawling to be skipped
// whenever earlier stages already produced findings.
//
// NEW heuristic: coverage-first.
//   1. Ask StageTracker for any stage with pending assets
//   2. If any stage < 100% coverage, return its pending assets
//   3. Only after all stages reach coverage, fall back to novelty
//   4. If nothing novel either, signal stagnation → smart LLM
//
// Guarantees pipeline.yaml is honored — no stage skipped just
// because earlier stages produced "enough" findings.
type GapHeuristic struct {
    tracker *pipeline.StageTracker
    spec    *pipeline.Spec
    graph   *assetgraph.Store
}

func (g *GapHeuristic) NextCandidates(ctx, scanID string) ([]Candidate, error)
```

---

## Phase 5 — Reporting Package

### 5.1 Package layout

```
internal/reporting/
├── report.go           # GenerateASMReport entry point
├── host_block.go       # exchange-alpha format renderer
├── executive.go        # summary + validated findings table
├── scan_breakdown.go   # tools-run table + DB guidance
├── templates.go        # embedded Markdown templates
└── report_test.go
```

### 5.2 `reporting/report.go` entry point

```go
// GenerateASMReport assembles sections in order:
//   1. Header
//   2. Executive summary (metrics + validated findings)
//   3. Hierarchical breakdown (apex → subdomain → host)
//   4. Scan breakdown (tools run, stage coverage)
//   5. Database guidance (Cypher snippets)
//   6. Next actions
//
// READ-ONLY against assetgraph. Never writes.
func GenerateASMReport(ctx, graph *assetgraph.Store,
    agent *agentdb.Store, scanID string) (*Report, error)
```

### 5.3 `reporting/host_block.go` — the exchange-alpha format

Layout (matches the example exactly):

```
### {subdomain} ({ip})

**DNS**
- A / AAAA / CNAME / PTR
- Also resolves: {other_subs}

**Open Ports**
- {port}/{proto} — {service} — {version} ({notes})

**Discovered URL Paths** ({port})
| Path | Status | Title | Notable |
...

**Path Detail — Unique Headers**
(for URLs with unique_headers = true)
```http
{full response header block}
```
Observations: {bullets}

**Host Metadata**
- ASN / Hosting / Tech / First seen / Last seen / Tags

**Findings Attached**
- {id} ({severity}) — {title}

**Validation / Re-test Commands**
```bash
...
```

**Pull detailed data — Neo4j**
```cypher
...
```
```

```go
func writeHostBlock(buf *bytes.Buffer, h assetgraph.HostSubtree) {
    writeHostHeader(buf, h)
    writeDNSBlock(buf, h)
    writeOpenPortsBlock(buf, h)
    writeURLPathsTable(buf, h)
    for _, url := range h.URLs {
        if url.UniqueHeaders {
            writePathDetailBlock(buf, url)
        }
    }
    writeHostMetadataBlock(buf, h)
    writeFindingsAttachedBlock(buf, h)
    writeValidationCommandsBlock(buf, h)
    writeCypherGuidanceBlock(buf, h)
}
```

---

## Phase 6 — Web UI Updates

Extend `internal/webui/`:

1. **Stage coverage bar** — reads `StageTracker.StageCoverage()`, shows per-stage status (complete/in-progress/pending). Makes skipped stages visible in real time.
2. **Graph explorer tab** — renders apex → subdomain → host tree from assetgraph, clickable host subtree view.
3. **Report preview** — calls `reporting.GenerateASMReport`, renders Markdown inline.
4. **Freeform mode indicator** — prominent badge when `llm_freeform_commands.enabled: true`, with confirmation modal for each freeform call.

No new files — extend existing handlers.

---

## Phase 7 — CLI Additions

```bash
# Generate report
zoidberg report --scan-id <id> --output ./report.md

# Show pipeline coverage
zoidberg coverage --scan-id <id>

# Force a stage (debug "why didn't dorking run")
zoidberg stage --run seed --target example.com

# Query graph directly
zoidberg graph --cypher "MATCH (h:Host) RETURN h LIMIT 10"

# Validate manifests against pipeline spec + tool dir
zoidberg validate

# List what an objective expands to (wildcard resolution)
zoidberg objective --show bounty
```

Each is one file in `cmd/zoidberg/`.

---

## Phase 8 — Testing Strategy

No mock data. Seeded Neo4j + real tool output samples.

### 8.1 Fixtures

`internal/testfixtures/seed.cypher`: 2 apex domains, 15 subdomains (with CNAME chains), 8 hosts, 3 URLs with unique headers, 6 findings across severities, 1 cert with SANs triggering `SAN_REVEALED`.

### 8.2 Integration tests

- `assetgraph/store_test.go` — schema + round-trip every upsert/query
- `runner/runner_test.go` — injection attempts, scope bypass attempts, sandbox escape attempts (all must fail)
- `pipeline/engine_test.go` — stage coverage hits 100% against mocked runner
- `reporting/report_test.go` — golden file compare at `testdata/expected_report.md`
- `parser/*_test.go` — real tool output in `testdata/tool_output/`

### 8.3 End-to-end

`tests/e2e_test.go` — docker-compose Neo4j, `zoidberg --target scanme.nmap.org --mode recon`, asserts every pipeline stage has > 0 coverage, report contains expected sections, ≥ 1 cyclical edge fired, **google dorking stage actually ran** (regression test for the skipped-stages bug).

### 8.4 Safety regression suite

Must pass before any release:
- Command injection: URLs with `;`, `|`, `&`, backticks, `$()` — all must round-trip as literal argv
- Argument injection: values starting with `-`, `--`, `@` — all must be rejected or escaped
- Scope bypass: attempt to run tools against out-of-scope asset after a cyclical edge — must be blocked
- Binary resolution: `$PATH` manipulation attempts — must fail
- Freeform mode: disabled by default, enabling requires explicit config, all invocations logged

---

## Phase 9 — Documentation

- `docs/report_example.md` — canonical exchange-alpha format (spec for the reporter)
- `docs/pipeline.md` — stage execution walkthrough + coverage-first heuristic
- `docs/asset_graph.md` — graph model reference + example Cypher
- `docs/safety.md` — runner hardening, freeform mode, threat model
- `docs/objectives.md` — authoring objective manifests, wildcard semantics
- `docs/ARCHITECTURE.md` — updated dual-store diagram
- `README.md` — Neo4j requirement, docker-compose quick start

---

## Implementation Order

Each step unblocks the next. Two checkpoints matter most.

1. **Phase 0** — Deps, config, docker-compose, tool coverage audit
2. **Phase 0.5** — Runner hardening (safety foundation, blocks everything else)
3. **Phase 1.1–1.3** — assetgraph skeleton, model, schema
4. **Phase 1.4–1.6** — Store functions, writer fan-out
5. **Phase 3 (httpx parser only)** — Round-trip one tool through new store
6. **Phase 5 (host_block.go only)** — Render exchange-alpha format for one host
   → **CHECKPOINT 1: Objective 1 demonstrable end-to-end for one real host**
7. **Phase 2** — Pipeline spec, tracker, engine, objective loader (with wildcard)
8. **Phase 3 (remaining parsers)** — Every parser on the Phase 0 gap list
9. **Phase 4** — Gap heuristic rewrite
   → **CHECKPOINT 2: Objective 2 demonstrable — full scan shows 100% stage coverage**
10. **Phase 5 (rest)** — Executive summary, scan breakdown, DB guidance, next actions
11. **Phase 6** — Web UI extensions
12. **Phase 7** — CLI subcommands
13. **Phase 8** — Full test suite (parser tests inline with each parser)
14. **Phase 9** — Docs (parallel with Phase 8)

---

## Files Summary

**New (~45 files):**
- `internal/store/assetgraph/{model,store,schema.cypher,store_test}.go`
- `internal/store/sink/{sink,defectdojo,local}.go`
- `internal/store/writer.go`
- `internal/tools/runner/{runner,manifest,sanitize,scope,sandbox,binary,runner_test}.go`
- `internal/pipeline/{spec,engine,tracker,scope,objective,engine_test}.go`
- `internal/tools/parser/{httpx,katana,js_analysis,tlsx,nmap,naabu,dorking,...}.go`
- `internal/reporting/{report,host_block,executive,scan_breakdown,templates,report_test}.go`
- `cmd/zoidberg/{report,coverage,stage,graph,validate,objective}.go`
- `tools/{katana,js_analysis,tlsx,dorking,content_discovery,arjun,...}.yaml` (~13 new)
- `objectives/{recon,bounty,pentest,ctf,code_review}.yaml`
- `docs/{report_example,pipeline,asset_graph,safety,objectives,tool_coverage}.md`
- `docker-compose.yml`
- `internal/testfixtures/seed.cypher`
- `testdata/expected_report.md`
- `tests/e2e_test.go`

**Modified (~10 files):**
- `internal/store/` → renamed to `internal/store/agentdb/`
- `internal/agent/gap.go` — coverage-first
- `internal/agent/loop.go` — delegates to `pipeline.Engine`
- `internal/webui/` — stage coverage, graph explorer, report preview, freeform badge
- `config.yaml` — assetgraph, pipeline, objectives, finding_sink, freeform blocks
- `go.mod`, `go.sum`
- `README.md`, `docs/ARCHITECTURE.md`
- `cmd/zoidberg/main.go` — wire new subcommands

---

## Known Risks

**Neo4j as hard dependency** → keep `assetgraph.enabled: false` supported with flat-table fallback report.

**Porting all parsers blocks Objective 1** → implementation order gets Checkpoint 1 after step 6 with only httpx; other parsers are additive.

**Engine/agent overlap** → documented split: engine guarantees coverage, agent optimizes tool choice within a stage.

**Manifest drift from pipeline.yaml** → `zoidberg validate` checks every tool reference has a manifest and every `feeds_into` is a real stage. CI check.

**Google dorking still skipped if search API missing** → dorking manifest has bbot fallback; coverage command surfaces the skip immediately.

**Freeform mode misuse** → default off, require_confirmation default true, sandbox mandatory, every call logged with generating prompt, prominent UI badge, never permitted in production objectives.

**Wildcard tool expansion surprises** → `zoidberg objective --show <id>` prints the resolved tool list; engine logs expansion at startup.

---

## Safety Rules (Non-Negotiable)

1. No shell execution. Ever. `exec.CommandContext` with pre-split argv only.
2. All templated values pass through type-specific sanitizers before substitution.
3. Scope enforced at the runner layer, not just the agent.
4. Binaries resolved to absolute paths at startup; `$PATH` not trusted at exec time.
5. Resource limits + sandbox mandatory; containers preferred.
6. LLM freeform commands off by default; structured JSON only when enabled; same sanitizers apply.
7. Wildcard tool lists resolve only to tools with valid manifests.
8. Every tool run logged to agentdb with full argv, exit code, duration, cost.
9. Safety regression suite must pass before any release tag.
